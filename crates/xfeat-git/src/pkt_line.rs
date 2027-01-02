//! Bounded pkt-line parser and `git-receive-pack` protocol state machine (`XF-195`).
//!
//! The module parses server advertisements and client command lists, rejects
//! `push-option`, tags, notes, deletions, multiple references and forbidden
//! namespaces before any pack byte is read, and hands off a raw pass-through
//! [`PackStream`] positioned at the first pack byte.

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, ErrorKind, Read};

use xfeat_secrets::{GitAuditReasonCode, MAX_REFNAME_BYTES as AUDIT_MAX_REFNAME_BYTES};

use crate::branch::{MAX_REFNAME_BYTES, is_forbidden_namespace, is_strict_refname};
use crate::gateway::ZERO_OID;

/// Hard maximum pkt-line frame length including the 4-byte header.
pub const PKT_LINE_MAX_LENGTH: usize = 65_520;
/// Maximum advertisement line length.
pub const MAX_ADVERTISEMENT_LINE_LENGTH: usize = 65_520;
/// Maximum command line length.
pub const MAX_COMMAND_LINE_LENGTH: usize = 4_096;
/// Maximum accepted advertisement lines.
pub const MAX_ADVERTISEMENT_LINES: usize = 1_024;
/// Maximum command lines inspected before rejecting.
pub const MAX_COMMAND_LINES: usize = 64;
/// Maximum accepted command lines.
pub const MAX_ACCEPTED_COMMAND_LINES: usize = 1;
/// Hard maximum cumulative protocol header bytes including terminators.
pub const MAX_PROTOCOL_HEADER_BYTES: usize = 1_048_576;
/// Maximum capability tokens in one capability list.
pub const MAX_CAPABILITIES: usize = 128;
/// Maximum bytes in one capability token.
pub const MAX_CAPABILITY_TOKEN_BYTES: usize = 256;
/// Maximum consecutive `Interrupted` read retries per exact read call.
pub const MAX_INTERRUPTED_RETRIES_PER_READ: usize = 64;

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Configurable protocol limits; values are clamped to the hard constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PktLineLimits {
    pub max_line_bytes: usize,
    pub max_command_line_bytes: usize,
    pub max_header_bytes: usize,
    pub max_advertisement_lines: usize,
    pub max_command_lines: usize,
    pub max_capabilities: usize,
}

impl Default for PktLineLimits {
    fn default() -> Self {
        Self {
            max_line_bytes: PKT_LINE_MAX_LENGTH,
            max_command_line_bytes: MAX_COMMAND_LINE_LENGTH,
            max_header_bytes: MAX_PROTOCOL_HEADER_BYTES,
            max_advertisement_lines: MAX_ADVERTISEMENT_LINES,
            max_command_lines: MAX_COMMAND_LINES,
            max_capabilities: MAX_CAPABILITIES,
        }
    }
}

/// One decoded pkt-line frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PktLineFrame {
    Data(Vec<u8>),
    /// `0000`
    Flush,
    /// `0001`
    Delim,
    /// `0002`
    ResponseEnd,
}

/// Bounded pkt-line frame reader with exact-read accounting.
pub struct PktLineReader<R> {
    reader: R,
    limits: PktLineLimits,
    bytes_consumed: usize,
}

impl<R: Read> PktLineReader<R> {
    pub fn new(reader: R, limits: PktLineLimits) -> Self {
        Self {
            reader,
            limits,
            bytes_consumed: 0,
        }
    }

    /// Effective line limit is `min(max_line_bytes, limits.max_line_bytes, PKT_LINE_MAX_LENGTH)`.
    ///
    /// This codec seam commits every complete frame returned as `Ok` (Data by
    /// declared length, special frames by 4) and applies no phase grammar.
    pub fn read_frame(&mut self, max_line_bytes: usize) -> Result<PktLineFrame, ProtocolRejection> {
        match self.read_candidate_header()? {
            FrameHeader::Flush => {
                self.commit_accepted_frame(4);
                Ok(PktLineFrame::Flush)
            }
            FrameHeader::Delim => {
                self.commit_accepted_frame(4);
                Ok(PktLineFrame::Delim)
            }
            FrameHeader::ResponseEnd => {
                self.commit_accepted_frame(4);
                Ok(PktLineFrame::ResponseEnd)
            }
            FrameHeader::Data(declared_length) => {
                let payload = self.read_candidate_payload(declared_length, max_line_bytes)?;
                self.commit_accepted_frame(usize::from(declared_length));
                Ok(PktLineFrame::Data(payload))
            }
        }
    }

    /// Bytes of complete frames accepted by this reader.
    ///
    /// At the direct codec seam this includes every returned `Ok` frame; phase
    /// parsers commit only frames accepted after phase grammar.
    pub fn bytes_consumed(&self) -> usize {
        self.bytes_consumed
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    fn commit_accepted_frame(&mut self, total_length: usize) {
        self.bytes_consumed = self.bytes_consumed.saturating_add(total_length);
    }

    fn read_candidate_header(&mut self) -> Result<FrameHeader, ProtocolRejection> {
        let mut header_bytes = [0_u8; 4];
        self.read_exact_counted(&mut header_bytes, ReadStage::Header)?;
        let declared_length = parse_hex_length(&header_bytes)
            .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::MalformedLength))?;
        match declared_length {
            0 => {
                self.check_special_header_limit()?;
                Ok(FrameHeader::Flush)
            }
            1 => {
                self.check_special_header_limit()?;
                Ok(FrameHeader::Delim)
            }
            2 => {
                self.check_special_header_limit()?;
                Ok(FrameHeader::ResponseEnd)
            }
            3 => Err(ProtocolRejection::new(
                ProtocolViolationKind::LengthBelowFour,
            )),
            _ => Ok(FrameHeader::Data(declared_length)),
        }
    }

    fn check_special_header_limit(&self) -> Result<(), ProtocolRejection> {
        let limit = effective_header_limit(&self.limits);
        if exceeds_header_limit(self.bytes_consumed, 4, limit) {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::HeaderLimitExceeded,
            ));
        }
        Ok(())
    }

    fn read_candidate_payload(
        &mut self,
        declared_length: u16,
        requested_line_limit: usize,
    ) -> Result<Vec<u8>, ProtocolRejection> {
        let declared_length = usize::from(declared_length);
        let line_limit = effective_line_limit(requested_line_limit, &self.limits);
        if declared_length > line_limit {
            return Err(ProtocolRejection::new(ProtocolViolationKind::LineTooLong));
        }
        let header_limit = effective_header_limit(&self.limits);
        if exceeds_header_limit(self.bytes_consumed, declared_length, header_limit) {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::HeaderLimitExceeded,
            ));
        }
        let payload_length = declared_length.saturating_sub(4);
        let mut payload = vec![0_u8; payload_length];
        self.read_exact_counted(&mut payload, ReadStage::Payload)?;
        Ok(payload)
    }

    fn read_exact_counted(
        &mut self,
        buffer: &mut [u8],
        stage: ReadStage,
    ) -> Result<(), ProtocolRejection> {
        let mut filled = 0_usize;
        let mut interrupted_retries = 0_usize;
        while filled < buffer.len() {
            match self.reader.read(&mut buffer[filled..]) {
                Ok(0) => {
                    let kind = match stage {
                        ReadStage::Header if filled == 0 => {
                            ProtocolViolationKind::UnexpectedEndOfStream
                        }
                        ReadStage::Header => ProtocolViolationKind::TruncatedLength,
                        ReadStage::Payload => ProtocolViolationKind::TruncatedLine,
                    };
                    return Err(ProtocolRejection::new(kind));
                }
                Ok(count) => {
                    let remaining = buffer.len().saturating_sub(filled);
                    if count == 0 || count > remaining {
                        return Err(ProtocolRejection::new(ProtocolViolationKind::ReadFailed));
                    }
                    filled = filled.saturating_add(count);
                    interrupted_retries = 0;
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {
                    interrupted_retries = interrupted_retries.saturating_add(1);
                    if interrupted_retries > MAX_INTERRUPTED_RETRIES_PER_READ {
                        return Err(ProtocolRejection::new(ProtocolViolationKind::ReadFailed));
                    }
                }
                Err(_) => {
                    return Err(ProtocolRejection::new(ProtocolViolationKind::ReadFailed));
                }
            }
        }
        Ok(())
    }
}

enum FrameHeader {
    Flush,
    Delim,
    ResponseEnd,
    Data(u16),
}

#[derive(Clone, Copy)]
enum ReadStage {
    Header,
    Payload,
}

fn effective_line_limit(requested_line_limit: usize, limits: &PktLineLimits) -> usize {
    requested_line_limit
        .min(limits.max_line_bytes)
        .min(PKT_LINE_MAX_LENGTH)
}

fn effective_header_limit(limits: &PktLineLimits) -> usize {
    limits.max_header_bytes.min(MAX_PROTOCOL_HEADER_BYTES)
}

fn effective_advertisement_line_limit(limits: &PktLineLimits) -> usize {
    limits.max_advertisement_lines.min(MAX_ADVERTISEMENT_LINES)
}

fn effective_command_line_count_limit(limits: &PktLineLimits) -> usize {
    limits.max_command_lines.min(MAX_COMMAND_LINES)
}

fn effective_capability_limit(limits: &PktLineLimits) -> usize {
    limits.max_capabilities.min(MAX_CAPABILITIES)
}

fn exceeds_header_limit(consumed: usize, additional: usize, limit: usize) -> bool {
    match consumed.checked_add(additional) {
        Some(total) => total > limit,
        None => true,
    }
}

fn hex_value(byte: u8) -> Option<u16> {
    match byte {
        b'0'..=b'9' => Some(u16::from(byte - b'0')),
        b'a'..=b'f' => Some(u16::from(byte - b'a') + 10),
        b'A'..=b'F' => Some(u16::from(byte - b'A') + 10),
        _ => None,
    }
}

fn parse_hex_length(header_bytes: &[u8; 4]) -> Option<u16> {
    let mut value = 0_u16;
    for byte in header_bytes {
        value = value.checked_mul(16)?.checked_add(hex_value(*byte)?)?;
    }
    Some(value)
}

/// A reference advertised by `git-receive-pack`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvertisedReference {
    pub oid: String,
    pub refname: String,
}

/// Validated capability token set with private storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySet {
    tokens: BTreeSet<String>,
}

impl CapabilitySet {
    /// Safe gateway defaults; omits `push-option*` and `delete-refs`.
    pub fn gateway_default() -> Self {
        const DEFAULT_TOKENS: [&str; 8] = [
            "agent=xfeat",
            "atomic",
            "object-format=sha1",
            "ofs-delta",
            "quiet",
            "report-status",
            "report-status-v2",
            "side-band-64k",
        ];
        Self {
            tokens: DEFAULT_TOKENS
                .iter()
                .map(|token| (*token).to_string())
                .collect(),
        }
    }

    /// Builds a validated advertised capability set.
    pub fn from_tokens<I, S>(tokens: I) -> Result<Self, ProtocolRejection>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut validated_tokens = BTreeSet::new();
        let mut token_count = 0_usize;
        let mut first_error: Option<ProtocolViolationKind> = None;
        for item in tokens {
            token_count = token_count.saturating_add(1);
            if token_count > MAX_CAPABILITIES {
                return Err(ProtocolRejection::new(
                    ProtocolViolationKind::UnsupportedCapability,
                ));
            }
            if first_error.is_some() {
                continue;
            }
            let token = item.as_ref();
            match validate_advertisement_token(token) {
                Ok(()) => {
                    if !validated_tokens.insert(token.to_string()) {
                        first_error = Some(ProtocolViolationKind::UnsupportedCapability);
                    }
                }
                Err(kind) => first_error = Some(kind),
            }
        }
        if let Some(kind) = first_error {
            return Err(ProtocolRejection::new(kind));
        }
        Ok(Self {
            tokens: validated_tokens,
        })
    }

    pub fn tokens(&self) -> impl Iterator<Item = &str> + '_ {
        self.tokens.iter().map(String::as_str)
    }

    fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    fn has_agent_capability(&self) -> bool {
        self.tokens.iter().any(|token| token.starts_with("agent="))
    }
}

/// Parsed `git-receive-pack` advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    references: Vec<AdvertisedReference>,
    capabilities: CapabilitySet,
}

impl Advertisement {
    /// Parses an advertisement from a bounded reader until the terminating flush.
    pub fn parse(
        reader: &mut impl Read,
        limits: &PktLineLimits,
    ) -> Result<Self, ProtocolRejection> {
        let mut pkt_reader = PktLineReader::new(reader, *limits);
        advertisement_parse_accounted(&mut pkt_reader, limits).0
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolRejection> {
        encode_advertisement(&self.references, &self.capabilities)
    }

    pub fn references(&self) -> &[AdvertisedReference] {
        &self.references
    }

    pub fn capabilities(&self) -> &CapabilitySet {
        &self.capabilities
    }
}

/// Encodes a canonical advertisement with lowercase hex headers and sorted capabilities.
pub fn encode_advertisement(
    references: &[AdvertisedReference],
    capabilities: &CapabilitySet,
) -> Result<Vec<u8>, ProtocolRejection> {
    if references.is_empty() {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::EmptyAdvertisement,
        ));
    }
    if references.len() > MAX_ADVERTISEMENT_LINES {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
        ));
    }
    let mut saw_pseudo = false;
    for (index, reference) in references.iter().enumerate() {
        saw_pseudo = validate_advertisement_reference(
            &reference.oid,
            &reference.refname,
            index == 0,
            saw_pseudo,
        )?;
    }
    let capability_text = capabilities.tokens().collect::<Vec<&str>>().join(" ");
    let mut total_bytes = 4_usize;
    for (index, reference) in references.iter().enumerate() {
        let mut payload_length = reference.oid.len();
        payload_length = payload_length
            .checked_add(1)
            .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
        payload_length = payload_length
            .checked_add(reference.refname.len())
            .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
        if index == 0 {
            payload_length = payload_length
                .checked_add(1)
                .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
            payload_length = payload_length
                .checked_add(capability_text.len())
                .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
        }
        payload_length = payload_length
            .checked_add(1)
            .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
        let frame_length = payload_length
            .checked_add(4)
            .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
        if frame_length > MAX_ADVERTISEMENT_LINE_LENGTH {
            return Err(ProtocolRejection::new(ProtocolViolationKind::LineTooLong));
        }
        total_bytes = total_bytes
            .checked_add(frame_length)
            .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::HeaderLimitExceeded))?;
        if total_bytes > MAX_PROTOCOL_HEADER_BYTES {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::HeaderLimitExceeded,
            ));
        }
    }
    let mut output = Vec::with_capacity(total_bytes);
    for (index, reference) in references.iter().enumerate() {
        let mut line = Vec::new();
        line.extend_from_slice(reference.oid.as_bytes());
        line.push(b' ');
        line.extend_from_slice(reference.refname.as_bytes());
        if index == 0 {
            line.push(0);
            line.extend_from_slice(capability_text.as_bytes());
        }
        line.push(b'\n');
        push_pkt_line_frame(&mut output, &line)?;
    }
    output.extend_from_slice(b"0000");
    Ok(output)
}

fn push_pkt_line_frame(output: &mut Vec<u8>, payload: &[u8]) -> Result<(), ProtocolRejection> {
    let frame_length = payload
        .len()
        .checked_add(4)
        .ok_or_else(|| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
    let frame_length_u16 = u16::try_from(frame_length)
        .map_err(|_| ProtocolRejection::new(ProtocolViolationKind::LineTooLong))?;
    if usize::from(frame_length_u16) > PKT_LINE_MAX_LENGTH {
        return Err(ProtocolRejection::new(ProtocolViolationKind::LineTooLong));
    }
    for shift in [12_u16, 8, 4, 0] {
        let nibble = (frame_length_u16 >> shift) & 0xf;
        output.push(HEX_DIGITS[usize::from(nibble)]);
    }
    output.extend_from_slice(payload);
    Ok(())
}

// Accounting fields are observed by the unit tests in this module.
#[cfg_attr(not(test), allow(dead_code))]
struct AdvertisementAccounting {
    bytes_consumed: usize,
    data_lines_seen: usize,
}

fn advertisement_parse_accounted<R: Read>(
    pkt_reader: &mut PktLineReader<R>,
    limits: &PktLineLimits,
) -> (
    Result<Advertisement, ProtocolRejection>,
    AdvertisementAccounting,
) {
    let mut references = Vec::new();
    let mut capabilities = CapabilitySet {
        tokens: BTreeSet::new(),
    };
    let mut data_lines_seen = 0_usize;
    let mut saw_pseudo = false;
    loop {
        let header = match pkt_reader.read_candidate_header() {
            Ok(header) => header,
            Err(rejection) => {
                let accounting = AdvertisementAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (Err(rejection), accounting);
            }
        };
        match header {
            FrameHeader::Flush => {
                if data_lines_seen == 0 {
                    let accounting = AdvertisementAccounting {
                        bytes_consumed: pkt_reader.bytes_consumed(),
                        data_lines_seen,
                    };
                    return (
                        Err(ProtocolRejection::new(
                            ProtocolViolationKind::EmptyAdvertisement,
                        )),
                        accounting,
                    );
                }
                pkt_reader.commit_accepted_frame(4);
                let accounting = AdvertisementAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (
                    Ok(Advertisement {
                        references,
                        capabilities,
                    }),
                    accounting,
                );
            }
            FrameHeader::Delim => {
                let accounting = AdvertisementAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (
                    Err(ProtocolRejection::new(
                        ProtocolViolationKind::DelimiterRejected,
                    )),
                    accounting,
                );
            }
            FrameHeader::ResponseEnd => {
                let accounting = AdvertisementAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (
                    Err(ProtocolRejection::new(
                        ProtocolViolationKind::ResponseEndRejected,
                    )),
                    accounting,
                );
            }
            FrameHeader::Data(declared_length) => {
                let line_index = data_lines_seen.saturating_add(1);
                if line_index > effective_advertisement_line_limit(limits) {
                    let accounting = AdvertisementAccounting {
                        bytes_consumed: pkt_reader.bytes_consumed(),
                        data_lines_seen,
                    };
                    return (
                        Err(ProtocolRejection::new(
                            ProtocolViolationKind::AdvertisementLineLimitExceeded,
                        )),
                        accounting,
                    );
                }
                let payload = match pkt_reader
                    .read_candidate_payload(declared_length, MAX_ADVERTISEMENT_LINE_LENGTH)
                {
                    Ok(payload) => payload,
                    Err(rejection) => {
                        let accounting = AdvertisementAccounting {
                            bytes_consumed: pkt_reader.bytes_consumed(),
                            data_lines_seen,
                        };
                        return (Err(rejection), accounting);
                    }
                };
                let parsed =
                    match parse_advertisement_line(&payload, line_index, saw_pseudo, limits) {
                        Ok(parsed) => parsed,
                        Err(rejection) => {
                            let accounting = AdvertisementAccounting {
                                bytes_consumed: pkt_reader.bytes_consumed(),
                                data_lines_seen,
                            };
                            return (Err(rejection), accounting);
                        }
                    };
                saw_pseudo = parsed.saw_pseudo;
                references.push(parsed.reference);
                if let Some(parsed_capabilities) = parsed.capabilities {
                    capabilities = parsed_capabilities;
                }
                pkt_reader.commit_accepted_frame(usize::from(declared_length));
                data_lines_seen = data_lines_seen.saturating_add(1);
            }
        }
    }
}

struct ParsedAdvertisementLine {
    reference: AdvertisedReference,
    capabilities: Option<CapabilitySet>,
    saw_pseudo: bool,
}

fn parse_advertisement_line(
    payload: &[u8],
    line_index: usize,
    saw_pseudo_before: bool,
    limits: &PktLineLimits,
) -> Result<ParsedAdvertisementLine, ProtocolRejection> {
    let nul_count = payload.iter().filter(|byte| **byte == 0).count();
    if (line_index > 1 && nul_count > 0) || (line_index == 1 && nul_count > 1) {
        return Err(ProtocolRejection::new(ProtocolViolationKind::UnexpectedNul));
    }
    if payload.is_empty() || payload.last() != Some(&b'\n') {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::MalformedAdvertisement,
        ));
    }
    let stripped_payload = &payload[..payload.len() - 1];
    let no_nul_first_line = line_index == 1 && nul_count == 0;
    let (head_raw, capability_raw) = if line_index == 1 && nul_count == 1 {
        let Some(separator_index) = stripped_payload.iter().position(|byte| *byte == 0) else {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::MalformedAdvertisement,
            ));
        };
        (
            &stripped_payload[..separator_index],
            &stripped_payload[separator_index + 1..],
        )
    } else {
        (stripped_payload, &[][..])
    };
    for byte in head_raw.iter().chain(capability_raw.iter()) {
        if *byte < 0x20 || *byte == 0x7f || *byte >= 0x80 {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::InvalidControlByte,
            ));
        }
    }
    let line_head = printable_ascii(head_raw)?;
    let capability_text = printable_ascii(capability_raw)?;
    if is_advertisement_version_line(line_head) {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::UnsupportedProtocolVersion,
        ));
    }
    if line_index == 1 && no_nul_first_line {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::MalformedAdvertisement,
        ));
    }
    let Some((oid, refname)) = split_single_space_pair(line_head) else {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::MalformedAdvertisement,
        ));
    };
    let saw_pseudo =
        validate_advertisement_reference(oid, refname, line_index == 1, saw_pseudo_before)?;
    let capabilities = if line_index == 1 {
        Some(parse_advertisement_capabilities(capability_text, limits)?)
    } else {
        None
    };
    Ok(ParsedAdvertisementLine {
        reference: AdvertisedReference {
            oid: oid.to_string(),
            refname: refname.to_string(),
        },
        capabilities,
        saw_pseudo,
    })
}

fn parse_advertisement_capabilities(
    capability_text: &str,
    limits: &PktLineLimits,
) -> Result<CapabilitySet, ProtocolRejection> {
    if capability_text.is_empty() {
        return Ok(CapabilitySet {
            tokens: BTreeSet::new(),
        });
    }
    let mut tokens = Vec::new();
    for token in capability_text.split(' ') {
        if token.is_empty() {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::MalformedAdvertisement,
            ));
        }
        tokens.push(token);
    }
    if tokens.len() > effective_capability_limit(limits) {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::UnsupportedCapability,
        ));
    }
    let mut validated_tokens = BTreeSet::new();
    for token in tokens {
        validate_advertisement_token(token).map_err(ProtocolRejection::new)?;
        if !validated_tokens.insert(token.to_string()) {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::UnsupportedCapability,
            ));
        }
    }
    Ok(CapabilitySet {
        tokens: validated_tokens,
    })
}

fn validate_advertisement_reference(
    oid: &str,
    refname: &str,
    is_first_line: bool,
    saw_pseudo_before: bool,
) -> Result<bool, ProtocolRejection> {
    validate_oid_syntax(oid).map_err(ProtocolRejection::new)?;
    if refname == "capabilities^{}" {
        if oid != ZERO_OID || !is_first_line {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::MalformedAdvertisement,
            ));
        }
        Ok(true)
    } else if saw_pseudo_before {
        Err(ProtocolRejection::new(
            ProtocolViolationKind::MalformedAdvertisement,
        ))
    } else if oid == ZERO_OID {
        Err(ProtocolRejection::new(ProtocolViolationKind::InvalidOid))
    } else if !is_advertisement_refname(refname) {
        Err(ProtocolRejection::new(
            ProtocolViolationKind::InvalidRefname,
        ))
    } else {
        Ok(false)
    }
}

fn is_advertisement_version_line(line_head: &str) -> bool {
    line_head == "version" || line_head.starts_with("version ") || line_head.starts_with("version=")
}

fn validate_oid_syntax(oid: &str) -> Result<(), ProtocolViolationKind> {
    let bytes = oid.as_bytes();
    if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(ProtocolViolationKind::UnsupportedObjectFormat);
    }
    if bytes.len() != 40
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return Err(ProtocolViolationKind::InvalidOid);
    }
    Ok(())
}

fn is_advertisement_refname(value: &str) -> bool {
    if value.is_empty() || !value.is_ascii() || value.len() > MAX_REFNAME_BYTES {
        return false;
    }
    let base = value.strip_suffix("^{}").unwrap_or(value);
    if !base.starts_with("refs/") {
        return false;
    }
    refname_components_are_valid(base)
}

fn refname_components_are_valid(value: &str) -> bool {
    value.split('/').all(|component| {
        !component.is_empty()
            && !component.starts_with('.')
            && !component.ends_with('.')
            && !component.ends_with(".lock")
            && !component.contains("..")
            && !component.contains("@{")
            && component
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

fn is_audit_safe_submitted_refname(value: &str) -> Option<&str> {
    if value.is_empty()
        || !value.is_ascii()
        || value.len() > MAX_REFNAME_BYTES
        || value.len() > AUDIT_MAX_REFNAME_BYTES
        || !value.starts_with("refs/")
        || !refname_components_are_valid(value)
    {
        return None;
    }
    Some(value)
}

/// One accepted `git-receive-pack` update command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivePackCommand {
    pub old_oid: String,
    pub new_oid: String,
    pub refname: String,
}

/// Admitted command list with a pack stream positioned at the first pack byte.
pub struct AdmittedReceivePack<R> {
    command: ReceivePackCommand,
    capabilities: Vec<String>,
    pack_stream: PackStream<R>,
    header_bytes: usize,
}

impl<R: Read> AdmittedReceivePack<R> {
    pub fn command(&self) -> &ReceivePackCommand {
        &self.command
    }

    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }

    pub fn header_bytes(&self) -> usize {
        self.header_bytes
    }

    pub fn into_pack_stream(self) -> PackStream<R> {
        self.pack_stream
    }
}

/// Raw pass-through reader for pack bytes after admission.
pub struct PackStream<R> {
    inner: R,
    bytes_read: u64,
}

impl<R: Read> PackStream<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            bytes_read: 0,
        }
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for PackStream<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(buffer)?;
        self.bytes_read = self.bytes_read.saturating_add(count as u64);
        Ok(count)
    }
}

/// Admits one command line and terminating flush, leaving the pack unread.
pub fn admit_receive_pack<R: Read>(
    reader: R,
    expected_refname: &str,
    advertised: &CapabilitySet,
    limits: &PktLineLimits,
) -> Result<AdmittedReceivePack<R>, ProtocolRejection> {
    admit_receive_pack_accounted(reader, expected_refname, advertised, limits).0
}

// Accounting fields are observed by the unit tests in this module.
#[cfg_attr(not(test), allow(dead_code))]
struct AdmissionAccounting {
    bytes_consumed: usize,
    data_lines_seen: usize,
}

fn admit_receive_pack_accounted<R: Read>(
    reader: R,
    expected_refname: &str,
    advertised: &CapabilitySet,
    limits: &PktLineLimits,
) -> (
    Result<AdmittedReceivePack<R>, ProtocolRejection>,
    AdmissionAccounting,
) {
    if !is_strict_refname(expected_refname) || is_forbidden_namespace(expected_refname) {
        return (
            Err(ProtocolRejection::new(
                ProtocolViolationKind::InvalidExpectedRefname,
            )),
            AdmissionAccounting {
                bytes_consumed: 0,
                data_lines_seen: 0,
            },
        );
    }
    let mut pkt_reader = PktLineReader::new(reader, *limits);
    let mut data_lines_seen = 0_usize;
    let mut accepted_command: Option<(ReceivePackCommand, Vec<String>)> = None;
    loop {
        let header = match pkt_reader.read_candidate_header() {
            Ok(header) => header,
            Err(rejection) => {
                let accounting = AdmissionAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (Err(rejection), accounting);
            }
        };
        match header {
            FrameHeader::Flush => {
                let Some((command, capabilities)) = accepted_command.take() else {
                    let accounting = AdmissionAccounting {
                        bytes_consumed: pkt_reader.bytes_consumed(),
                        data_lines_seen,
                    };
                    return (
                        Err(ProtocolRejection::new(
                            ProtocolViolationKind::MissingCommand,
                        )),
                        accounting,
                    );
                };
                pkt_reader.commit_accepted_frame(4);
                let header_bytes = pkt_reader.bytes_consumed();
                let pack_stream = PackStream::new(pkt_reader.into_inner());
                return (
                    Ok(AdmittedReceivePack {
                        command,
                        capabilities,
                        pack_stream,
                        header_bytes,
                    }),
                    AdmissionAccounting {
                        bytes_consumed: header_bytes,
                        data_lines_seen,
                    },
                );
            }
            FrameHeader::Delim => {
                let accounting = AdmissionAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (
                    Err(ProtocolRejection::new(
                        ProtocolViolationKind::DelimiterRejected,
                    )),
                    accounting,
                );
            }
            FrameHeader::ResponseEnd => {
                let accounting = AdmissionAccounting {
                    bytes_consumed: pkt_reader.bytes_consumed(),
                    data_lines_seen,
                };
                return (
                    Err(ProtocolRejection::new(
                        ProtocolViolationKind::ResponseEndRejected,
                    )),
                    accounting,
                );
            }
            FrameHeader::Data(declared_length) => {
                let next_line = data_lines_seen.saturating_add(1);
                if next_line > effective_command_line_count_limit(limits) {
                    let accounting = AdmissionAccounting {
                        bytes_consumed: pkt_reader.bytes_consumed(),
                        data_lines_seen,
                    };
                    return (
                        Err(ProtocolRejection::new(
                            ProtocolViolationKind::CommandLineLimitExceeded,
                        )),
                        accounting,
                    );
                }
                if data_lines_seen >= MAX_ACCEPTED_COMMAND_LINES {
                    let rejection = match accepted_command.as_ref() {
                        Some((command, _)) => ProtocolRejection::group_b(
                            ProtocolViolationKind::MultipleReferencesRejected,
                            &command.refname,
                        ),
                        None => ProtocolRejection::new(
                            ProtocolViolationKind::MultipleReferencesRejected,
                        ),
                    };
                    let accounting = AdmissionAccounting {
                        bytes_consumed: pkt_reader.bytes_consumed(),
                        data_lines_seen,
                    };
                    return (Err(rejection), accounting);
                }
                let command_line_limit = limits.max_command_line_bytes.min(MAX_COMMAND_LINE_LENGTH);
                let payload =
                    match pkt_reader.read_candidate_payload(declared_length, command_line_limit) {
                        Ok(payload) => payload,
                        Err(rejection) => {
                            let accounting = AdmissionAccounting {
                                bytes_consumed: pkt_reader.bytes_consumed(),
                                data_lines_seen,
                            };
                            return (Err(rejection), accounting);
                        }
                    };
                match parse_command_line(&payload, expected_refname, advertised, limits) {
                    Ok((command, capabilities)) => {
                        pkt_reader.commit_accepted_frame(usize::from(declared_length));
                        data_lines_seen = 1;
                        accepted_command = Some((command, capabilities));
                    }
                    Err(rejection) => {
                        let accounting = AdmissionAccounting {
                            bytes_consumed: pkt_reader.bytes_consumed(),
                            data_lines_seen,
                        };
                        return (Err(rejection), accounting);
                    }
                }
            }
        }
    }
}

fn parse_command_line(
    payload: &[u8],
    expected_refname: &str,
    advertised: &CapabilitySet,
    limits: &PktLineLimits,
) -> Result<(ReceivePackCommand, Vec<String>), ProtocolRejection> {
    let nul_count = payload.iter().filter(|byte| **byte == 0).count();
    if nul_count > 1 {
        return Err(ProtocolRejection::new(ProtocolViolationKind::UnexpectedNul));
    }
    let line = match payload.last() {
        Some(b'\n') => &payload[..payload.len() - 1],
        _ => payload,
    };
    for byte in line {
        if *byte == 0 {
            continue;
        }
        if *byte < 0x20 || *byte == 0x7f || *byte >= 0x80 {
            return Err(ProtocolRejection::new(
                ProtocolViolationKind::InvalidControlByte,
            ));
        }
    }
    if line.is_empty() {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::MalformedCommand,
        ));
    }
    let (head_raw, capability_raw) = match line.iter().position(|byte| *byte == 0) {
        Some(separator_index) => (&line[..separator_index], &line[separator_index + 1..]),
        None => (line, &[][..]),
    };
    let head = printable_ascii(head_raw)?;
    let capability_text = printable_ascii(capability_raw)?;
    if is_advertisement_version_line(head) {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::UnsupportedProtocolVersion,
        ));
    }
    if head == "shallow" || head.starts_with("shallow ") || head.starts_with("push-cert") {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::UnsupportedFeature,
        ));
    }
    let Some((old_oid, new_oid, refname)) = split_command_fields(head) else {
        return Err(ProtocolRejection::new(
            ProtocolViolationKind::MalformedCommand,
        ));
    };
    if let Err(kind) = validate_oid_syntax(old_oid) {
        return Err(ProtocolRejection::group_a(kind, refname));
    }
    if let Err(kind) = validate_oid_syntax(new_oid) {
        return Err(ProtocolRejection::group_a(kind, refname));
    }
    if is_forbidden_namespace(refname) {
        return Err(ProtocolRejection::group_a(
            ProtocolViolationKind::ForbiddenNamespace,
            refname,
        ));
    }
    if !is_strict_refname(refname) {
        return Err(ProtocolRejection::group_a(
            ProtocolViolationKind::InvalidRefname,
            refname,
        ));
    }
    if refname != expected_refname {
        return Err(ProtocolRejection::group_a(
            ProtocolViolationKind::UnexpectedRefname,
            refname,
        ));
    }
    if new_oid == ZERO_OID {
        return Err(ProtocolRejection::group_a(
            ProtocolViolationKind::DeletionRejected,
            refname,
        ));
    }
    let requested_capabilities =
        validate_request_capabilities(capability_text, advertised, limits, refname)?;
    Ok((
        ReceivePackCommand {
            old_oid: old_oid.to_string(),
            new_oid: new_oid.to_string(),
            refname: refname.to_string(),
        },
        requested_capabilities,
    ))
}

fn split_command_fields(head: &str) -> Option<(&str, &str, &str)> {
    let mut fields = head.split(' ');
    let old_oid = fields.next()?;
    let new_oid = fields.next()?;
    let refname = fields.next()?;
    if old_oid.is_empty() || new_oid.is_empty() || refname.is_empty() || fields.next().is_some() {
        return None;
    }
    Some((old_oid, new_oid, refname))
}

fn validate_request_capabilities(
    capability_text: &str,
    advertised: &CapabilitySet,
    limits: &PktLineLimits,
    refname: &str,
) -> Result<Vec<String>, ProtocolRejection> {
    if capability_text.is_empty() {
        return Ok(Vec::new());
    }
    let remaining = capability_text.strip_prefix(' ').unwrap_or(capability_text);
    if remaining.is_empty() {
        return Err(ProtocolRejection::group_a(
            ProtocolViolationKind::MalformedCommand,
            refname,
        ));
    }
    let mut tokens = Vec::new();
    for token in remaining.split(' ') {
        if token.is_empty() {
            return Err(ProtocolRejection::group_a(
                ProtocolViolationKind::MalformedCommand,
                refname,
            ));
        }
        tokens.push(token);
    }
    if tokens.len() > effective_capability_limit(limits) {
        return Err(ProtocolRejection::group_a(
            ProtocolViolationKind::UnsupportedCapability,
            refname,
        ));
    }
    let mut seen_tokens = BTreeSet::new();
    let mut seen_agent = false;
    let mut requested = Vec::with_capacity(tokens.len());
    for token in tokens {
        if let Err(kind) =
            validate_request_token(token, advertised, &mut seen_tokens, &mut seen_agent)
        {
            return Err(ProtocolRejection::group_a(kind, refname));
        }
        requested.push(token.to_string());
    }
    Ok(requested)
}

fn validate_request_token<'a>(
    token: &'a str,
    advertised: &CapabilitySet,
    seen_tokens: &mut BTreeSet<&'a str>,
    seen_agent: &mut bool,
) -> Result<(), ProtocolViolationKind> {
    if token.len() > MAX_CAPABILITY_TOKEN_BYTES {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    if has_ascii_prefix_ignore_case(token, "push-option") {
        return Err(ProtocolViolationKind::PushOptionsRequested);
    }
    if has_ascii_prefix_ignore_case(token, "version=") {
        return Err(ProtocolViolationKind::UnsupportedProtocolVersion);
    }
    if has_ascii_prefix_ignore_case(token, "object-format=") && token != "object-format=sha1" {
        return Err(ProtocolViolationKind::UnsupportedObjectFormat);
    }
    if !token.bytes().all(is_capability_token_byte) {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    if !seen_tokens.insert(token) {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    let is_agent = if let Some(agent_value) = token.strip_prefix("agent=") {
        if agent_value.is_empty() || *seen_agent {
            return Err(ProtocolViolationKind::UnsupportedCapability);
        }
        *seen_agent = true;
        true
    } else {
        false
    };
    if !is_agent
        && !matches!(
            token,
            "report-status"
                | "report-status-v2"
                | "side-band-64k"
                | "quiet"
                | "atomic"
                | "ofs-delta"
                | "object-format=sha1"
        )
    {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    if is_agent {
        if !advertised.has_agent_capability() {
            return Err(ProtocolViolationKind::UnsupportedCapability);
        }
    } else if !advertised.contains(token) {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    Ok(())
}

fn validate_advertisement_token(token: &str) -> Result<(), ProtocolViolationKind> {
    if token.is_empty() || token.len() > MAX_CAPABILITY_TOKEN_BYTES {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    if has_ascii_prefix_ignore_case(token, "push-option") {
        return Err(ProtocolViolationKind::PushOptionsAdvertised);
    }
    if has_ascii_prefix_ignore_case(token, "version=") {
        return Err(ProtocolViolationKind::UnsupportedProtocolVersion);
    }
    if has_ascii_prefix_ignore_case(token, "object-format=") && token != "object-format=sha1" {
        return Err(ProtocolViolationKind::UnsupportedObjectFormat);
    }
    if !token.bytes().all(is_capability_token_byte) {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    if token == "agent=" {
        return Err(ProtocolViolationKind::UnsupportedCapability);
    }
    Ok(())
}

fn has_ascii_prefix_ignore_case(value: &str, prefix: &str) -> bool {
    let value_bytes = value.as_bytes();
    let prefix_bytes = prefix.as_bytes();
    value_bytes.len() >= prefix_bytes.len()
        && value_bytes[..prefix_bytes.len()].eq_ignore_ascii_case(prefix_bytes)
}

fn is_capability_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'=' | b'/' | b'-')
}

fn printable_ascii(bytes: &[u8]) -> Result<&str, ProtocolRejection> {
    match std::str::from_utf8(bytes) {
        Ok(value) => Ok(value),
        Err(_) => Err(ProtocolRejection::new(
            ProtocolViolationKind::InvalidControlByte,
        )),
    }
}

fn split_single_space_pair(value: &str) -> Option<(&str, &str)> {
    let mut fields = value.split(' ');
    let first = fields.next()?;
    let second = fields.next()?;
    if first.is_empty() || second.is_empty() || fields.next().is_some() {
        return None;
    }
    Some((first, second))
}

/// Closed protocol violation kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolViolationKind {
    MalformedLength,
    LengthBelowFour,
    LineTooLong,
    TruncatedLength,
    TruncatedLine,
    UnexpectedEndOfStream,
    ReadFailed,
    InvalidControlByte,
    UnexpectedNul,
    UnsupportedProtocolVersion,
    UnsupportedObjectFormat,
    DelimiterRejected,
    ResponseEndRejected,
    HeaderLimitExceeded,
    AdvertisementLineLimitExceeded,
    CommandLineLimitExceeded,
    EmptyAdvertisement,
    MalformedAdvertisement,
    MalformedCommand,
    MissingCommand,
    InvalidOid,
    ForbiddenNamespace,
    InvalidRefname,
    UnexpectedRefname,
    DeletionRejected,
    MultipleReferencesRejected,
    PushOptionsAdvertised,
    PushOptionsRequested,
    UnsupportedCapability,
    InvalidExpectedRefname,
    UnsupportedFeature,
}

impl ProtocolViolationKind {
    /// Static snake_case token for this violation kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MalformedLength => "malformed_length",
            Self::LengthBelowFour => "length_below_four",
            Self::LineTooLong => "line_too_long",
            Self::TruncatedLength => "truncated_length",
            Self::TruncatedLine => "truncated_line",
            Self::UnexpectedEndOfStream => "unexpected_end_of_stream",
            Self::ReadFailed => "read_failed",
            Self::InvalidControlByte => "invalid_control_byte",
            Self::UnexpectedNul => "unexpected_nul",
            Self::UnsupportedProtocolVersion => "unsupported_protocol_version",
            Self::UnsupportedObjectFormat => "unsupported_object_format",
            Self::DelimiterRejected => "delimiter_rejected",
            Self::ResponseEndRejected => "response_end_rejected",
            Self::HeaderLimitExceeded => "header_limit_exceeded",
            Self::AdvertisementLineLimitExceeded => "advertisement_line_limit_exceeded",
            Self::CommandLineLimitExceeded => "command_line_limit_exceeded",
            Self::EmptyAdvertisement => "empty_advertisement",
            Self::MalformedAdvertisement => "malformed_advertisement",
            Self::MalformedCommand => "malformed_command",
            Self::MissingCommand => "missing_command",
            Self::InvalidOid => "invalid_oid",
            Self::ForbiddenNamespace => "forbidden_namespace",
            Self::InvalidRefname => "invalid_refname",
            Self::UnexpectedRefname => "unexpected_refname",
            Self::DeletionRejected => "deletion_rejected",
            Self::MultipleReferencesRejected => "multiple_references_rejected",
            Self::PushOptionsAdvertised => "push_options_advertised",
            Self::PushOptionsRequested => "push_options_requested",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::InvalidExpectedRefname => "invalid_expected_refname",
            Self::UnsupportedFeature => "unsupported_feature",
        }
    }
}

impl fmt::Display for ProtocolViolationKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Typed, redacted protocol rejection with an optional audit-safe refname.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtocolRejection {
    kind: ProtocolViolationKind,
    audit_submitted_refname: Option<String>,
}

impl ProtocolRejection {
    fn new(kind: ProtocolViolationKind) -> Self {
        Self {
            kind,
            audit_submitted_refname: None,
        }
    }

    fn group_a(kind: ProtocolViolationKind, refname: &str) -> Self {
        let audit_submitted_refname = match kind {
            ProtocolViolationKind::InvalidOid
            | ProtocolViolationKind::UnsupportedObjectFormat
            | ProtocolViolationKind::ForbiddenNamespace
            | ProtocolViolationKind::InvalidRefname
            | ProtocolViolationKind::UnexpectedRefname
            | ProtocolViolationKind::DeletionRejected
            | ProtocolViolationKind::PushOptionsRequested
            | ProtocolViolationKind::UnsupportedCapability => {
                is_audit_safe_submitted_refname(refname).map(str::to_owned)
            }
            _ => None,
        };
        Self {
            kind,
            audit_submitted_refname,
        }
    }

    fn group_b(kind: ProtocolViolationKind, refname: &str) -> Self {
        Self {
            kind,
            audit_submitted_refname: Some(refname.to_string()),
        }
    }

    pub fn kind(&self) -> ProtocolViolationKind {
        self.kind
    }

    pub fn reason_code(&self) -> GitAuditReasonCode {
        match self.kind {
            ProtocolViolationKind::PushOptionsAdvertised
            | ProtocolViolationKind::PushOptionsRequested => {
                GitAuditReasonCode::PushOptionsRejected
            }
            ProtocolViolationKind::ForbiddenNamespace
            | ProtocolViolationKind::InvalidRefname
            | ProtocolViolationKind::UnexpectedRefname
            | ProtocolViolationKind::DeletionRejected => GitAuditReasonCode::RefnameRejected,
            ProtocolViolationKind::MultipleReferencesRejected => {
                GitAuditReasonCode::MultipleReferencesRejected
            }
            ProtocolViolationKind::MalformedLength
            | ProtocolViolationKind::LengthBelowFour
            | ProtocolViolationKind::LineTooLong
            | ProtocolViolationKind::TruncatedLength
            | ProtocolViolationKind::TruncatedLine
            | ProtocolViolationKind::UnexpectedEndOfStream
            | ProtocolViolationKind::ReadFailed
            | ProtocolViolationKind::InvalidControlByte
            | ProtocolViolationKind::UnexpectedNul
            | ProtocolViolationKind::UnsupportedProtocolVersion
            | ProtocolViolationKind::UnsupportedObjectFormat
            | ProtocolViolationKind::DelimiterRejected
            | ProtocolViolationKind::ResponseEndRejected
            | ProtocolViolationKind::HeaderLimitExceeded
            | ProtocolViolationKind::AdvertisementLineLimitExceeded
            | ProtocolViolationKind::CommandLineLimitExceeded
            | ProtocolViolationKind::EmptyAdvertisement
            | ProtocolViolationKind::MalformedAdvertisement
            | ProtocolViolationKind::MalformedCommand
            | ProtocolViolationKind::MissingCommand
            | ProtocolViolationKind::InvalidOid
            | ProtocolViolationKind::UnsupportedCapability
            | ProtocolViolationKind::InvalidExpectedRefname
            | ProtocolViolationKind::UnsupportedFeature => GitAuditReasonCode::ProtocolViolation,
        }
    }

    pub fn audit_submitted_refname(&self) -> Option<&str> {
        self.audit_submitted_refname.as_deref()
    }
}

impl fmt::Debug for ProtocolRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProtocolRejection")
            .field("kind", &self.kind)
            .field(
                "submitted_refname_present",
                &self.audit_submitted_refname.is_some(),
            )
            .finish()
    }
}

impl fmt::Display for ProtocolRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "receive-pack protocol violation: {}",
            self.kind.as_str()
        )
    }
}

impl std::error::Error for ProtocolRejection {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    use xfeat_secrets::{
        GitAuditAction, GitAuditDecision, GitAuditEvent, GitAuditMetadata, GitAuditResourceType,
    };

    use crate::GitError;

    type TestError = Box<dyn std::error::Error + Send + Sync>;
    type TestResult = Result<(), TestError>;

    const ORGANIZATION_ID: &str = "0190a000-0000-7000-8000-000000000001";
    const REPOSITORY_ID: &str = "0190a000-0000-7000-8000-000000000002";
    const RUN_ID: &str = "0190a000-0000-7000-8000-000000000004";
    const CHANGE_SET_ID: &str = "0190a000-0000-7000-8000-000000000005";
    const EXPECTED_REFNAME: &str = "refs/heads/agent/0190a000-0000-7000-8000-000000000003/0190a000-0000-7000-8000-000000000004/0/repository";
    const OID_ONE: &str = "1111111111111111111111111111111111111111";
    const OID_TWO: &str = "2222222222222222222222222222222222222222";
    const NEW_OID: &str = "0123456789abcdef0123456789abcdef01234567";
    const CANARY_OS_ERROR_SECRET: &str = "CANARY_OS_ERROR_SECRET";

    fn test_error(message: impl Into<String>) -> TestError {
        Box::new(std::io::Error::other(message.into()))
    }

    fn frame(payload: &[u8]) -> Vec<u8> {
        let length = payload.len() + 4;
        assert!(length <= 0xffff);
        let mut output = format!("{length:04x}").into_bytes();
        output.extend_from_slice(payload);
        output
    }

    fn frame_u16(declared_length: u16, payload: &[u8]) -> Vec<u8> {
        let mut output = format!("{declared_length:04x}").into_bytes();
        output.extend_from_slice(payload);
        output
    }

    fn valid_advertisement_line(oid: &str, refname: &str, capability_text: &str) -> Vec<u8> {
        let mut payload = format!("{oid} {refname}").into_bytes();
        payload.push(0);
        payload.extend_from_slice(capability_text.as_bytes());
        payload.push(b'\n');
        frame(&payload)
    }

    fn advertisement_stream(references: &[(&str, &str)], capability_text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        for (index, (oid, refname)) in references.iter().enumerate() {
            if index == 0 {
                output.extend_from_slice(&valid_advertisement_line(oid, refname, capability_text));
            } else {
                output.extend_from_slice(&frame(format!("{oid} {refname}\n").as_bytes()));
            }
        }
        output.extend_from_slice(b"0000");
        output
    }

    fn command_payload(old_oid: &str, new_oid: &str, refname: &str) -> Vec<u8> {
        format!("{old_oid} {new_oid} {refname}").into_bytes()
    }

    fn command_payload_with_capabilities(
        old_oid: &str,
        new_oid: &str,
        refname: &str,
        capability_text: &str,
    ) -> Vec<u8> {
        let mut payload = command_payload(old_oid, new_oid, refname);
        payload.push(0);
        payload.extend_from_slice(capability_text.as_bytes());
        payload
    }

    fn command_request(payload: &[u8]) -> Vec<u8> {
        let mut output = frame(payload);
        output.extend_from_slice(b"0000");
        output
    }

    struct CountingReader {
        data: Vec<u8>,
        position: usize,
        chunk_size: Option<usize>,
        bytes_read: Rc<Cell<usize>>,
    }

    impl CountingReader {
        fn new(data: impl Into<Vec<u8>>) -> Self {
            Self {
                data: data.into(),
                position: 0,
                chunk_size: None,
                bytes_read: Rc::new(Cell::new(0)),
            }
        }

        fn chunked(data: impl Into<Vec<u8>>, chunk_size: usize) -> Self {
            Self {
                data: data.into(),
                position: 0,
                chunk_size: Some(chunk_size.max(1)),
                bytes_read: Rc::new(Cell::new(0)),
            }
        }

        fn bytes_read_handle(&self) -> Rc<Cell<usize>> {
            Rc::clone(&self.bytes_read)
        }

        fn bytes_read(&self) -> usize {
            self.bytes_read.get()
        }

        fn remaining(&self) -> &[u8] {
            &self.data[self.position..]
        }
    }

    impl Read for CountingReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if buffer.is_empty() || self.position >= self.data.len() {
                return Ok(0);
            }
            let available = self.data.len() - self.position;
            let limit = self.chunk_size.unwrap_or(buffer.len()).min(buffer.len());
            let count = limit.min(available);
            buffer[..count].copy_from_slice(&self.data[self.position..self.position + count]);
            self.position += count;
            self.bytes_read.set(self.bytes_read.get() + count);
            Ok(count)
        }
    }

    enum ReadStep {
        Bytes(Vec<u8>),
        Error(ErrorKind),
        Eof,
        OverReport,
    }

    struct ScriptedReader {
        steps: VecDeque<ReadStep>,
    }

    impl ScriptedReader {
        fn new(steps: Vec<ReadStep>) -> Self {
            Self {
                steps: steps.into(),
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                Some(ReadStep::Bytes(bytes)) => {
                    let count = bytes.len().min(buffer.len());
                    buffer[..count].copy_from_slice(&bytes[..count]);
                    if count < bytes.len() {
                        self.steps
                            .push_front(ReadStep::Bytes(bytes[count..].to_vec()));
                    }
                    Ok(count)
                }
                Some(ReadStep::Error(kind)) => Err(io::Error::new(kind, CANARY_OS_ERROR_SECRET)),
                Some(ReadStep::Eof) | None => Ok(0),
                Some(ReadStep::OverReport) => Ok(buffer.len().saturating_add(1)),
            }
        }
    }

    fn expect_ok<T>(result: Result<T, ProtocolRejection>, context: &str) -> Result<T, TestError> {
        match result {
            Ok(value) => Ok(value),
            Err(rejection) => Err(test_error(format!(
                "{context}: unexpected rejection {rejection:?}"
            ))),
        }
    }

    fn expect_rejection<T>(
        result: Result<T, ProtocolRejection>,
        expected: ProtocolViolationKind,
        context: &str,
    ) -> Result<ProtocolRejection, TestError> {
        match result {
            Err(rejection) if rejection.kind() == expected => Ok(rejection),
            Err(rejection) => Err(test_error(format!(
                "{context}: expected {expected:?}, got {rejection:?}"
            ))),
            Ok(_) => Err(test_error(format!(
                "{context}: expected {expected:?}, got Ok"
            ))),
        }
    }

    fn parse_advertisement_counted(
        data: &[u8],
        limits: &PktLineLimits,
    ) -> (
        Result<Advertisement, ProtocolRejection>,
        AdvertisementAccounting,
        usize,
    ) {
        let reader = CountingReader::new(data.to_vec());
        let handle = reader.bytes_read_handle();
        let mut pkt_reader = PktLineReader::new(reader, *limits);
        let (result, accounting) = advertisement_parse_accounted(&mut pkt_reader, limits);
        (result, accounting, handle.get())
    }

    fn admit_counted(
        data: &[u8],
        expected_refname: &str,
        advertised: &CapabilitySet,
        limits: &PktLineLimits,
    ) -> (
        Result<AdmittedReceivePack<CountingReader>, ProtocolRejection>,
        AdmissionAccounting,
        usize,
    ) {
        let reader = CountingReader::new(data.to_vec());
        let handle = reader.bytes_read_handle();
        let (result, accounting) =
            admit_receive_pack_accounted(reader, expected_refname, advertised, limits);
        (result, accounting, handle.get())
    }

    fn assert_audit_event_valid(rejection: &ProtocolRejection) -> TestResult {
        let metadata = GitAuditMetadata {
            repository_id: Some(REPOSITORY_ID.to_string()),
            run_id: Some(RUN_ID.to_string()),
            attempt: Some(0),
            fencing_token: Some(7),
            change_set_id: Some(CHANGE_SET_ID.to_string()),
            expected_refname: Some(EXPECTED_REFNAME.to_string()),
            submitted_refname: rejection.audit_submitted_refname().map(str::to_owned),
            reason_code: Some(rejection.reason_code()),
            ..GitAuditMetadata::default()
        };
        let event = GitAuditEvent {
            organization_id: ORGANIZATION_ID.to_string(),
            action: GitAuditAction::GitGatewayPushReject,
            decision: GitAuditDecision::Deny,
            resource_type: GitAuditResourceType::Repository,
            resource_id: REPOSITORY_ID.to_string(),
            metadata,
        };
        event
            .validate()
            .map_err(|error| test_error(format!("audit event invalid: {error}")))
    }

    fn all_violation_kinds() -> [ProtocolViolationKind; 31] {
        [
            ProtocolViolationKind::MalformedLength,
            ProtocolViolationKind::LengthBelowFour,
            ProtocolViolationKind::LineTooLong,
            ProtocolViolationKind::TruncatedLength,
            ProtocolViolationKind::TruncatedLine,
            ProtocolViolationKind::UnexpectedEndOfStream,
            ProtocolViolationKind::ReadFailed,
            ProtocolViolationKind::InvalidControlByte,
            ProtocolViolationKind::UnexpectedNul,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            ProtocolViolationKind::UnsupportedObjectFormat,
            ProtocolViolationKind::DelimiterRejected,
            ProtocolViolationKind::ResponseEndRejected,
            ProtocolViolationKind::HeaderLimitExceeded,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            ProtocolViolationKind::CommandLineLimitExceeded,
            ProtocolViolationKind::EmptyAdvertisement,
            ProtocolViolationKind::MalformedAdvertisement,
            ProtocolViolationKind::MalformedCommand,
            ProtocolViolationKind::MissingCommand,
            ProtocolViolationKind::InvalidOid,
            ProtocolViolationKind::ForbiddenNamespace,
            ProtocolViolationKind::InvalidRefname,
            ProtocolViolationKind::UnexpectedRefname,
            ProtocolViolationKind::DeletionRejected,
            ProtocolViolationKind::MultipleReferencesRejected,
            ProtocolViolationKind::PushOptionsAdvertised,
            ProtocolViolationKind::PushOptionsRequested,
            ProtocolViolationKind::UnsupportedCapability,
            ProtocolViolationKind::InvalidExpectedRefname,
            ProtocolViolationKind::UnsupportedFeature,
        ]
    }

    #[test]
    fn frame_header_lengths_and_special_frames_map_exactly() -> TestResult {
        let mut data = Vec::new();
        data.extend_from_slice(b"0000");
        data.extend_from_slice(b"0001");
        data.extend_from_slice(b"0002");
        data.extend_from_slice(b"0004");
        data.extend_from_slice(b"0005x");
        data.extend_from_slice(b"000Ahello!");
        let reader = CountingReader::new(data);
        let handle = reader.bytes_read_handle();
        let mut pkt_reader = PktLineReader::new(reader, PktLineLimits::default());
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Flush
        );
        assert_eq!(pkt_reader.bytes_consumed(), 4);
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Delim
        );
        assert_eq!(pkt_reader.bytes_consumed(), 8);
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::ResponseEnd
        );
        assert_eq!(pkt_reader.bytes_consumed(), 12);
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(Vec::new())
        );
        assert_eq!(pkt_reader.bytes_consumed(), 16);
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"x".to_vec())
        );
        assert_eq!(pkt_reader.bytes_consumed(), 21);
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"hello!".to_vec())
        );
        assert_eq!(pkt_reader.bytes_consumed(), 31);
        assert_eq!(handle.get(), 31);
        assert!(pkt_reader.into_inner().remaining().is_empty());

        let rejection = expect_rejection(
            PktLineReader::new(
                CountingReader::new(b"0003".to_vec()),
                PktLineLimits::default(),
            )
            .read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::LengthBelowFour,
            "length three",
        )?;
        assert_eq!(
            rejection.reason_code(),
            GitAuditReasonCode::ProtocolViolation
        );

        let over_limit_reader = CountingReader::new(b"ffff".to_vec());
        let over_limit_handle = over_limit_reader.bytes_read_handle();
        let mut over_limit = PktLineReader::new(over_limit_reader, PktLineLimits::default());
        expect_rejection(
            over_limit.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::LineTooLong,
            "oversized length",
        )?;
        assert_eq!(over_limit.bytes_consumed(), 0);
        assert_eq!(over_limit_handle.get(), 4);

        let max_payload = vec![b'a'; PKT_LINE_MAX_LENGTH - 4];
        let max_frame = frame(&max_payload);
        let mut max_reader =
            PktLineReader::new(CountingReader::new(max_frame), PktLineLimits::default());
        let max_decoded = expect_ok(max_reader.read_frame(PKT_LINE_MAX_LENGTH), "max length")?;
        assert_eq!(max_decoded, PktLineFrame::Data(max_payload));
        assert_eq!(max_reader.bytes_consumed(), PKT_LINE_MAX_LENGTH);
        Ok(())
    }

    #[test]
    fn frame_rejects_malformed_length_and_truncated_input() -> TestResult {
        for malformed in [b"zzzz", b"00g0", b"000 ", b"+001", b"-001", b"\x80001"] {
            let reader = CountingReader::new(malformed.to_vec());
            let handle = reader.bytes_read_handle();
            let mut pkt_reader = PktLineReader::new(reader, PktLineLimits::default());
            expect_rejection(
                pkt_reader.read_frame(PKT_LINE_MAX_LENGTH),
                ProtocolViolationKind::MalformedLength,
                "malformed length",
            )?;
            assert_eq!(pkt_reader.bytes_consumed(), 0);
            assert_eq!(handle.get(), 4);
        }
        for header in [&b""[..], b"0", b"00", b"000"] {
            let reader = CountingReader::new(header.to_vec());
            let handle = reader.bytes_read_handle();
            let mut pkt_reader = PktLineReader::new(reader, PktLineLimits::default());
            let expected = if header.is_empty() {
                ProtocolViolationKind::UnexpectedEndOfStream
            } else {
                ProtocolViolationKind::TruncatedLength
            };
            expect_rejection(
                pkt_reader.read_frame(PKT_LINE_MAX_LENGTH),
                expected,
                "truncated header",
            )?;
            assert_eq!(pkt_reader.bytes_consumed(), 0);
            assert_eq!(handle.get(), header.len());
        }
        let truncated_reader = CountingReader::new(b"0008abc".to_vec());
        let truncated_handle = truncated_reader.bytes_read_handle();
        let mut truncated = PktLineReader::new(truncated_reader, PktLineLimits::default());
        expect_rejection(
            truncated.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::TruncatedLine,
            "truncated payload",
        )?;
        assert_eq!(truncated.bytes_consumed(), 0);
        assert_eq!(truncated_handle.get(), 7);
        Ok(())
    }

    #[test]
    fn frame_enforces_line_and_cumulative_header_limits_before_payload_read() -> TestResult {
        let reader = CountingReader::new(b"0010".to_vec());
        let handle = reader.bytes_read_handle();
        let limits = PktLineLimits {
            max_line_bytes: 15,
            ..PktLineLimits::default()
        };
        let mut pkt_reader = PktLineReader::new(reader, limits);
        expect_rejection(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::LineTooLong,
            "configured line limit",
        )?;
        assert_eq!(handle.get(), 4);

        let mut own_limit = PktLineReader::new(
            CountingReader::new(b"0008abcd".to_vec()),
            PktLineLimits::default(),
        );
        expect_rejection(
            own_limit.read_frame(7),
            ProtocolViolationKind::LineTooLong,
            "requested line limit",
        )?;
        let mut own_limit_exact = PktLineReader::new(
            CountingReader::new(b"0008abcd".to_vec()),
            PktLineLimits::default(),
        );
        assert_eq!(
            own_limit_exact.read_frame(8)?,
            PktLineFrame::Data(b"abcd".to_vec())
        );
        assert_eq!(own_limit_exact.bytes_consumed(), 8);

        let mut clamped = PktLineReader::new(
            CountingReader::new(b"ffff".to_vec()),
            PktLineLimits {
                max_line_bytes: usize::MAX,
                max_header_bytes: usize::MAX,
                ..PktLineLimits::default()
            },
        );
        expect_rejection(
            clamped.read_frame(usize::MAX),
            ProtocolViolationKind::LineTooLong,
            "hard clamped line limit",
        )?;

        let header_limited_reader = CountingReader::new(b"0005x0000".to_vec());
        let header_limited_handle = header_limited_reader.bytes_read_handle();
        let mut header_limited = PktLineReader::new(
            header_limited_reader,
            PktLineLimits {
                max_header_bytes: 8,
                ..PktLineLimits::default()
            },
        );
        assert_eq!(
            header_limited.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"x".to_vec())
        );
        assert_eq!(header_limited.bytes_consumed(), 5);
        expect_rejection(
            header_limited.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::HeaderLimitExceeded,
            "cumulative special limit",
        )?;
        assert_eq!(header_limited.bytes_consumed(), 5);
        assert_eq!(header_limited_handle.get(), 9);

        let mut header_exact = PktLineReader::new(
            CountingReader::new(b"0005x0000".to_vec()),
            PktLineLimits {
                max_header_bytes: 9,
                ..PktLineLimits::default()
            },
        );
        assert_eq!(
            header_exact.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"x".to_vec())
        );
        assert_eq!(
            header_exact.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Flush
        );
        assert_eq!(header_exact.bytes_consumed(), 9);

        let data_header_limited_reader = CountingReader::new(b"0008".to_vec());
        let data_header_limited_handle = data_header_limited_reader.bytes_read_handle();
        let mut data_header_limited = PktLineReader::new(
            data_header_limited_reader,
            PktLineLimits {
                max_header_bytes: 7,
                ..PktLineLimits::default()
            },
        );
        expect_rejection(
            data_header_limited.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::HeaderLimitExceeded,
            "data header limit before payload",
        )?;
        assert_eq!(data_header_limited_handle.get(), 4);

        let mut special_not_line_limited = PktLineReader::new(
            CountingReader::new(b"0000".to_vec()),
            PktLineLimits {
                max_line_bytes: 0,
                ..PktLineLimits::default()
            },
        );
        assert_eq!(special_not_line_limited.read_frame(0)?, PktLineFrame::Flush);
        let mut empty_data_line_limited = PktLineReader::new(
            CountingReader::new(b"0004".to_vec()),
            PktLineLimits::default(),
        );
        expect_rejection(
            empty_data_line_limited.read_frame(3),
            ProtocolViolationKind::LineTooLong,
            "empty data line still line limited",
        )?;
        Ok(())
    }

    #[test]
    fn reader_uses_exact_reads_without_read_ahead_or_panic() -> TestResult {
        let mut data = Vec::new();
        data.extend_from_slice(&frame(b"hello\n"));
        data.extend_from_slice(b"0004");
        data.extend_from_slice(b"PACK");
        let reader = CountingReader::chunked(data, 1);
        let handle = reader.bytes_read_handle();
        let mut pkt_reader = PktLineReader::new(reader, PktLineLimits::default());
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"hello\n".to_vec())
        );
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(Vec::new())
        );
        assert_eq!(pkt_reader.bytes_consumed(), 14);
        assert_eq!(handle.get(), 14);
        let inner = pkt_reader.into_inner();
        assert_eq!(inner.remaining(), b"PACK");

        let stream_end_reader = CountingReader::new(Vec::new());
        let stream_end_handle = stream_end_reader.bytes_read_handle();
        let mut stream_end = PktLineReader::new(stream_end_reader, PktLineLimits::default());
        expect_rejection(
            stream_end.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::UnexpectedEndOfStream,
            "empty stream",
        )?;
        assert_eq!(stream_end_handle.get(), 0);

        let partial_reader = CountingReader::chunked(b"0005x".to_vec(), 2);
        let mut partial = PktLineReader::new(partial_reader, PktLineLimits::default());
        assert_eq!(
            partial.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"x".to_vec())
        );
        Ok(())
    }

    #[test]
    fn frame_rejects_control_nul_and_handles_uppercase_hex() -> TestResult {
        let raw_payload = vec![0_u8, b'\r', b'\n', 0x7f, 0x80, 0xff];
        let data = frame(&raw_payload);
        let mut pkt_reader =
            PktLineReader::new(CountingReader::new(data), PktLineLimits::default());
        assert_eq!(
            pkt_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(raw_payload)
        );
        let uppercase = b"000AHELLO!".to_vec();
        let mut uppercase_reader =
            PktLineReader::new(CountingReader::new(uppercase), PktLineLimits::default());
        assert_eq!(
            uppercase_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"HELLO!".to_vec())
        );
        let rejection = expect_rejection(
            PktLineReader::new(
                CountingReader::new(b"00G4".to_vec()),
                PktLineLimits::default(),
            )
            .read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::MalformedLength,
            "mixed hex malformed",
        )?;
        assert_eq!(
            rejection.to_string(),
            "receive-pack protocol violation: malformed_length"
        );
        assert_eq!(
            format!("{rejection:?}"),
            "ProtocolRejection { kind: MalformedLength, submitted_refname_present: false }"
        );
        Ok(())
    }

    #[test]
    fn reader_maps_io_failure_fail_closed_without_raw_error_text() -> TestResult {
        for kind in [
            ErrorKind::Other,
            ErrorKind::WouldBlock,
            ErrorKind::BrokenPipe,
            ErrorKind::UnexpectedEof,
        ] {
            let mut pkt_reader = PktLineReader::new(
                ScriptedReader::new(vec![ReadStep::Error(kind)]),
                PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                pkt_reader.read_frame(PKT_LINE_MAX_LENGTH),
                ProtocolViolationKind::ReadFailed,
                "header first byte error",
            )?;
            assert_eq!(
                rejection.reason_code(),
                GitAuditReasonCode::ProtocolViolation
            );
            assert!(rejection.audit_submitted_refname().is_none());
            assert_eq!(pkt_reader.bytes_consumed(), 0);
            for formatted in [
                format!("{rejection:?}"),
                format!("{rejection:#?}"),
                rejection.to_string(),
                GitError::ProtocolViolation(rejection.clone()).to_string(),
                format!("{:?}", GitError::ProtocolViolation(rejection)),
            ] {
                assert!(!formatted.contains(CANARY_OS_ERROR_SECRET));
            }
        }
        for partial in [vec![b'0'], b"00".to_vec(), b"000".to_vec()] {
            let steps = vec![
                ReadStep::Bytes(partial.clone()),
                ReadStep::Error(ErrorKind::Other),
            ];
            let mut pkt_reader =
                PktLineReader::new(ScriptedReader::new(steps), PktLineLimits::default());
            expect_rejection(
                pkt_reader.read_frame(PKT_LINE_MAX_LENGTH),
                ProtocolViolationKind::ReadFailed,
                "partial header error",
            )?;
            assert_eq!(pkt_reader.bytes_consumed(), 0);
        }
        let mut mid_payload = PktLineReader::new(
            ScriptedReader::new(vec![
                ReadStep::Bytes(b"0008".to_vec()),
                ReadStep::Bytes(b"ab".to_vec()),
                ReadStep::Error(ErrorKind::BrokenPipe),
            ]),
            PktLineLimits::default(),
        );
        expect_rejection(
            mid_payload.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::ReadFailed,
            "payload error",
        )?;
        assert_eq!(mid_payload.bytes_consumed(), 0);

        let mut interrupted_success = Vec::new();
        for _ in 0..MAX_INTERRUPTED_RETRIES_PER_READ {
            interrupted_success.push(ReadStep::Error(ErrorKind::Interrupted));
        }
        interrupted_success.push(ReadStep::Bytes(b"0004".to_vec()));
        let mut retried = PktLineReader::new(
            ScriptedReader::new(interrupted_success),
            PktLineLimits::default(),
        );
        assert_eq!(
            retried.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(Vec::new())
        );
        assert_eq!(retried.bytes_consumed(), 4);

        let mut interrupted_over = Vec::new();
        for _ in 0..=MAX_INTERRUPTED_RETRIES_PER_READ {
            interrupted_over.push(ReadStep::Error(ErrorKind::Interrupted));
        }
        interrupted_over.push(ReadStep::Bytes(b"0004".to_vec()));
        let mut over_retry = PktLineReader::new(
            ScriptedReader::new(interrupted_over),
            PktLineLimits::default(),
        );
        expect_rejection(
            over_retry.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::ReadFailed,
            "interrupted retry cap",
        )?;
        assert_eq!(over_retry.bytes_consumed(), 0);

        let mut reset_steps = Vec::new();
        for _ in 0..MAX_INTERRUPTED_RETRIES_PER_READ {
            reset_steps.push(ReadStep::Error(ErrorKind::Interrupted));
        }
        reset_steps.push(ReadStep::Bytes(b"00".to_vec()));
        for _ in 0..MAX_INTERRUPTED_RETRIES_PER_READ {
            reset_steps.push(ReadStep::Error(ErrorKind::Interrupted));
        }
        reset_steps.push(ReadStep::Bytes(b"04".to_vec()));
        let mut reset_reader =
            PktLineReader::new(ScriptedReader::new(reset_steps), PktLineLimits::default());
        assert_eq!(
            reset_reader.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(Vec::new())
        );

        let mut short_reads = PktLineReader::new(
            ScriptedReader::new(vec![
                ReadStep::Bytes(b"00".to_vec()),
                ReadStep::Bytes(b"04".to_vec()),
            ]),
            PktLineLimits::default(),
        );
        assert_eq!(
            short_reads.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(Vec::new())
        );

        let mut over_report = PktLineReader::new(
            ScriptedReader::new(vec![ReadStep::OverReport]),
            PktLineLimits::default(),
        );
        expect_rejection(
            over_report.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::ReadFailed,
            "defensive over-report",
        )?;

        let mut prior_counted = PktLineReader::new(
            ScriptedReader::new(vec![
                ReadStep::Bytes(b"0004".to_vec()),
                ReadStep::Error(ErrorKind::Other),
            ]),
            PktLineLimits::default(),
        );
        assert_eq!(
            prior_counted.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(Vec::new())
        );
        expect_rejection(
            prior_counted.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::ReadFailed,
            "error after accepted frame",
        )?;
        assert_eq!(prior_counted.bytes_consumed(), 4);

        let mut command_stream =
            command_request(&command_payload(ZERO_OID, NEW_OID, EXPECTED_REFNAME));
        let pack_reader = ScriptedReader::new(vec![
            ReadStep::Bytes(command_stream.clone()),
            ReadStep::Bytes(b"PACK".to_vec()),
            ReadStep::Eof,
        ]);
        let admitted = expect_ok(
            admit_receive_pack(
                pack_reader,
                EXPECTED_REFNAME,
                &CapabilitySet::gateway_default(),
                &PktLineLimits::default(),
            ),
            "admission before pack error",
        )?;
        let command_frame_length =
            frame(&command_payload(ZERO_OID, NEW_OID, EXPECTED_REFNAME)).len();
        assert_eq!(admitted.header_bytes(), command_frame_length + 4);
        let mut pack_stream = admitted.into_pack_stream();
        let mut buffer = [0_u8; 8];
        let count = pack_stream.read(&mut buffer)?;
        assert_eq!(&buffer[..count], b"PACK");
        assert_eq!(pack_stream.bytes_read(), 4);

        let mut failing_stream =
            command_request(&command_payload(ZERO_OID, NEW_OID, EXPECTED_REFNAME));
        failing_stream.truncate(failing_stream.len());
        let mut failing_steps = vec![ReadStep::Bytes(failing_stream)];
        failing_steps.push(ReadStep::Error(ErrorKind::BrokenPipe));
        let failing_reader = ScriptedReader::new(failing_steps);
        let admitted = expect_ok(
            admit_receive_pack(
                failing_reader,
                EXPECTED_REFNAME,
                &CapabilitySet::gateway_default(),
                &PktLineLimits::default(),
            ),
            "admission before raw pack error",
        )?;
        let mut pack_stream = admitted.into_pack_stream();
        match pack_stream.read(&mut buffer) {
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                assert!(error.to_string().contains(CANARY_OS_ERROR_SECRET));
            }
            Ok(_) => return Err(test_error("raw pack error was swallowed")),
        }
        assert_eq!(pack_stream.bytes_read(), 0);

        let mut failing_command_steps = vec![ReadStep::Error(ErrorKind::Other)];
        failing_command_steps.push(ReadStep::Bytes(b"0000".to_vec()));
        let (result, accounting) = admit_receive_pack_accounted(
            ScriptedReader::new(failing_command_steps),
            EXPECTED_REFNAME,
            &CapabilitySet::gateway_default(),
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::ReadFailed,
            "command header error",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        command_stream.clear();
        Ok(())
    }

    #[test]
    fn read_frame_commits_codec_frames_while_phase_parsers_commit_only_accepted_grammar_frames()
    -> TestResult {
        let version_frame = frame(b"version 1\n");
        assert_eq!(version_frame, b"000eversion 1\n");
        let mut codec = PktLineReader::new(
            CountingReader::new(version_frame.clone()),
            PktLineLimits::default(),
        );
        assert_eq!(
            codec.read_frame(PKT_LINE_MAX_LENGTH)?,
            PktLineFrame::Data(b"version 1\n".to_vec())
        );
        assert_eq!(codec.bytes_consumed(), 14);

        let (advertisement_result, advertisement_accounting, physical) =
            parse_advertisement_counted(&version_frame, &PktLineLimits::default());
        expect_rejection(
            advertisement_result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "advert version",
        )?;
        assert_eq!(advertisement_accounting.bytes_consumed, 0);
        assert_eq!(advertisement_accounting.data_lines_seen, 0);
        assert_eq!(physical, 14);

        let mut accepted_then_rejected = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let first_line_length = accepted_then_rejected.len();
        accepted_then_rejected.extend_from_slice(&version_frame);
        let (result, accounting, physical) =
            parse_advertisement_counted(&accepted_then_rejected, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "second advert line",
        )?;
        assert_eq!(accounting.bytes_consumed, first_line_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_line_length + 14);

        let accepted_advertisement = advertisement_stream(&[(OID_ONE, "refs/heads/main")], "");
        let line_length = frame(format!("{OID_ONE} refs/heads/main\0\n").as_bytes()).len();
        let (advertisement_result, accounting, physical) =
            parse_advertisement_counted(&accepted_advertisement, &PktLineLimits::default());
        let parsed = expect_ok(advertisement_result, "accepted advert")?;
        assert_eq!(parsed.references().len(), 1);
        assert_eq!(accounting.bytes_consumed, line_length + 4);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, line_length + 4);

        let malformed_command = frame(b"malformed-command\n");
        let (result, accounting, physical) = admit_counted(
            &malformed_command,
            EXPECTED_REFNAME,
            &CapabilitySet::gateway_default(),
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::MalformedCommand,
            "malformed command",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, malformed_command.len());

        let command_line =
            command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, "report-status");
        let command_frame = frame(&command_line);
        let mut accepted_request = command_frame.clone();
        accepted_request.extend_from_slice(&command_frame);
        let (result, accounting, physical) = admit_counted(
            &accepted_request,
            EXPECTED_REFNAME,
            &CapabilitySet::gateway_default(),
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::MultipleReferencesRejected,
            "second command",
        )?;
        assert_eq!(accounting.bytes_consumed, command_frame.len());
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, command_frame.len() + 4);

        let mut accepted_command_flush = command_request(&command_line);
        accepted_command_flush.extend_from_slice(b"PACK");
        let (result, accounting, physical) = admit_counted(
            &accepted_command_flush,
            EXPECTED_REFNAME,
            &CapabilitySet::gateway_default(),
            &PktLineLimits::default(),
        );
        let admitted = expect_ok(result, "accepted command")?;
        assert_eq!(admitted.header_bytes(), command_frame.len() + 4);
        assert_eq!(accounting.bytes_consumed, command_frame.len() + 4);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, command_frame.len() + 4);

        let (result, accounting, physical) = admit_counted(
            b"0000",
            EXPECTED_REFNAME,
            &CapabilitySet::gateway_default(),
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::MissingCommand,
            "missing command",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);
        Ok(())
    }

    #[test]
    fn advertisement_parses_real_git_shape_and_empty_repository_pseudo_reference() -> TestResult {
        let capability_text = "report-status report-status-v2 delete-refs side-band-64k quiet atomic ofs-delta object-format=sha1 agent=git/2.98.0-Darwin";
        let references = [
            (OID_ONE, "refs/heads/main"),
            (OID_TWO, "refs/tags/v0.1.1"),
            (OID_ONE, "refs/remotes/origin/HEAD"),
            (OID_TWO, "refs/stash"),
        ];
        let mut stream = advertisement_stream(&references, capability_text);
        stream.extend_from_slice(b"PACK");
        let mut reader = CountingReader::new(stream.clone());
        let parsed = Advertisement::parse(&mut reader, &PktLineLimits::default())?;
        assert_eq!(parsed.references().len(), 4);
        for (index, (oid, refname)) in references.iter().enumerate() {
            assert_eq!(parsed.references()[index].oid, *oid);
            assert_eq!(parsed.references()[index].refname, *refname);
        }
        let expected_tokens = vec![
            "agent=git/2.98.0-Darwin",
            "atomic",
            "delete-refs",
            "object-format=sha1",
            "ofs-delta",
            "quiet",
            "report-status",
            "report-status-v2",
            "side-band-64k",
        ];
        assert_eq!(
            parsed.capabilities().tokens().collect::<Vec<&str>>(),
            expected_tokens
        );
        assert_eq!(reader.remaining(), b"PACK");
        let expected_length: usize = references
            .iter()
            .enumerate()
            .map(|(index, (oid, refname))| {
                if index == 0 {
                    frame(format!("{oid} {refname}\0{capability_text}\n").as_bytes()).len()
                } else {
                    frame(format!("{oid} {refname}\n").as_bytes()).len()
                }
            })
            .sum::<usize>()
            + 4;
        assert_eq!(reader.bytes_read(), expected_length);

        let pseudo_stream = advertisement_stream(&[(ZERO_OID, "capabilities^{}")], "report-status");
        let mut pseudo_slice = pseudo_stream.as_slice();
        let pseudo = Advertisement::parse(&mut pseudo_slice, &PktLineLimits::default())?;
        assert_eq!(pseudo.references().len(), 1);
        assert_eq!(pseudo.references()[0].oid, ZERO_OID);
        assert_eq!(pseudo.references()[0].refname, "capabilities^{}");
        assert_eq!(
            pseudo.capabilities().tokens().collect::<Vec<&str>>(),
            vec!["report-status"]
        );

        let mut empty_capabilities_stream =
            frame(b"0000000000000000000000000000000000000000 capabilities^{}\0\n");
        empty_capabilities_stream.extend_from_slice(b"0000");
        let mut empty_capabilities_slice = empty_capabilities_stream.as_slice();
        let empty_capabilities =
            Advertisement::parse(&mut empty_capabilities_slice, &PktLineLimits::default())?;
        assert!(empty_capabilities.capabilities().tokens().next().is_none());

        let (result, accounting, physical) =
            parse_advertisement_counted(b"0000", &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::EmptyAdvertisement,
            "empty advertisement",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);

        let mut stream_end_stream = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let line_length = stream_end_stream.len();
        stream_end_stream.extend_from_slice(b"000");
        let (result, accounting, physical) =
            parse_advertisement_counted(&stream_end_stream, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::TruncatedLength,
            "truncated flush",
        )?;
        assert_eq!(accounting.bytes_consumed, line_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, line_length + 3);

        let valid_line_no_flush = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let line_length = valid_line_no_flush.len();
        let (result, accounting, physical) =
            parse_advertisement_counted(&valid_line_no_flush, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "eof before flush",
        )?;
        assert_eq!(accounting.bytes_consumed, line_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, line_length);

        for (payload, expected) in [
            (
                format!("{OID_ONE} refs/heads/main\0"),
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (
                format!("{OID_ONE} refs/heads/main\0\0\n"),
                ProtocolViolationKind::UnexpectedNul,
            ),
            (
                format!("{OID_ONE} refs/heads/main\n"),
                ProtocolViolationKind::MalformedAdvertisement,
            ),
        ] {
            let stream = frame(payload.as_bytes());
            let (result, accounting, physical) =
                parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(result, expected, "malformed advertisement first line")?;
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(physical, stream.len());
        }
        Ok(())
    }

    #[test]
    fn advertisement_rejects_unsupported_versions_and_object_formats() -> TestResult {
        let versions = [
            b"version 1\n".as_slice(),
            b"version 2\n",
            b"version 3\n",
            b"version 0\n",
            b"version 10\n",
            b"version 99\n",
            b"version\n",
            b"version \n",
            b"version=1\n",
            b"version=2\n",
            b"version 1 extra\n",
            b"version foo\n",
            b"version 1\0caps\n",
            b"version 1\0bad!\n",
        ];
        for payload in versions {
            let mut stream = frame(payload);
            stream.extend_from_slice(b"0000");
            let (result, accounting, physical) =
                parse_advertisement_counted(&stream, &PktLineLimits::default());
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::UnsupportedProtocolVersion,
                "version advertisement",
            )?;
            assert_eq!(
                rejection.reason_code(),
                GitAuditReasonCode::ProtocolViolation
            );
            assert!(rejection.audit_submitted_refname().is_none());
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, frame(payload).len());
        }
        for payload in [b"version 1".as_slice(), b"version 1\0caps"] {
            let stream = frame(payload);
            let (result, accounting, physical) =
                parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::MalformedAdvertisement,
                "version missing LF",
            )?;
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(physical, stream.len());
        }
        for payload in [
            b"version 1\n\n".as_slice(),
            b"version 1\r\n",
            b"version 1\rcaps\n",
            b"version\t1\n",
            b"version 1\x7f\n",
            b"version 1\x80\n",
        ] {
            let stream = frame(payload);
            let (result, accounting, _) =
                parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::InvalidControlByte,
                "version control",
            )?;
            assert_eq!(accounting.bytes_consumed, 0);
        }
        let double_nul = frame(b"version 1\0\0\n");
        let (result, _, _) = parse_advertisement_counted(&double_nul, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedNul,
            "version double nul",
        )?;

        let zero_line_limit = parse_advertisement_counted(
            &frame(b"version 1\n"),
            &PktLineLimits {
                max_advertisement_lines: 0,
                ..PktLineLimits::default()
            },
        );
        expect_rejection(
            zero_line_limit.0,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            "line limit zero",
        )?;
        assert_eq!(zero_line_limit.1.bytes_consumed, 0);
        assert_eq!(zero_line_limit.2, 4);

        for payload in [b"HEAD\n".as_slice(), b"version1\n", b"Version 1\n"] {
            let stream = frame(payload);
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::MalformedAdvertisement,
                "no-nul non-version",
            )?;
        }
        let no_nul_control = frame(b"HEAD\r\n");
        let (result, _, _) =
            parse_advertisement_counted(&no_nul_control, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::InvalidControlByte,
            "no-nul control",
        )?;

        let first_line = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let first_line_length = first_line.len();
        let mut later_version = first_line.clone();
        later_version.extend_from_slice(&frame(b"version 1\n"));
        later_version.extend_from_slice(b"0000");
        let (result, accounting, physical) =
            parse_advertisement_counted(&later_version, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "later version line",
        )?;
        assert_eq!(accounting.bytes_consumed, first_line_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_line_length + 14);

        let mut later_nul_version = first_line.clone();
        let later_nul_frame = frame(b"version 1\0caps\n");
        assert_eq!(later_nul_frame.len(), 19);
        later_nul_version.extend_from_slice(&later_nul_frame);
        let (result, accounting, physical) =
            parse_advertisement_counted(&later_nul_version, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedNul,
            "later nul version",
        )?;
        assert_eq!(accounting.bytes_consumed, first_line_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_line_length + later_nul_frame.len());

        let version_capability =
            frame(format!("{OID_ONE} refs/heads/main\0version=1\n").as_bytes());
        let (result, accounting, physical) =
            parse_advertisement_counted(&version_capability, &PktLineLimits::default());
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "version cap",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(physical, version_capability.len());

        let truncated_version = b"000eversion 1";
        assert_eq!(truncated_version.len(), 13);
        let (result, accounting, physical) =
            parse_advertisement_counted(truncated_version, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::TruncatedLine,
            "truncated version",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(physical, 13);

        let short_declared = b"000aversion 1";
        assert_eq!(short_declared.len(), 13);
        let short_reader = CountingReader::new(short_declared.to_vec());
        let short_handle = short_reader.bytes_read_handle();
        let mut short_pkt_reader = PktLineReader::new(short_reader, PktLineLimits::default());
        let (result, accounting) =
            advertisement_parse_accounted(&mut short_pkt_reader, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::MalformedAdvertisement,
            "short declared version",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(short_handle.get(), 10);
        let short_inner = short_pkt_reader.into_inner();
        assert_eq!(short_inner.position, 10);
        assert_eq!(short_inner.remaining(), b"n 1");

        let oversized = b"fff1".to_vec();
        let (result, accounting, physical) =
            parse_advertisement_counted(&oversized, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "oversized declared version",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(physical, 4);

        let sixty_four_lower = "a".repeat(64);
        let sixty_four_upper = "A".repeat(64);
        for oid in [sixty_four_lower, sixty_four_upper] {
            let stream = frame(format!("{oid} refs/heads/main\0\n").as_bytes());
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::UnsupportedObjectFormat,
                "64 hex object format",
            )?;
        }
        let mut mixed_64 = "a".repeat(64);
        mixed_64.replace_range(0..1, "A");
        let stream = frame(format!("{mixed_64} refs/heads/main\0\n").as_bytes());
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedObjectFormat,
            "mixed 64 hex",
        )?;
        let mut mixed_40 = "A".repeat(40);
        mixed_40.replace_range(1..2, "a");
        let stream = frame(format!("{mixed_40} refs/heads/main\0\n").as_bytes());
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        expect_rejection(result, ProtocolViolationKind::InvalidOid, "uppercase oid")?;
        let uppercase_40 = "A".repeat(40);
        let stream = frame(format!("{uppercase_40} refs/heads/main\0\n").as_bytes());
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::InvalidOid,
            "uppercase oid only",
        )?;
        for oid in [
            "a".repeat(39),
            "a".repeat(41),
            format!("{}g", "a".repeat(39)),
        ] {
            let stream = frame(format!("{oid} refs/heads/main\0\n").as_bytes());
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(result, ProtocolViolationKind::InvalidOid, "malformed oid")?;
        }
        for capability_text in [
            "object-format=sha256",
            "OBJECT-FORMAT=sha1",
            "object-format=SHA1",
        ] {
            let stream =
                frame(format!("{OID_ONE} refs/heads/main\0{capability_text}\n").as_bytes());
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::UnsupportedObjectFormat,
                "object format cap",
            )?;
        }
        let mut accepted =
            frame(format!("{OID_ONE} refs/heads/main\0object-format=sha1\n").as_bytes());
        accepted.extend_from_slice(b"0000");
        let (result, _, _) = parse_advertisement_counted(&accepted, &PktLineLimits::default());
        let _ = expect_ok(result, "sha1 caps")?;
        let accepted_payload = format!("{OID_ONE} refs/heads/main\0\n");
        let (result, _, _) = parse_advertisement_counted(
            &frame(accepted_payload.as_bytes()),
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "missing flush",
        )?;
        Ok(())
    }

    #[test]
    fn advertisement_refname_grammar_matches_contract() -> TestResult {
        let accepted_reference_names = [
            "refs/heads/main",
            "refs/heads/backup/main-before-104",
            "refs/heads/Feature/Upper.Case",
            "refs/tags/v0.1.1",
            "refs/tags/v1^{}",
            "refs/tags/annotated/nested^{}",
            "refs/notes/commits",
            "refs/pull/12/head",
            "refs/merge-requests/7/head",
            "refs/remotes/origin/HEAD",
            "refs/stash",
            "refs/tags",
            "refs/notes",
            "refs/custom/Anything",
        ];
        for refname in accepted_reference_names {
            assert!(is_advertisement_refname(refname), "should accept {refname}");
            let stream = advertisement_stream(&[(OID_ONE, refname)], "");
            let mut slice = stream.as_slice();
            let parsed = Advertisement::parse(&mut slice, &PktLineLimits::default())?;
            assert_eq!(parsed.references()[0].refname, refname);
        }
        let base_255 = format!("refs/heads/{}", "a".repeat(244));
        assert_eq!(base_255.len(), 255);
        assert!(is_advertisement_refname(&base_255));
        let mut peeled_255_base = format!("refs/tags/{}", "b".repeat(242));
        assert_eq!(peeled_255_base.len(), 252);
        peeled_255_base.push_str("^{}");
        assert_eq!(peeled_255_base.len(), 255);
        assert!(is_advertisement_refname(&peeled_255_base));
        let base_256 = format!("refs/heads/{}", "a".repeat(245));
        assert_eq!(base_256.len(), 256);
        assert!(!is_advertisement_refname(&base_256));
        let mut peeled_256 = format!("refs/tags/{}", "b".repeat(243));
        peeled_256.push_str("^{}");
        assert_eq!(peeled_256.len(), 256);
        assert!(!is_advertisement_refname(&peeled_256));

        let rejected_reference_names = [
            "",
            "HEAD",
            "refs/",
            "/refs/heads/x",
            "refs//heads/x",
            "refs/heads/../x",
            "refs/heads/x.lock",
            "refs/heads/.hidden/x",
            "refs/heads/x.",
            "refs/heads/x y",
            "refs/heads/x@y",
            "refs/heads/x~1",
            "refs/heads/x^1",
            "refs/heads/x:y",
            "refs/heads/x?y",
            "refs/heads/x*y",
            "refs/heads/x[0]",
            "refs/heads/x\\y",
            "refs/heads/x=y",
            "refs/tags/v1^{}^{}",
            "refs/tags/v1^{",
        ];
        for refname in rejected_reference_names {
            assert!(
                !is_advertisement_refname(refname),
                "should reject {refname}"
            );
        }
        assert!(!is_advertisement_refname(&format!(
            "refs/heads/x{}",
            '\u{80}'
        )));
        assert!(!is_advertisement_refname("refs/heads/x\t"));

        for (payload, expected) in [
            (
                format!("{OID_ONE} HEAD\0\n"),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                format!("{ZERO_OID} HEAD\0\n"),
                ProtocolViolationKind::InvalidOid,
            ),
            (
                format!("{OID_ONE} refs/heads/x@y\0\n"),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                format!("{ZERO_OID} refs/heads/main\0\n"),
                ProtocolViolationKind::InvalidOid,
            ),
            (
                format!("{OID_ONE} {base_256}\0\n"),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                format!("{OID_ONE} {peeled_256}\0\n"),
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                format!("{OID_ONE} refs/heads/x y\0\n"),
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (
                format!("{OID_ONE} refs/heads/x\ty\0\n"),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                "capabilities^{}\n".to_string(),
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (
                format!("{OID_ONE} capabilities^{{}}\0\n"),
                ProtocolViolationKind::MalformedAdvertisement,
            ),
            (
                "not-hex capabilities^{}\0\n".to_string(),
                ProtocolViolationKind::InvalidOid,
            ),
        ] {
            let stream = frame(payload.as_bytes());
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(result, expected, "refname rejection kind")?;
        }
        let sixty_four = "a".repeat(64);
        let pseudo_sha256 = frame(format!("{sixty_four} capabilities^{{}}\0\n").as_bytes());
        let (result, _, _) = parse_advertisement_counted(&pseudo_sha256, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedObjectFormat,
            "pseudo sha256",
        )?;

        let mut pseudo_then_reference =
            frame(format!("{ZERO_OID} capabilities^{{}}\0\n").as_bytes());
        pseudo_then_reference
            .extend_from_slice(&frame(format!("{OID_ONE} refs/heads/main\n").as_bytes()));
        let (result, accounting, _) =
            parse_advertisement_counted(&pseudo_then_reference, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::MalformedAdvertisement,
            "pseudo then reference",
        )?;
        assert_eq!(accounting.data_lines_seen, 1);

        let mut pseudo_then_malformed_oid =
            frame(format!("{ZERO_OID} capabilities^{{}}\0\n").as_bytes());
        pseudo_then_malformed_oid.extend_from_slice(&frame(
            format!("{OID_ONE}HEAD refs/heads/main\n").as_bytes(),
        ));
        let (result, _, _) =
            parse_advertisement_counted(&pseudo_then_malformed_oid, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::InvalidOid,
            "pseudo then malformed oid",
        )?;

        let mut pseudo_then_version = frame(format!("{ZERO_OID} capabilities^{{}}\0\n").as_bytes());
        pseudo_then_version.extend_from_slice(&frame(b"version 1\n"));
        let (result, _, _) =
            parse_advertisement_counted(&pseudo_then_version, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "pseudo then version",
        )?;

        let mut later_pseudo = frame(format!("{OID_ONE} refs/heads/main\0\n").as_bytes());
        later_pseudo
            .extend_from_slice(&frame(format!("{ZERO_OID} capabilities^{{}}\n").as_bytes()));
        let (result, _, _) = parse_advertisement_counted(&later_pseudo, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::MalformedAdvertisement,
            "non-first pseudo",
        )?;
        Ok(())
    }

    #[test]
    fn advertisement_capabilities_enforce_grammar_limits_and_push_option_ban() -> TestResult {
        let valid_with_capabilities = |capabilities_text: &str| {
            frame(format!("{OID_ONE} refs/heads/main\0{capabilities_text}\n").as_bytes())
        };
        for capability_text in [
            "report-status  side-band-64k",
            " report-status",
            "report-status ",
        ] {
            let stream = valid_with_capabilities(capability_text);
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::MalformedAdvertisement,
                "cap spacing",
            )?;
        }
        let mut empty_capabilities = valid_with_capabilities("");
        empty_capabilities.extend_from_slice(b"0000");
        let (result, accounting, _) =
            parse_advertisement_counted(&empty_capabilities, &PktLineLimits::default());
        let parsed = expect_ok(result, "empty advert caps")?;
        assert!(parsed.capabilities().tokens().next().is_none());
        assert_eq!(accounting.data_lines_seen, 1);
        let token_256 = "a".repeat(256);
        let mut stream = valid_with_capabilities(&token_256);
        stream.extend_from_slice(b"0000");
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        let _ = expect_ok(result, "256-byte token accepted")?;
        let token_257 = "a".repeat(257);
        let stream = valid_with_capabilities(&token_257);
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "257-byte token",
        )?;

        let tokens_128 = (0..128)
            .map(|index| format!("token{index}"))
            .collect::<Vec<String>>()
            .join(" ");
        let mut stream = valid_with_capabilities(&tokens_128);
        stream.extend_from_slice(b"0000");
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        let _ = expect_ok(result, "128 caps accepted")?;
        let tokens_129 = (0..129)
            .map(|index| format!("token{index}"))
            .collect::<Vec<String>>()
            .join(" ");
        let stream = valid_with_capabilities(&tokens_129);
        let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "129 caps",
        )?;

        let duplicated = valid_with_capabilities("report-status report-status");
        let (result, _, _) = parse_advertisement_counted(&duplicated, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "duplicate cap",
        )?;

        for capability_text in [
            "push-option",
            "push-options",
            "PUSH-OPTION=ci.skip",
            "Push-Option",
        ] {
            let stream = valid_with_capabilities(capability_text);
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::PushOptionsAdvertised,
                "push option advert",
            )?;
            assert_eq!(
                rejection.reason_code(),
                GitAuditReasonCode::PushOptionsRejected
            );
            assert!(rejection.audit_submitted_refname().is_none());
        }
        for capability_text in ["version=1", "VERSION=2"] {
            let stream = valid_with_capabilities(capability_text);
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::UnsupportedProtocolVersion,
                "version cap advert",
            )?;
        }
        for capability_text in [
            "object-format=sha256",
            "OBJECT-FORMAT=sha1",
            "object-format=",
        ] {
            let stream = valid_with_capabilities(capability_text);
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::UnsupportedObjectFormat,
                "object format advert",
            )?;
        }
        let empty_agent = valid_with_capabilities("agent=");
        let (result, _, _) = parse_advertisement_counted(&empty_agent, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "empty agent advert",
        )?;
        let accepted_capabilities =
            "delete-refs atomic quiet ofs-delta object-format=sha1 agent=git/2.98.0-Darwin";
        let mut accepted = valid_with_capabilities(accepted_capabilities);
        accepted.extend_from_slice(b"0000");
        let (result, _, _) = parse_advertisement_counted(&accepted, &PktLineLimits::default());
        let parsed = expect_ok(result, "safe advert caps")?;
        assert_eq!(parsed.capabilities().tokens().count(), 6);
        expect_rejection(
            parse_advertisement_counted(
                &valid_with_capabilities("bad!"),
                &PktLineLimits::default(),
            )
            .0,
            ProtocolViolationKind::UnsupportedCapability,
            "invalid cap byte",
        )?;

        let default_capabilities = CapabilitySet::gateway_default();
        let defaults: Vec<&str> = default_capabilities.tokens().collect();
        assert_eq!(
            defaults,
            vec![
                "agent=xfeat",
                "atomic",
                "object-format=sha1",
                "ofs-delta",
                "quiet",
                "report-status",
                "report-status-v2",
                "side-band-64k",
            ]
        );
        assert!(
            !defaults
                .iter()
                .any(|token| token.starts_with("push-option"))
        );
        assert!(!defaults.contains(&"delete-refs"));

        let canary_stream = valid_with_capabilities("push-option=CANARY_ADVERTISED_SECRET");
        let (result, accounting, physical) =
            parse_advertisement_counted(&canary_stream, &PktLineLimits::default());
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::PushOptionsAdvertised,
            "canary advert cap",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, canary_stream.len());
        assert!(!format!("{rejection:?}").contains("CANARY_ADVERTISED_SECRET"));
        assert!(!rejection.to_string().contains("CANARY_ADVERTISED_SECRET"));
        Ok(())
    }

    #[test]
    fn advertisement_encode_emits_canonical_bytes_and_never_push_option() -> TestResult {
        let empty = CapabilitySet::from_tokens(Vec::<String>::new())?;
        assert_eq!(empty.tokens().count(), 0);
        let rejected = CapabilitySet::from_tokens([""]);
        expect_rejection(
            rejected,
            ProtocolViolationKind::UnsupportedCapability,
            "empty token item",
        )?;
        for (token, expected) in [
            ("push-option", ProtocolViolationKind::PushOptionsAdvertised),
            (
                "PUSH-OPTION=ci.skip",
                ProtocolViolationKind::PushOptionsAdvertised,
            ),
            (
                "version=1",
                ProtocolViolationKind::UnsupportedProtocolVersion,
            ),
            (
                "object-format=sha256",
                ProtocolViolationKind::UnsupportedObjectFormat,
            ),
            (
                "OBJECT-FORMAT=sha1",
                ProtocolViolationKind::UnsupportedObjectFormat,
            ),
            ("agent=", ProtocolViolationKind::UnsupportedCapability),
            ("bad!", ProtocolViolationKind::UnsupportedCapability),
            ("bad token", ProtocolViolationKind::UnsupportedCapability),
        ] {
            let result = CapabilitySet::from_tokens([token]);
            expect_rejection(result, expected, "from_tokens rejection")?;
        }
        expect_rejection(
            CapabilitySet::from_tokens(["report-status", "report-status"]),
            ProtocolViolationKind::UnsupportedCapability,
            "from_tokens duplicate",
        )?;
        let token_256 = "a".repeat(256);
        let _ = expect_ok(
            CapabilitySet::from_tokens([token_256.as_str()]),
            "from_tokens 256",
        )?;
        let token_257 = "a".repeat(257);
        expect_rejection(
            CapabilitySet::from_tokens([token_257.as_str()]),
            ProtocolViolationKind::UnsupportedCapability,
            "from_tokens 257",
        )?;
        let tokens_128: Vec<String> = (0..128).map(|index| format!("token{index}")).collect();
        let _ = expect_ok(
            CapabilitySet::from_tokens(tokens_128.iter().map(String::as_str)),
            "from_tokens 128",
        )?;
        let mut tokens_129 = tokens_128;
        tokens_129.push("token128".to_string());
        expect_rejection(
            CapabilitySet::from_tokens(tokens_129.iter().map(String::as_str)),
            ProtocolViolationKind::UnsupportedCapability,
            "from_tokens 129",
        )?;

        let capabilities = CapabilitySet::from_tokens(["report-status", "agent=xfeat"])?;
        let references = vec![AdvertisedReference {
            oid: OID_ONE.to_string(),
            refname: "refs/heads/main".to_string(),
        }];
        let encoded = encode_advertisement(&references, &capabilities)?;
        let mut expected =
            frame(format!("{OID_ONE} refs/heads/main\0agent=xfeat report-status\n").as_bytes());
        expected.extend_from_slice(b"0000");
        assert_eq!(encoded, expected);

        let empty_capabilities_encoded = encode_advertisement(&references, &empty)?;
        let mut expected_empty = frame(format!("{OID_ONE} refs/heads/main\0\n").as_bytes());
        expected_empty.extend_from_slice(b"0000");
        assert_eq!(empty_capabilities_encoded, expected_empty);

        let advertisement = Advertisement {
            references: references.clone(),
            capabilities: capabilities.clone(),
        };
        assert_eq!(advertisement.encode()?, encoded);
        let mut slice = encoded.as_slice();
        let reparsed = Advertisement::parse(&mut slice, &PktLineLimits::default())?;
        assert_eq!(reparsed, advertisement);

        let multi_references = vec![
            AdvertisedReference {
                oid: OID_ONE.to_string(),
                refname: "refs/heads/main".to_string(),
            },
            AdvertisedReference {
                oid: OID_TWO.to_string(),
                refname: "refs/tags/v1".to_string(),
            },
        ];
        let multi_encoded = encode_advertisement(&multi_references, &empty)?;
        let mut multi_slice = multi_encoded.as_slice();
        let multi_reparsed = Advertisement::parse(&mut multi_slice, &PktLineLimits::default())?;
        assert_eq!(multi_reparsed.references(), multi_references.as_slice());

        let pseudo_references = vec![AdvertisedReference {
            oid: ZERO_OID.to_string(),
            refname: "capabilities^{}".to_string(),
        }];
        let pseudo_encoded = encode_advertisement(&pseudo_references, &capabilities)?;
        let mut pseudo_slice = pseudo_encoded.as_slice();
        let pseudo_reparsed = Advertisement::parse(&mut pseudo_slice, &PktLineLimits::default())?;
        assert_eq!(pseudo_reparsed.references(), pseudo_references.as_slice());

        let strict_cases = [
            (
                AdvertisedReference {
                    oid: ZERO_OID.to_string(),
                    refname: "refs/heads/main".to_string(),
                },
                ProtocolViolationKind::InvalidOid,
            ),
            (
                AdvertisedReference {
                    oid: "A".repeat(40),
                    refname: "refs/heads/main".to_string(),
                },
                ProtocolViolationKind::InvalidOid,
            ),
            (
                AdvertisedReference {
                    oid: "a".repeat(64),
                    refname: "refs/heads/main".to_string(),
                },
                ProtocolViolationKind::UnsupportedObjectFormat,
            ),
            (
                AdvertisedReference {
                    oid: OID_ONE.to_string(),
                    refname: "HEAD".to_string(),
                },
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                AdvertisedReference {
                    oid: OID_ONE.to_string(),
                    refname: "refs/heads/x@y".to_string(),
                },
                ProtocolViolationKind::InvalidRefname,
            ),
            (
                AdvertisedReference {
                    oid: OID_ONE.to_string(),
                    refname: "capabilities^{}".to_string(),
                },
                ProtocolViolationKind::MalformedAdvertisement,
            ),
        ];
        for (reference, expected) in strict_cases {
            expect_rejection(
                encode_advertisement(&[reference], &capabilities),
                expected,
                "encode invalid reference",
            )?;
        }
        let nonzero_pseudo = vec![
            AdvertisedReference {
                oid: ZERO_OID.to_string(),
                refname: "capabilities^{}".to_string(),
            },
            AdvertisedReference {
                oid: OID_ONE.to_string(),
                refname: "refs/heads/main".to_string(),
            },
        ];
        expect_rejection(
            encode_advertisement(&nonzero_pseudo, &capabilities),
            ProtocolViolationKind::MalformedAdvertisement,
            "encode pseudo mixed",
        )?;
        let _ = expect_rejection(
            encode_advertisement(&[], &capabilities),
            ProtocolViolationKind::EmptyAdvertisement,
            "encode empty references",
        )?;
        let too_many: Vec<AdvertisedReference> = (0..=MAX_ADVERTISEMENT_LINES)
            .map(|_| AdvertisedReference {
                oid: OID_ONE.to_string(),
                refname: "refs/heads/main".to_string(),
            })
            .collect();
        expect_rejection(
            encode_advertisement(&too_many, &capabilities),
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            "encode line limit",
        )?;

        let defaults_encoded =
            encode_advertisement(&references, &CapabilitySet::gateway_default())?;
        assert!(
            !defaults_encoded
                .windows(7)
                .any(|window| window == b"push-op")
        );
        assert!(!String::from_utf8_lossy(&defaults_encoded).contains("delete-refs"));
        assert!(
            defaults_encoded
                .windows(8)
                .any(|window| window == b"\0agent=x")
        );
        let first_line_end = defaults_encoded[4..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map(|position| position + 4)
            .unwrap_or(defaults_encoded.len());
        let first_payload = &defaults_encoded[4..first_line_end];
        assert!(first_payload.contains(&0));
        assert!(!first_payload.starts_with(b"version"));
        expect_rejection(
            CapabilitySet::from_tokens(["version=1"]),
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "version capability cannot be encoded",
        )?;
        Ok(())
    }

    #[test]
    fn advertisement_enforces_line_header_and_empty_limits() -> TestResult {
        let payload = format!("{OID_ONE} refs/heads/main\0\n");
        let line = frame(payload.as_bytes());
        let line_length = line.len();
        let mut stream = line.clone();
        stream.extend_from_slice(b"0000");
        let exact = PktLineLimits {
            max_line_bytes: line_length,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&stream, &exact);
        let _ = expect_ok(result, "advert exact line limit")?;
        assert_eq!(accounting.bytes_consumed, line_length + 4);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, stream.len());

        let under = PktLineLimits {
            max_line_bytes: line_length - 1,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&stream, &under);
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "advert line limit under",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);

        let mut two_lines = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let first_length = two_lines.len();
        two_lines.extend_from_slice(&frame(format!("{OID_TWO} refs/heads/other\n").as_bytes()));
        let second_length = two_lines.len() - first_length;
        two_lines.extend_from_slice(b"0000");
        let max_2 = PktLineLimits {
            max_advertisement_lines: 2,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&two_lines, &max_2);
        let _ = expect_ok(result, "two adverts")?;
        assert_eq!(accounting.bytes_consumed, first_length + second_length + 4);
        assert_eq!(accounting.data_lines_seen, 2);
        assert_eq!(physical, two_lines.len());

        let max_1 = PktLineLimits {
            max_advertisement_lines: 1,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&two_lines, &max_1);
        expect_rejection(
            result,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            "advert line count",
        )?;
        assert_eq!(accounting.bytes_consumed, first_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_length + 4);

        let max_0 = PktLineLimits {
            max_advertisement_lines: 0,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&stream, &max_0);
        expect_rejection(
            result,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            "advert zero lines",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);

        let exact_header = PktLineLimits {
            max_header_bytes: line_length + 4,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&stream, &exact_header);
        let _ = expect_ok(result, "advert exact header")?;
        assert_eq!(accounting.bytes_consumed, line_length + 4);
        assert_eq!(physical, line_length + 4);
        let over_flush = PktLineLimits {
            max_header_bytes: line_length + 3,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) = parse_advertisement_counted(&stream, &over_flush);
        expect_rejection(
            result,
            ProtocolViolationKind::HeaderLimitExceeded,
            "advert flush header limit",
        )?;
        assert_eq!(accounting.bytes_consumed, line_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, line_length + 4);

        let mut malformed_second = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let first_length = malformed_second.len();
        malformed_second.extend_from_slice(b"zzzz");
        let (result, accounting, physical) = parse_advertisement_counted(&malformed_second, &max_1);
        expect_rejection(
            result,
            ProtocolViolationKind::MalformedLength,
            "header syntax before data gate",
        )?;
        assert_eq!(accounting.bytes_consumed, first_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_length + 4);

        let mut huge_second = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let first_length = huge_second.len();
        huge_second.extend_from_slice(b"ffff");
        let (result, accounting, physical) = parse_advertisement_counted(&huge_second, &max_1);
        expect_rejection(
            result,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            "data gate before line limit",
        )?;
        assert_eq!(accounting.bytes_consumed, first_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_length + 4);

        let line_before_header = PktLineLimits {
            max_line_bytes: line_length - 1,
            max_header_bytes: 3,
            ..PktLineLimits::default()
        };
        let header_only = frame_u16(line_length as u16, &[]);
        let (result, _, physical) = parse_advertisement_counted(&header_only, &line_before_header);
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "line limit before header limit",
        )?;
        assert_eq!(physical, 4);

        for (bytes, expected) in [
            (b"0001".as_slice(), ProtocolViolationKind::DelimiterRejected),
            (
                b"0002".as_slice(),
                ProtocolViolationKind::ResponseEndRejected,
            ),
            (b"0003".as_slice(), ProtocolViolationKind::LengthBelowFour),
            (
                b"0004".as_slice(),
                ProtocolViolationKind::MalformedAdvertisement,
            ),
        ] {
            let (result, accounting, physical) =
                parse_advertisement_counted(bytes, &PktLineLimits::default());
            expect_rejection(result, expected, "advert special")?;
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, 4);
        }
        let special_over_header = PktLineLimits {
            max_header_bytes: 3,
            ..PktLineLimits::default()
        };
        let (result, _, physical) = parse_advertisement_counted(b"0001", &special_over_header);
        expect_rejection(
            result,
            ProtocolViolationKind::HeaderLimitExceeded,
            "advert special header limit first",
        )?;
        assert_eq!(physical, 4);

        let (result, accounting, physical) =
            parse_advertisement_counted(&[], &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "advert empty stream",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(physical, 0);

        let mut valid_then_stream_end = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        let first_length = valid_then_stream_end.len();
        let (result, accounting, physical) =
            parse_advertisement_counted(&valid_then_stream_end, &PktLineLimits::default());
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "advert accepted then eof",
        )?;
        assert_eq!(accounting.bytes_consumed, first_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_length);
        valid_then_stream_end.clear();

        let clamped_lines = PktLineLimits {
            max_advertisement_lines: usize::MAX,
            ..PktLineLimits::default()
        };
        let mut max_lines_stream = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        for _ in 1..MAX_ADVERTISEMENT_LINES {
            max_lines_stream
                .extend_from_slice(&frame(format!("{OID_ONE} refs/heads/main\n").as_bytes()));
        }
        max_lines_stream.extend_from_slice(b"0000");
        let (result, accounting, _) =
            parse_advertisement_counted(&max_lines_stream, &clamped_lines);
        let _ = expect_ok(result, "1024 clamped lines")?;
        assert_eq!(accounting.data_lines_seen, MAX_ADVERTISEMENT_LINES);
        let mut too_many_lines = valid_advertisement_line(OID_ONE, "refs/heads/main", "");
        for _ in 1..=MAX_ADVERTISEMENT_LINES {
            too_many_lines
                .extend_from_slice(&frame(format!("{OID_ONE} refs/heads/main\n").as_bytes()));
        }
        too_many_lines.extend_from_slice(b"0000");
        let (result, _, _) = parse_advertisement_counted(&too_many_lines, &clamped_lines);
        expect_rejection(
            result,
            ProtocolViolationKind::AdvertisementLineLimitExceeded,
            "1025 clamped lines",
        )?;
        Ok(())
    }

    #[test]
    fn admit_accepts_normal_create_and_update_and_returns_unread_pack_stream() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let create_line = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " report-status-v2 side-band-64k object-format=sha1 agent=git/2.98.0-Darwin quiet atomic",
        );
        let create_frame = frame(&create_line);
        let mut stream = create_frame.clone();
        stream.extend_from_slice(b"0000");
        let mut pack_bytes = b"PACK\x02\x00\x00\x00\x00".to_vec();
        pack_bytes.extend_from_slice(&[0, 1, 2, 0xff]);
        stream.extend_from_slice(&pack_bytes);
        let reader = CountingReader::new(stream);
        let handle = reader.bytes_read_handle();
        let admitted = admit_receive_pack(
            reader,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(
            admitted.command(),
            &ReceivePackCommand {
                old_oid: ZERO_OID.to_string(),
                new_oid: NEW_OID.to_string(),
                refname: EXPECTED_REFNAME.to_string(),
            }
        );
        assert_eq!(
            admitted.capabilities(),
            [
                "report-status-v2",
                "side-band-64k",
                "object-format=sha1",
                "agent=git/2.98.0-Darwin",
                "quiet",
                "atomic",
            ]
        );
        assert_eq!(admitted.header_bytes(), create_frame.len() + 4);
        assert_eq!(handle.get(), create_frame.len() + 4);
        let mut pack_stream = admitted.into_pack_stream();
        assert_eq!(pack_stream.bytes_read(), 0);
        let mut received = Vec::new();
        pack_stream.read_to_end(&mut received)?;
        assert_eq!(received, pack_bytes);
        assert_eq!(pack_stream.bytes_read(), pack_bytes.len() as u64);
        assert_eq!(pack_stream.into_inner().remaining(), b"");

        let update_line = command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME);
        let update_frame = frame(&update_line);
        let mut update_stream = update_frame.clone();
        update_stream.extend_from_slice(b"0000");
        let update_admitted = admit_receive_pack(
            update_stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(update_admitted.command().old_oid, OID_ONE);
        assert_eq!(update_admitted.command().new_oid, OID_TWO);
        assert!(update_admitted.capabilities().is_empty());
        assert_eq!(update_admitted.header_bytes(), update_frame.len() + 4);

        let equal_line = command_payload(OID_ONE, OID_ONE, EXPECTED_REFNAME);
        let equal_frame = frame(&equal_line);
        let mut equal_stream = equal_frame.clone();
        equal_stream.extend_from_slice(b"0000");
        let equal_admitted = admit_receive_pack(
            equal_stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(equal_admitted.command().old_oid, OID_ONE);
        assert_eq!(equal_admitted.command().new_oid, OID_ONE);
        assert_eq!(equal_admitted.header_bytes(), equal_frame.len() + 4);

        let empty_capabilities_line =
            command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, "");
        let empty_capabilities_frame = frame(&empty_capabilities_line);
        let mut empty_capabilities_stream = empty_capabilities_frame.clone();
        empty_capabilities_stream.extend_from_slice(b"0000");
        let empty_capabilities_admitted = admit_receive_pack(
            empty_capabilities_stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert!(empty_capabilities_admitted.capabilities().is_empty());
        assert_eq!(
            empty_capabilities_admitted.header_bytes(),
            empty_capabilities_frame.len() + 4
        );
        Ok(())
    }

    #[test]
    fn admit_rejects_malformed_command_lines_and_framing() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let malformed_payloads = [
            b"".as_slice(),
            b"\n",
            b"old new",
            b"old new ref extra",
            b" old new ref",
            b"old new ref ",
            b"old  new ref",
            b"version1",
            b"Version 1",
            b"shallow-foo",
            b"version\n",
            b"version \n",
            b"version=1\n",
            b"version 1\n",
            b"version 2\n",
            b"version 3\n",
            b"version 1\0caps\n",
        ];
        for payload in malformed_payloads {
            let mut data = frame(payload);
            let expected = match payload {
                b"version\n" | b"version \n" | b"version=1\n" | b"version 1\n" | b"version 2\n"
                | b"version 3\n" | b"version 1\0caps\n" => {
                    ProtocolViolationKind::UnsupportedProtocolVersion
                }
                _ => ProtocolViolationKind::MalformedCommand,
            };
            let frame_length = data.len();
            data.extend_from_slice(b"0000PACK");
            let (result, accounting, physical) = admit_counted(
                &data,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(result, expected, "malformed command payload")?;
            assert_eq!(
                rejection.reason_code(),
                GitAuditReasonCode::ProtocolViolation
            );
            assert!(rejection.audit_submitted_refname().is_none());
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, frame_length);
        }

        let valid_old = OID_ONE;
        let valid_new = OID_TWO;
        let control_payloads = [
            (
                format!("{valid_old}\t{valid_new} {EXPECTED_REFNAME}\n"),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                format!("{valid_old} {valid_new} {EXPECTED_REFNAME}\r\n"),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                format!("{valid_old} {valid_new} {EXPECTED_REFNAME}\n\n"),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                format!("{valid_old} {valid_new} {EXPECTED_REFNAME}\x7f\n"),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                format!("{valid_old} {valid_new} {EXPECTED_REFNAME}\u{80}\n"),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                format!("{valid_old} {valid_new} {EXPECTED_REFNAME}\0x\0y\n"),
                ProtocolViolationKind::UnexpectedNul,
            ),
            (
                "version\t1\n".to_string(),
                ProtocolViolationKind::InvalidControlByte,
            ),
            (
                "shallow\n".to_string(),
                ProtocolViolationKind::UnsupportedFeature,
            ),
            (
                "shallow extra\n".to_string(),
                ProtocolViolationKind::UnsupportedFeature,
            ),
            (
                "push-cert\n".to_string(),
                ProtocolViolationKind::UnsupportedFeature,
            ),
            (
                "push-certificate\n".to_string(),
                ProtocolViolationKind::UnsupportedFeature,
            ),
        ];
        for (payload, expected) in control_payloads {
            let mut data = frame(payload.as_bytes());
            let frame_length = data.len();
            data.extend_from_slice(b"0000PACK");
            let (result, accounting, physical) = admit_counted(
                &data,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            expect_rejection(result, expected, "command control/feature")?;
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, frame_length);
        }

        let accepted_single_lf = command_payload_with_capabilities(
            valid_old,
            valid_new,
            EXPECTED_REFNAME,
            "report-status",
        );
        let mut with_lf = accepted_single_lf.clone();
        with_lf.push(b'\n');
        let mut stream = frame(&with_lf);
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(admitted.command().refname, EXPECTED_REFNAME);

        for (bytes, expected) in [
            (b"0001".as_slice(), ProtocolViolationKind::DelimiterRejected),
            (
                b"0002".as_slice(),
                ProtocolViolationKind::ResponseEndRejected,
            ),
            (b"0003".as_slice(), ProtocolViolationKind::LengthBelowFour),
            (b"".as_slice(), ProtocolViolationKind::UnexpectedEndOfStream),
            (b"000".as_slice(), ProtocolViolationKind::TruncatedLength),
            (b"0000".as_slice(), ProtocolViolationKind::MissingCommand),
        ] {
            let (result, accounting, physical) = admit_counted(
                bytes,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            expect_rejection(result, expected, "command framing special")?;
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, bytes.len());
        }

        let truncated_payload = frame_u16(20, b"short");
        let (result, accounting, physical) = admit_counted(
            &truncated_payload,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::TruncatedLine,
            "command truncated payload",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, truncated_payload.len());

        let command_frame = frame(&accepted_single_lf);
        let mut accepted_stream_end = command_frame.clone();
        accepted_stream_end.extend_from_slice(b"000");
        let (result, accounting, physical) = admit_counted(
            &accepted_stream_end,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::TruncatedLength,
            "truncated flush after command",
        )?;
        assert_eq!(accounting.bytes_consumed, command_frame.len());
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, command_frame.len() + 3);

        let (result, accounting, physical) = admit_counted(
            &command_frame,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedEndOfStream,
            "eof after command",
        )?;
        assert_eq!(accounting.bytes_consumed, command_frame.len());
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, command_frame.len());
        Ok(())
    }

    #[test]
    fn admit_validates_old_new_oid_strictly() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let accepted_oid_cases = [(ZERO_OID, NEW_OID), (OID_ONE, OID_TWO), (OID_ONE, OID_ONE)];
        for (old_oid, new_oid) in accepted_oid_cases {
            let line = command_payload(old_oid, new_oid, EXPECTED_REFNAME);
            let mut stream = frame(&line);
            stream.extend_from_slice(b"0000");
            let admitted = admit_receive_pack(
                stream.as_slice(),
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            )?;
            assert_eq!(admitted.command().old_oid, old_oid);
            assert_eq!(admitted.command().new_oid, new_oid);
        }
        let deletion_line = command_payload(OID_ONE, ZERO_OID, EXPECTED_REFNAME);
        let mut deletion = frame(&deletion_line);
        deletion.extend_from_slice(b"0000PACK");
        let deletion_frame_length = frame(&deletion_line).len();
        let (result, accounting, physical) = admit_counted(
            &deletion,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection =
            expect_rejection(result, ProtocolViolationKind::DeletionRejected, "deletion")?;
        assert_eq!(rejection.reason_code(), GitAuditReasonCode::RefnameRejected);
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, deletion_frame_length);
        assert_audit_event_valid(&rejection)?;

        let sixty_four = "a".repeat(64);
        let invalid_cases = [
            (
                sixty_four.to_string(),
                ProtocolViolationKind::UnsupportedObjectFormat,
            ),
            (
                "A".repeat(64),
                ProtocolViolationKind::UnsupportedObjectFormat,
            ),
            (
                "a".repeat(40).to_ascii_uppercase(),
                ProtocolViolationKind::InvalidOid,
            ),
            ("a".repeat(39), ProtocolViolationKind::InvalidOid),
            ("a".repeat(41), ProtocolViolationKind::InvalidOid),
            (
                format!("{}g", "a".repeat(39)),
                ProtocolViolationKind::InvalidOid,
            ),
        ];
        for (oid, expected) in invalid_cases {
            for (old_oid, new_oid) in [(&oid as &str, OID_TWO), (OID_ONE, &oid as &str)] {
                let line = command_payload(old_oid, new_oid, EXPECTED_REFNAME);
                let mut stream = frame(&line);
                let frame_length = stream.len();
                stream.extend_from_slice(b"0000PACK");
                let (result, accounting, physical) = admit_counted(
                    &stream,
                    EXPECTED_REFNAME,
                    &advertised,
                    &PktLineLimits::default(),
                );
                let rejection = expect_rejection(result, expected, "invalid oid")?;
                assert_eq!(
                    rejection.reason_code(),
                    GitAuditReasonCode::ProtocolViolation
                );
                assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
                assert_eq!(accounting.bytes_consumed, 0);
                assert_eq!(accounting.data_lines_seen, 0);
                assert_eq!(physical, frame_length);
                assert_audit_event_valid(&rejection)?;
            }
        }
        let old_wins_line = command_payload("bad-old", "bad-new", EXPECTED_REFNAME);
        let (result, _, _) = admit_counted(
            &frame(&old_wins_line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection =
            expect_rejection(result, ProtocolViolationKind::InvalidOid, "old oid first")?;
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));

        let oid_before_refname = command_payload("bad-old", OID_TWO, "refs/tags/v1");
        let (result, _, _) = admit_counted(
            &frame(&oid_before_refname),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::InvalidOid,
            "oid before refname",
        )?;
        assert_eq!(rejection.audit_submitted_refname(), Some("refs/tags/v1"));
        assert_audit_event_valid(&rejection)?;

        let oid_unsafe_refname = command_payload("bad-old", OID_TWO, "refs/heads/x@y");
        let (result, _, _) = admit_counted(
            &frame(&oid_unsafe_refname),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::InvalidOid,
            "oid unsafe refname",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());

        let oid_with_cap =
            command_payload_with_capabilities("bad-old", OID_TWO, EXPECTED_REFNAME, "push-option");
        let (result, _, _) = admit_counted(
            &frame(&oid_with_cap),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(result, ProtocolViolationKind::InvalidOid, "oid before caps")?;
        Ok(())
    }

    #[test]
    fn admit_enforces_refname_rules_and_deletion_rejection() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let forbidden_safe = [
            "refs/tags/v1",
            "refs/tags",
            "refs/notes/commits",
            "refs/notes",
            "refs/pull/12/head",
            "refs/merge-requests/7/head",
            "refs/remotes/origin/HEAD",
            "refs/stash",
        ];
        for refname in forbidden_safe {
            let line = command_payload(OID_ONE, OID_TWO, refname);
            let mut stream = frame(&line);
            let frame_length = stream.len();
            stream.extend_from_slice(b"0000PACK");
            let (result, accounting, physical) = admit_counted(
                &stream,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::ForbiddenNamespace,
                "forbidden namespace",
            )?;
            assert_eq!(rejection.reason_code(), GitAuditReasonCode::RefnameRejected);
            assert_eq!(rejection.audit_submitted_refname(), Some(refname));
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, frame_length);
            assert_audit_event_valid(&rejection)?;
        }
        let forbidden_unsafe = vec![
            "refs/tags/x@y".to_string(),
            "refs/tags/x=y".to_string(),
            "refs/tags/x:y".to_string(),
            format!("refs/tags/{}", "a".repeat(250)),
        ];
        for refname in forbidden_unsafe {
            let line = command_payload(OID_ONE, OID_TWO, &refname);
            let (result, accounting, _) = admit_counted(
                &frame(&line),
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::ForbiddenNamespace,
                "unsafe forbidden namespace",
            )?;
            assert!(rejection.audit_submitted_refname().is_none());
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
        }
        let invalid_safe = ["refs/foo/bar"];
        for refname in invalid_safe {
            let line = command_payload(OID_ONE, OID_TWO, refname);
            let (result, _, _) = admit_counted(
                &frame(&line),
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::InvalidRefname,
                "invalid safe refname",
            )?;
            assert_eq!(rejection.audit_submitted_refname(), Some(refname));
            assert_audit_event_valid(&rejection)?;
        }
        for refname in [
            "refs/heads/x@y",
            "refs/heads/x=y",
            "refs/heads/x:y",
            "refs/heads/../escape",
            "refs/heads/agent/@{1}/x",
            "refs/heads/agent/x.lock",
            "refs/heads/agent//x",
            "refs/heads/.hidden/x",
            "refs/heads/x.",
        ] {
            let line = command_payload(OID_ONE, OID_TWO, refname);
            let (result, _, _) = admit_counted(
                &frame(&line),
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let expected = if is_forbidden_namespace(refname) {
                ProtocolViolationKind::ForbiddenNamespace
            } else {
                ProtocolViolationKind::InvalidRefname
            };
            let rejection = expect_rejection(result, expected, "invalid refname")?;
            assert!(rejection.audit_submitted_refname().is_none());
        }
        let oversized_refname = format!("refs/heads/{}", "a".repeat(245));
        assert_eq!(oversized_refname.len(), 256);
        let line = command_payload(OID_ONE, OID_TWO, &oversized_refname);
        let (result, _, _) = admit_counted(
            &frame(&line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection =
            expect_rejection(result, ProtocolViolationKind::InvalidRefname, "256 refname")?;
        assert!(rejection.audit_submitted_refname().is_none());

        let wrong_branch_line = command_payload(OID_ONE, OID_TWO, "refs/heads/main");
        let (result, accounting, physical) = admit_counted(
            &frame(&wrong_branch_line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedRefname,
            "unexpected refname",
        )?;
        assert_eq!(rejection.reason_code(), GitAuditReasonCode::RefnameRejected);
        assert_eq!(rejection.audit_submitted_refname(), Some("refs/heads/main"));
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, frame(&wrong_branch_line).len());
        assert_audit_event_valid(&rejection)?;

        let tag_deletion = command_payload(OID_ONE, ZERO_OID, "refs/tags/v1");
        let (result, _, _) = admit_counted(
            &frame(&tag_deletion),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::ForbiddenNamespace,
            "tag deletion precedence",
        )?;
        assert_eq!(rejection.audit_submitted_refname(), Some("refs/tags/v1"));

        let base_255 = format!("refs/heads/{}", "b".repeat(244));
        assert_eq!(base_255.len(), 255);
        let line = command_payload(OID_ONE, OID_TWO, &base_255);
        let mut stream = frame(&line);
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            &base_255,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(admitted.command().refname, base_255);
        let mut over_255 = base_255.clone();
        over_255.push('b');
        let line = command_payload(OID_ONE, OID_TWO, &over_255);
        let (result, _, _) = admit_counted(
            &frame(&line),
            &base_255,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::InvalidRefname,
            "256 refname direct",
        )?;
        let mut over_257 = over_255.clone();
        over_257.push('b');
        let line = command_payload(OID_ONE, OID_TWO, &over_257);
        let (result, _, _) = admit_counted(
            &frame(&line),
            &base_255,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::InvalidRefname,
            "257 refname direct",
        )?;
        let deletion_line = command_payload(OID_ONE, ZERO_OID, &base_255);
        let (result, _, _) = admit_counted(
            &frame(&deletion_line),
            &base_255,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::DeletionRejected,
            "deletion on expected",
        )?;
        Ok(())
    }

    #[test]
    fn admit_rejects_multiple_references_and_command_limits() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let first_line = command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME);
        let first_frame = frame(&first_line);
        let first_length = first_frame.len();
        for second_payload in [
            b"garbage".to_vec(),
            b"".to_vec(),
            format!("{OID_ONE} {OID_TWO} refs/heads/other").into_bytes(),
            format!("{OID_ONE} {OID_TWO} {EXPECTED_REFNAME}\0push-option").into_bytes(),
        ] {
            let mut stream = first_frame.clone();
            stream.extend_from_slice(&frame(&second_payload));
            stream.extend_from_slice(b"0000PACK");
            let (result, accounting, physical) = admit_counted(
                &stream,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::MultipleReferencesRejected,
                "second command line",
            )?;
            assert_eq!(
                rejection.reason_code(),
                GitAuditReasonCode::MultipleReferencesRejected
            );
            assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
            assert_eq!(accounting.bytes_consumed, first_length);
            assert_eq!(accounting.data_lines_seen, 1);
            assert_eq!(physical, first_length + 4);
            assert_audit_event_valid(&rejection)?;
        }
        for second_header in [b"ffff", b"0004"] {
            let mut stream = first_frame.clone();
            stream.extend_from_slice(second_header);
            stream.extend_from_slice(b"PACK");
            let (result, accounting, physical) = admit_counted(
                &stream,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            expect_rejection(
                result,
                ProtocolViolationKind::MultipleReferencesRejected,
                "second header only",
            )?;
            assert_eq!(accounting.bytes_consumed, first_length);
            assert_eq!(accounting.data_lines_seen, 1);
            assert_eq!(physical, first_length + 4);
        }
        for (second_header, expected) in [
            (b"zzzz".as_slice(), ProtocolViolationKind::MalformedLength),
            (b"0003".as_slice(), ProtocolViolationKind::LengthBelowFour),
            (b"0001".as_slice(), ProtocolViolationKind::DelimiterRejected),
            (
                b"0002".as_slice(),
                ProtocolViolationKind::ResponseEndRejected,
            ),
        ] {
            let mut stream = first_frame.clone();
            stream.extend_from_slice(second_header);
            stream.extend_from_slice(b"PACK");
            let (result, accounting, physical) = admit_counted(
                &stream,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            expect_rejection(result, expected, "second header precedence")?;
            assert_eq!(accounting.bytes_consumed, first_length);
            assert_eq!(accounting.data_lines_seen, 1);
            assert_eq!(physical, first_length + 4);
        }
        let mut terminate_stream = first_frame.clone();
        terminate_stream.extend_from_slice(b"0000PACK");
        let admitted = admit_receive_pack(
            terminate_stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(admitted.header_bytes(), first_length + 4);

        let zero_limit = PktLineLimits {
            max_command_lines: 0,
            ..PktLineLimits::default()
        };
        let mut zero_stream = first_frame.clone();
        zero_stream.extend_from_slice(b"0000PACK");
        let (result, accounting, physical) =
            admit_counted(&zero_stream, EXPECTED_REFNAME, &advertised, &zero_limit);
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::CommandLineLimitExceeded,
            "zero command limit",
        )?;
        assert_eq!(
            rejection.reason_code(),
            GitAuditReasonCode::ProtocolViolation
        );
        assert!(rejection.audit_submitted_refname().is_none());
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);

        let one_limit = PktLineLimits {
            max_command_lines: 1,
            ..PktLineLimits::default()
        };
        let mut one_stream = first_frame.clone();
        one_stream.extend_from_slice(&frame(&second_line_payload()));
        one_stream.extend_from_slice(b"0000PACK");
        let (result, accounting, physical) =
            admit_counted(&one_stream, EXPECTED_REFNAME, &advertised, &one_limit);
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::CommandLineLimitExceeded,
            "one command limit",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());
        assert_eq!(accounting.bytes_consumed, first_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_length + 4);

        let two_limit = PktLineLimits {
            max_command_lines: 2,
            ..PktLineLimits::default()
        };
        let mut two_stream = first_frame.clone();
        two_stream.extend_from_slice(&frame(&second_line_payload()));
        let (result, accounting, physical) =
            admit_counted(&two_stream, EXPECTED_REFNAME, &advertised, &two_limit);
        expect_rejection(
            result,
            ProtocolViolationKind::MultipleReferencesRejected,
            "two command limit",
        )?;
        assert_eq!(accounting.bytes_consumed, first_length);
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, first_length + 4);

        let malformed_header_second = {
            let mut stream = first_frame.clone();
            stream.extend_from_slice(b"zzzzPACK");
            let (result, _, _) = admit_counted(&stream, EXPECTED_REFNAME, &advertised, &one_limit);
            result
        };
        expect_rejection(
            malformed_header_second,
            ProtocolViolationKind::MalformedLength,
            "syntax before count gate",
        )?;

        let invalid_first = command_payload(OID_ONE, OID_TWO, "refs/tags/v1");
        let mut invalid_first_stream = frame(&invalid_first);
        let invalid_first_length = invalid_first_stream.len();
        invalid_first_stream.extend_from_slice(&frame(&second_line_payload()));
        invalid_first_stream.extend_from_slice(b"0000PACK");
        let (result, accounting, physical) = admit_counted(
            &invalid_first_stream,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::ForbiddenNamespace,
            "invalid first line",
        )?;
        assert_eq!(rejection.audit_submitted_refname(), Some("refs/tags/v1"));
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, invalid_first_length);
        Ok(())
    }

    fn second_line_payload() -> Vec<u8> {
        command_payload(OID_ONE, OID_TWO, "refs/heads/other")
    }

    #[test]
    fn admit_enforces_capability_request_allowlist_and_smuggling_bans() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let accepted_cases = [
            (None, Vec::<String>::new()),
            (Some(""), Vec::<String>::new()),
            (
                Some(
                    " report-status-v2 side-band-64k object-format=sha1 agent=git/2.98.0-Darwin quiet atomic ofs-delta report-status",
                ),
                vec![
                    "report-status-v2".to_string(),
                    "side-band-64k".to_string(),
                    "object-format=sha1".to_string(),
                    "agent=git/2.98.0-Darwin".to_string(),
                    "quiet".to_string(),
                    "atomic".to_string(),
                    "ofs-delta".to_string(),
                    "report-status".to_string(),
                ],
            ),
        ];
        for (capability_text, expected_capabilities) in accepted_cases {
            let payload = match capability_text {
                Some(text) => {
                    command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, text)
                }
                None => command_payload(ZERO_OID, NEW_OID, EXPECTED_REFNAME),
            };
            let mut stream = frame(&payload);
            stream.extend_from_slice(b"0000");
            let admitted = admit_receive_pack(
                stream.as_slice(),
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            )?;
            assert_eq!(admitted.capabilities(), expected_capabilities.as_slice());
        }

        let malformed_cases = [
            (
                Some(" "),
                ProtocolViolationKind::MalformedCommand,
                GitAuditReasonCode::ProtocolViolation,
                None,
            ),
            (
                Some(" report-status  side-band-64k"),
                ProtocolViolationKind::MalformedCommand,
                GitAuditReasonCode::ProtocolViolation,
                None,
            ),
            (
                Some(" report-status "),
                ProtocolViolationKind::MalformedCommand,
                GitAuditReasonCode::ProtocolViolation,
                None,
            ),
            (
                Some("  report-status"),
                ProtocolViolationKind::MalformedCommand,
                GitAuditReasonCode::ProtocolViolation,
                None,
            ),
            (
                Some(" push-option"),
                ProtocolViolationKind::PushOptionsRequested,
                GitAuditReasonCode::PushOptionsRejected,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" PUSH-OPTION=ci.skip"),
                ProtocolViolationKind::PushOptionsRequested,
                GitAuditReasonCode::PushOptionsRejected,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" push-options"),
                ProtocolViolationKind::PushOptionsRequested,
                GitAuditReasonCode::PushOptionsRejected,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" version=1"),
                ProtocolViolationKind::UnsupportedProtocolVersion,
                GitAuditReasonCode::ProtocolViolation,
                None,
            ),
            (
                Some(" VERSION=1"),
                ProtocolViolationKind::UnsupportedProtocolVersion,
                GitAuditReasonCode::ProtocolViolation,
                None,
            ),
            (
                Some(" object-format=sha256"),
                ProtocolViolationKind::UnsupportedObjectFormat,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" object-format=SHA1"),
                ProtocolViolationKind::UnsupportedObjectFormat,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" OBJECT-FORMAT=sha1"),
                ProtocolViolationKind::UnsupportedObjectFormat,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" delete-refs"),
                ProtocolViolationKind::UnsupportedCapability,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" unknown-token"),
                ProtocolViolationKind::UnsupportedCapability,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" report-status report-status"),
                ProtocolViolationKind::UnsupportedCapability,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" agent="),
                ProtocolViolationKind::UnsupportedCapability,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" agent=xfeat agent=other"),
                ProtocolViolationKind::UnsupportedCapability,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
            (
                Some(" bad!"),
                ProtocolViolationKind::UnsupportedCapability,
                GitAuditReasonCode::ProtocolViolation,
                Some(EXPECTED_REFNAME),
            ),
        ];
        for (capability_text, expected_kind, expected_reason, expected_refname) in malformed_cases {
            let capability_text = capability_text.unwrap_or("");
            let payload = command_payload_with_capabilities(
                ZERO_OID,
                NEW_OID,
                EXPECTED_REFNAME,
                capability_text,
            );
            let mut stream = frame(&payload);
            let frame_length = stream.len();
            stream.extend_from_slice(b"0000PACK");
            let (result, accounting, physical) = admit_counted(
                &stream,
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection =
                expect_rejection(result, expected_kind, "capability request rejection")?;
            assert_eq!(rejection.reason_code(), expected_reason);
            assert_eq!(rejection.audit_submitted_refname(), expected_refname);
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(physical, frame_length);
            if rejection.audit_submitted_refname().is_some() {
                assert_audit_event_valid(&rejection)?;
            }
        }

        let advertised_without_agent = CapabilitySet::from_tokens(["report-status"])?;
        let payload = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " side-band-64k",
        );
        let (result, _, _) = admit_counted(
            &frame(&payload),
            EXPECTED_REFNAME,
            &advertised_without_agent,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "unadvertised side-band",
        )?;
        let payload =
            command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, " agent=git/1");
        let (result, _, _) = admit_counted(
            &frame(&payload),
            EXPECTED_REFNAME,
            &advertised_without_agent,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "agent not advertised",
        )?;

        let length_limit = PktLineLimits {
            max_capabilities: 1,
            ..PktLineLimits::default()
        };
        let payload = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " report-status quiet",
        );
        let (result, _, _) = admit_counted(
            &frame(&payload),
            EXPECTED_REFNAME,
            &advertised,
            &length_limit,
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "request cap count",
        )?;
        let payload = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " report-status",
        );
        let mut stream = frame(&payload);
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &length_limit,
        )?;
        assert_eq!(admitted.capabilities(), ["report-status"]);

        let zero_limit = PktLineLimits {
            max_capabilities: 0,
            ..PktLineLimits::default()
        };
        let payload = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " report-status",
        );
        let (result, _, _) =
            admit_counted(&frame(&payload), EXPECTED_REFNAME, &advertised, &zero_limit);
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "zero cap limit",
        )?;
        let payload = command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, "");
        let mut stream = frame(&payload);
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &zero_limit,
        )?;
        assert!(admitted.capabilities().is_empty());

        let long_token = "a".repeat(257);
        let payload = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            &format!(" {long_token}"),
        );
        let (result, _, _) = admit_counted(
            &frame(&payload),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "request token too long",
        )?;

        let nul_smuggling = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            &format!("{EXPECTED_REFNAME}\0x"),
            "report-status",
        );
        let (result, _, _) = admit_counted(
            &frame(&nul_smuggling),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedNul,
            "nul smuggling",
        )?;
        let nul_in_caps = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            "report-status\0quiet",
        );
        let (result, _, _) = admit_counted(
            &frame(&nul_in_caps),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(result, ProtocolViolationKind::UnexpectedNul, "nul in caps")?;

        let first_frame = frame(&command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME));
        let mut second_caps = first_frame.clone();
        second_caps.extend_from_slice(&frame(&command_payload(
            OID_ONE,
            OID_TWO,
            "refs/heads/other",
        )));
        let (result, _, _) = admit_counted(
            &second_caps,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::MultipleReferencesRejected,
            "second line caps",
        )?;

        let canary = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " push-option=CANARY_REQUEST_SECRET",
        );
        let (result, _, _) = admit_counted(
            &frame(&canary),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::PushOptionsRequested,
            "canary request cap",
        )?;
        assert!(!format!("{rejection:?}").contains("CANARY_REQUEST_SECRET"));
        assert!(!rejection.to_string().contains("CANARY_REQUEST_SECRET"));
        Ok(())
    }

    #[test]
    fn admit_enforces_flush_handoff_and_missing_command() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let payload = command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME);
        let command_frame = frame(&payload);
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"00000000PACK");
        let reader = CountingReader::new(stream);
        let handle = reader.bytes_read_handle();
        let admitted = admit_receive_pack(
            reader,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(admitted.header_bytes(), command_frame.len() + 4);
        assert_eq!(handle.get(), command_frame.len() + 4);
        let mut pack_stream = admitted.into_pack_stream();
        assert_eq!(pack_stream.bytes_read(), 0);
        let mut received = Vec::new();
        pack_stream.read_to_end(&mut received)?;
        assert_eq!(received, b"0000PACK");
        assert_eq!(pack_stream.bytes_read(), 8);

        let mut missing = Vec::new();
        missing.extend_from_slice(b"0000PACK");
        let (result, accounting, physical) = admit_counted(
            &missing,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::MissingCommand,
            "missing command flush",
        )?;
        assert_eq!(
            rejection.reason_code(),
            GitAuditReasonCode::ProtocolViolation
        );
        assert!(rejection.audit_submitted_refname().is_none());
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);

        let mut over_limit = PktLineLimits {
            max_header_bytes: command_frame.len() + 3,
            ..PktLineLimits::default()
        };
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"0000PACK");
        let (result, accounting, physical) =
            admit_counted(&stream, EXPECTED_REFNAME, &advertised, &over_limit);
        expect_rejection(
            result,
            ProtocolViolationKind::HeaderLimitExceeded,
            "over-limit flush",
        )?;
        assert_eq!(accounting.bytes_consumed, command_frame.len());
        assert_eq!(accounting.data_lines_seen, 1);
        assert_eq!(physical, command_frame.len() + 4);
        over_limit.max_header_bytes = command_frame.len() + 4;
        let mut exact_stream = command_frame.clone();
        exact_stream.extend_from_slice(b"0000");
        let (result, accounting, _) =
            admit_counted(&exact_stream, EXPECTED_REFNAME, &advertised, &over_limit);
        let admitted = expect_ok(result, "exact header limit flush")?;
        assert_eq!(admitted.header_bytes(), command_frame.len() + 4);
        assert_eq!(accounting.data_lines_seen, 1);

        let header_before_missing = PktLineLimits {
            max_header_bytes: 3,
            ..PktLineLimits::default()
        };
        let (result, _, _) = admit_counted(
            b"0000",
            EXPECTED_REFNAME,
            &advertised,
            &header_before_missing,
        );
        expect_rejection(
            result,
            ProtocolViolationKind::HeaderLimitExceeded,
            "header limit before missing command",
        )?;
        Ok(())
    }

    #[test]
    fn admit_enforces_custom_limits_exact_boundaries() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let line = command_payload(ZERO_OID, NEW_OID, EXPECTED_REFNAME);
        let command_frame = frame(&line);
        let frame_length = command_frame.len();
        assert!(frame_length <= MAX_COMMAND_LINE_LENGTH);

        let exact_line = PktLineLimits {
            max_line_bytes: frame_length,
            ..PktLineLimits::default()
        };
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &exact_line,
        )?;
        assert_eq!(admitted.header_bytes(), frame_length + 4);
        let under_line = PktLineLimits {
            max_line_bytes: frame_length - 1,
            ..PktLineLimits::default()
        };
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"0000PACK");
        let (result, accounting, physical) =
            admit_counted(&stream, EXPECTED_REFNAME, &advertised, &under_line);
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "command max_line_bytes under",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(accounting.data_lines_seen, 0);
        assert_eq!(physical, 4);

        let exact_command_line = PktLineLimits {
            max_command_line_bytes: frame_length,
            ..PktLineLimits::default()
        };
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &exact_command_line,
        )?;
        assert_eq!(admitted.header_bytes(), frame_length + 4);
        let under_command_line = PktLineLimits {
            max_command_line_bytes: frame_length - 1,
            ..PktLineLimits::default()
        };
        let (result, _, physical) = admit_counted(
            &command_frame,
            EXPECTED_REFNAME,
            &advertised,
            &under_command_line,
        );
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "command max_command_line_bytes under",
        )?;
        assert_eq!(physical, 4);

        let clamped_command = PktLineLimits {
            max_line_bytes: usize::MAX,
            max_command_line_bytes: usize::MAX,
            max_header_bytes: usize::MAX,
            ..PktLineLimits::default()
        };
        let mut over_clamped = b"1001".to_vec();
        over_clamped.extend_from_slice(&vec![b'a'; 4093]);
        let (result, accounting, physical) = admit_counted(
            &over_clamped,
            EXPECTED_REFNAME,
            &advertised,
            &clamped_command,
        );
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "hard command line clamp",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(physical, 4);
        let (result, _, _) = admit_counted(
            b"1000".as_ref(),
            EXPECTED_REFNAME,
            &advertised,
            &clamped_command,
        );
        expect_rejection(
            result,
            ProtocolViolationKind::TruncatedLine,
            "4096 passes line clamp",
        )?;

        let min_line = PktLineLimits {
            max_line_bytes: 1000,
            max_command_line_bytes: usize::MAX,
            ..PktLineLimits::default()
        };
        let (result, accounting, physical) =
            admit_counted(b"03e8".as_ref(), EXPECTED_REFNAME, &advertised, &min_line);
        expect_rejection(
            result,
            ProtocolViolationKind::TruncatedLine,
            "1000 passes min line limit",
        )?;
        assert_eq!(accounting.bytes_consumed, 0);
        assert_eq!(physical, 4);
        let (result, _, _) =
            admit_counted(b"03e9".as_ref(), EXPECTED_REFNAME, &advertised, &min_line);
        expect_rejection(
            result,
            ProtocolViolationKind::LineTooLong,
            "1001 rejected by min line limit",
        )?;

        let header_exact = PktLineLimits {
            max_header_bytes: frame_length + 4,
            ..PktLineLimits::default()
        };
        let mut stream = command_frame.clone();
        stream.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            stream.as_slice(),
            EXPECTED_REFNAME,
            &advertised,
            &header_exact,
        )?;
        assert_eq!(admitted.header_bytes(), frame_length + 4);

        let mut huge_header_stream = Vec::new();
        let huge_payload = vec![b'a'; PKT_LINE_MAX_LENGTH - 4];
        let huge_frame = frame(&huge_payload);
        for _ in 0..16 {
            huge_header_stream.extend_from_slice(&huge_frame);
        }
        let mut codec = PktLineReader::new(
            CountingReader::new(huge_header_stream),
            PktLineLimits {
                max_header_bytes: usize::MAX,
                max_line_bytes: usize::MAX,
                ..PktLineLimits::default()
            },
        );
        for _ in 0..16 {
            let decoded = codec.read_frame(PKT_LINE_MAX_LENGTH)?;
            assert!(matches!(decoded, PktLineFrame::Data(_)));
        }
        assert_eq!(codec.bytes_consumed(), 16 * PKT_LINE_MAX_LENGTH);
        let mut over_header_stream = Vec::new();
        for _ in 0..16 {
            over_header_stream.extend_from_slice(&huge_frame);
        }
        over_header_stream.extend_from_slice(b"fff0");
        let mut over_codec = PktLineReader::new(
            CountingReader::new(over_header_stream),
            PktLineLimits {
                max_header_bytes: usize::MAX,
                max_line_bytes: usize::MAX,
                ..PktLineLimits::default()
            },
        );
        for _ in 0..16 {
            let _ = over_codec.read_frame(PKT_LINE_MAX_LENGTH)?;
        }
        expect_rejection(
            over_codec.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::HeaderLimitExceeded,
            "hard header clamp",
        )?;
        assert_eq!(over_codec.bytes_consumed(), 16 * PKT_LINE_MAX_LENGTH);

        let cap_limits = PktLineLimits {
            max_capabilities: 1,
            ..PktLineLimits::default()
        };
        let token_stream =
            frame(format!("{OID_ONE} refs/heads/main\0report-status quiet\n").as_bytes());
        let (result, _, _) = parse_advertisement_counted(&token_stream, &cap_limits);
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "advert cap limit",
        )?;
        let clamped_cap_limits = PktLineLimits {
            max_capabilities: usize::MAX,
            ..PktLineLimits::default()
        };
        let tokens = (0..129)
            .map(|index| format!("token{index}"))
            .collect::<Vec<String>>()
            .join(" ");
        let stream = frame(format!("{OID_ONE} refs/heads/main\0{tokens}\n").as_bytes());
        let (result, _, _) = parse_advertisement_counted(&stream, &clamped_cap_limits);
        expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedCapability,
            "advert cap clamp",
        )?;

        let malformed_second_header = {
            let first = frame(&command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME));
            let mut data = first.clone();
            data.extend_from_slice(b"zzzzPACK");
            let one_limit = PktLineLimits {
                max_command_lines: 1,
                ..PktLineLimits::default()
            };
            let (result, _, _) = admit_counted(&data, EXPECTED_REFNAME, &advertised, &one_limit);
            result
        };
        expect_rejection(
            malformed_second_header,
            ProtocolViolationKind::MalformedLength,
            "header syntax before command gate",
        )?;
        Ok(())
    }

    #[test]
    fn admit_validates_expected_refname() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let line = command_payload(ZERO_OID, NEW_OID, EXPECTED_REFNAME);
        let mut stream = frame(&line);
        stream.extend_from_slice(b"0000PACK");
        let oversized_expected = format!("refs/heads/{}", "a".repeat(245));
        assert_eq!(oversized_expected.len(), 256);
        for expected in [
            String::new(),
            "HEAD".to_string(),
            "refs/tags/x".to_string(),
            "refs/notes/commits".to_string(),
            "refs/heads/agent/../escape".to_string(),
            "refs/heads/x\ny".to_string(),
            oversized_expected,
        ] {
            let reader = CountingReader::new(stream.clone());
            let handle = reader.bytes_read_handle();
            let (result, accounting) = admit_receive_pack_accounted(
                reader,
                &expected,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::InvalidExpectedRefname,
                "invalid expected refname",
            )?;
            assert_eq!(
                rejection.reason_code(),
                GitAuditReasonCode::ProtocolViolation
            );
            assert!(rejection.audit_submitted_refname().is_none());
            assert_eq!(accounting.bytes_consumed, 0);
            assert_eq!(accounting.data_lines_seen, 0);
            assert_eq!(handle.get(), 0);
        }
        let mut matching = frame(&command_payload(OID_ONE, OID_TWO, "refs/heads/main"));
        matching.extend_from_slice(b"0000");
        let admitted = admit_receive_pack(
            matching.as_slice(),
            "refs/heads/main",
            &advertised,
            &PktLineLimits::default(),
        )?;
        assert_eq!(admitted.command().refname, "refs/heads/main");
        let mismatched = frame(&command_payload(OID_ONE, OID_TWO, "refs/heads/other"));
        let (result, _, _) = admit_counted(
            &mismatched,
            "refs/heads/main",
            &advertised,
            &PktLineLimits::default(),
        );
        expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedRefname,
            "expected refname mismatch",
        )?;
        Ok(())
    }

    #[test]
    fn protocol_rejection_kinds_map_to_closed_audit_reasons() -> TestResult {
        let kinds = all_violation_kinds();
        assert_eq!(kinds.len(), 31);
        let mut tokens = BTreeSet::new();
        for kind in kinds {
            assert!(tokens.insert(kind.as_str()));
            assert_eq!(kind.to_string(), kind.as_str());
            let expected = match kind {
                ProtocolViolationKind::PushOptionsAdvertised
                | ProtocolViolationKind::PushOptionsRequested => {
                    GitAuditReasonCode::PushOptionsRejected
                }
                ProtocolViolationKind::ForbiddenNamespace
                | ProtocolViolationKind::InvalidRefname
                | ProtocolViolationKind::UnexpectedRefname
                | ProtocolViolationKind::DeletionRejected => GitAuditReasonCode::RefnameRejected,
                ProtocolViolationKind::MultipleReferencesRejected => {
                    GitAuditReasonCode::MultipleReferencesRejected
                }
                ProtocolViolationKind::MalformedLength
                | ProtocolViolationKind::LengthBelowFour
                | ProtocolViolationKind::LineTooLong
                | ProtocolViolationKind::TruncatedLength
                | ProtocolViolationKind::TruncatedLine
                | ProtocolViolationKind::UnexpectedEndOfStream
                | ProtocolViolationKind::ReadFailed
                | ProtocolViolationKind::InvalidControlByte
                | ProtocolViolationKind::UnexpectedNul
                | ProtocolViolationKind::UnsupportedProtocolVersion
                | ProtocolViolationKind::UnsupportedObjectFormat
                | ProtocolViolationKind::DelimiterRejected
                | ProtocolViolationKind::ResponseEndRejected
                | ProtocolViolationKind::HeaderLimitExceeded
                | ProtocolViolationKind::AdvertisementLineLimitExceeded
                | ProtocolViolationKind::CommandLineLimitExceeded
                | ProtocolViolationKind::EmptyAdvertisement
                | ProtocolViolationKind::MalformedAdvertisement
                | ProtocolViolationKind::MalformedCommand
                | ProtocolViolationKind::MissingCommand
                | ProtocolViolationKind::InvalidOid
                | ProtocolViolationKind::UnsupportedCapability
                | ProtocolViolationKind::InvalidExpectedRefname
                | ProtocolViolationKind::UnsupportedFeature => {
                    GitAuditReasonCode::ProtocolViolation
                }
            };
            let rejection = ProtocolRejection::new(kind);
            assert_eq!(rejection.reason_code(), expected);
            let token = expected.as_str();
            assert!(matches!(
                token,
                "push_options_rejected"
                    | "refname_rejected"
                    | "multiple_references_rejected"
                    | "protocol_violation"
            ));
            assert_eq!(GitAuditReasonCode::parse(token)?, expected);
            assert!(rejection.audit_submitted_refname().is_none());
        }
        assert_eq!(tokens.len(), 31);
        Ok(())
    }

    #[test]
    fn protocol_rejection_debug_display_and_giterror_are_redacted() -> TestResult {
        let advertised = CapabilitySet::gateway_default();
        let canary = "CANARY_SECRET_REF@example.invalid";
        let line = command_payload("bad-old", OID_TWO, canary);
        let (result, _, _) = admit_counted(
            &frame(&line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::InvalidOid,
            "redacted refname rejection",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());
        let canary_cap_line = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " push-option=CANARY_SECRET_CAP",
        );
        let (result, _, _) = admit_counted(
            &frame(&canary_cap_line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let cap_rejection = expect_rejection(
            result,
            ProtocolViolationKind::PushOptionsRequested,
            "redacted cap rejection",
        )?;
        let canary_version = frame(b"version CANARY_SECRET_VERSION\n");
        let (result, _, _) =
            parse_advertisement_counted(&canary_version, &PktLineLimits::default());
        let version_rejection = expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "redacted version rejection",
        )?;
        let canary_length = b"CANARY_SECRET_LENGTH".to_vec();
        let mut malformed =
            PktLineReader::new(CountingReader::new(canary_length), PktLineLimits::default());
        let length_rejection = expect_rejection(
            malformed.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::MalformedLength,
            "redacted length rejection",
        )?;
        let mut successive = PktLineReader::new(
            ScriptedReader::new(vec![ReadStep::Error(ErrorKind::Other)]),
            PktLineLimits::default(),
        );
        let io_rejection = expect_rejection(
            successive.read_frame(PKT_LINE_MAX_LENGTH),
            ProtocolViolationKind::ReadFailed,
            "redacted io rejection",
        )?;
        let safe_ref = "refs/heads/CANARY_SAFE_REF";
        let safe_line = command_payload(OID_ONE, OID_TWO, safe_ref);
        let (result, _, _) = admit_counted(
            &frame(&safe_line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let safe_rejection = expect_rejection(
            result,
            ProtocolViolationKind::UnexpectedRefname,
            "safe ref rejection",
        )?;
        assert_eq!(safe_rejection.audit_submitted_refname(), Some(safe_ref));

        for (rejection, canaries) in [
            (&rejection, &["CANARY_SECRET_REF", "example.invalid"][..]),
            (&cap_rejection, &["CANARY_SECRET_CAP"][..]),
            (&version_rejection, &["CANARY_SECRET_VERSION"][..]),
            (&length_rejection, &["CANARY_SECRET_LENGTH"][..]),
            (&io_rejection, &[CANARY_OS_ERROR_SECRET][..]),
            (&safe_rejection, &["CANARY_SAFE_REF"][..]),
        ] {
            let display = rejection.to_string();
            assert!(display.starts_with("receive-pack protocol violation: "));
            assert!(display.contains(rejection.kind().as_str()));
            let debug = format!("{rejection:?}");
            let alternate_debug = format!("{rejection:#?}");
            assert!(debug.starts_with("ProtocolRejection { kind: "));
            assert!(debug.contains("submitted_refname_present: "));
            let git_error = GitError::from(rejection.clone());
            let error_display = git_error.to_string();
            let error_debug = format!("{git_error:?}");
            for canary in canaries {
                assert!(!display.contains(canary));
                assert!(!debug.contains(canary));
                assert!(!alternate_debug.contains(canary));
                assert!(!error_display.contains(canary));
                assert!(!error_debug.contains(canary));
            }
        }
        assert!(format!("{safe_rejection:?}").contains("submitted_refname_present: true"));
        let cloned = safe_rejection.clone();
        assert_eq!(cloned, safe_rejection);
        let different = ProtocolRejection::new(ProtocolViolationKind::UnexpectedRefname);
        assert_ne!(different, safe_rejection);
        let converted = GitError::from(safe_rejection.clone());
        match converted {
            GitError::ProtocolViolation(inner) => {
                assert_eq!(inner.kind(), safe_rejection.kind());
                assert_eq!(inner.reason_code(), safe_rejection.reason_code());
                assert_eq!(
                    inner.audit_submitted_refname(),
                    safe_rejection.audit_submitted_refname()
                );
            }
            other => {
                return Err(test_error(format!(
                    "unexpected GitError variant: {other:?}"
                )));
            }
        }
        assert_eq!(
            display_static(),
            "receive-pack protocol violation: unexpected_refname"
        );
        Ok(())
    }

    fn display_static() -> String {
        ProtocolRejection::new(ProtocolViolationKind::UnexpectedRefname).to_string()
    }

    #[test]
    fn audit_safe_submitted_refname_grammar_and_inclusion_are_bound() -> TestResult {
        for safe in [
            "refs/tags/v1",
            "refs/notes/commits",
            "refs/remotes/origin/HEAD",
            "refs/stash",
            EXPECTED_REFNAME,
            "refs/foo/bar",
            "refs/heads/main",
        ] {
            assert_eq!(is_audit_safe_submitted_refname(safe), Some(safe));
        }
        let mut safe_255 = format!("refs/heads/{}", "a".repeat(244));
        assert_eq!(safe_255.len(), 255);
        assert_eq!(
            is_audit_safe_submitted_refname(&safe_255),
            Some(safe_255.as_str())
        );
        safe_255.push('a');
        assert_eq!(safe_255.len(), 256);
        assert_eq!(is_audit_safe_submitted_refname(&safe_255), None);
        safe_255.push('a');
        assert_eq!(safe_255.len(), 257);
        assert_eq!(is_audit_safe_submitted_refname(&safe_255), None);
        for unsafe_ref in [
            "",
            "HEAD",
            "refs/",
            "refs/heads/x@y",
            "refs/heads/x~1",
            "refs/heads/x^2",
            "refs/heads/x:y",
            "refs/heads/x?y",
            "refs/heads/x*y",
            "refs/heads/x[0]",
            "refs/heads/x\\y",
            "refs/heads/x=y",
            "refs/heads/x y",
            "refs/heads/x\ny",
            "refs/heads/x\u{80}",
            "refs/heads/../x",
            "refs/heads/x.lock",
        ] {
            assert_eq!(
                is_audit_safe_submitted_refname(unsafe_ref),
                None,
                "should reject {unsafe_ref}"
            );
        }
        let group_a = [
            ProtocolViolationKind::InvalidOid,
            ProtocolViolationKind::UnsupportedObjectFormat,
            ProtocolViolationKind::ForbiddenNamespace,
            ProtocolViolationKind::InvalidRefname,
            ProtocolViolationKind::UnexpectedRefname,
            ProtocolViolationKind::DeletionRejected,
            ProtocolViolationKind::PushOptionsRequested,
            ProtocolViolationKind::UnsupportedCapability,
        ];
        let group_b = [ProtocolViolationKind::MultipleReferencesRejected];
        let mut group_c = Vec::new();
        for kind in all_violation_kinds() {
            if !group_a.contains(&kind) && !group_b.contains(&kind) {
                group_c.push(kind);
            }
        }
        assert_eq!(group_a.len(), 8);
        assert_eq!(group_b.len(), 1);
        assert_eq!(group_c.len(), 22);
        for kind in group_a {
            let safe = ProtocolRejection::group_a(kind, EXPECTED_REFNAME);
            assert_eq!(safe.audit_submitted_refname(), Some(EXPECTED_REFNAME));
            assert_eq!(
                safe.reason_code(),
                ProtocolRejection::new(kind).reason_code()
            );
            assert_audit_event_valid(&safe)?;
            let unsafe_rejection = ProtocolRejection::group_a(kind, "refs/tags/x@y");
            assert!(unsafe_rejection.audit_submitted_refname().is_none());
        }
        for kind in group_b {
            let rejection = ProtocolRejection::group_b(kind, EXPECTED_REFNAME);
            assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
            assert_audit_event_valid(&rejection)?;
        }
        for kind in group_c {
            let rejection = ProtocolRejection::group_a(kind, EXPECTED_REFNAME);
            assert!(
                rejection.audit_submitted_refname().is_none(),
                "{kind:?} should always omit refname"
            );
            assert_audit_event_valid(&rejection)?;
        }

        let advertised = CapabilitySet::gateway_default();
        let safe_forbidden = "refs/tags/v1";
        let line = command_payload(OID_ONE, OID_TWO, safe_forbidden);
        let (result, _, _) = admit_counted(
            &frame(&line),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::ForbiddenNamespace,
            "forbidden safe",
        )?;
        assert_eq!(rejection.audit_submitted_refname(), Some(safe_forbidden));
        assert_audit_event_valid(&rejection)?;
        for unsafe_forbidden in ["refs/tags/x@y", "refs/tags/x=y", "refs/tags/x:y"] {
            let line = command_payload(OID_ONE, OID_TWO, unsafe_forbidden);
            let (result, _, _) = admit_counted(
                &frame(&line),
                EXPECTED_REFNAME,
                &advertised,
                &PktLineLimits::default(),
            );
            let rejection = expect_rejection(
                result,
                ProtocolViolationKind::ForbiddenNamespace,
                "forbidden unsafe",
            )?;
            assert!(rejection.audit_submitted_refname().is_none());
        }
        let version_cap =
            command_payload_with_capabilities(ZERO_OID, NEW_OID, EXPECTED_REFNAME, " version=1");
        let (result, _, _) = admit_counted(
            &frame(&version_cap),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedProtocolVersion,
            "version cap inclusion",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());
        let malformed_cap = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " report-status  side-band-64k",
        );
        let (result, _, _) = admit_counted(
            &frame(&malformed_cap),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::MalformedCommand,
            "malformed cap inclusion",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());
        let object_format_cap = command_payload_with_capabilities(
            ZERO_OID,
            NEW_OID,
            EXPECTED_REFNAME,
            " object-format=sha256",
        );
        let (result, _, _) = admit_counted(
            &frame(&object_format_cap),
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::UnsupportedObjectFormat,
            "object format cap inclusion",
        )?;
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_audit_event_valid(&rejection)?;

        let advertisement_rejection = {
            let stream = frame(format!("{OID_ONE} refs/heads/x@y\0\n").as_bytes());
            let (result, _, _) = parse_advertisement_counted(&stream, &PktLineLimits::default());
            expect_rejection(
                result,
                ProtocolViolationKind::InvalidRefname,
                "advert refname omission",
            )?
        };
        assert!(advertisement_rejection.audit_submitted_refname().is_none());

        let first_safe = frame(&command_payload(OID_ONE, OID_TWO, EXPECTED_REFNAME));
        let mut multiple = first_safe.clone();
        multiple.extend_from_slice(&frame(&command_payload(
            OID_ONE,
            OID_TWO,
            "refs/heads/other",
        )));
        let (result, _, _) = admit_counted(
            &multiple,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::MultipleReferencesRejected,
            "multiple ref audit",
        )?;
        assert_eq!(rejection.audit_submitted_refname(), Some(EXPECTED_REFNAME));
        assert_audit_event_valid(&rejection)?;

        let invalid_first = frame(&command_payload(OID_ONE, OID_TWO, "refs/heads/x@y"));
        let mut invalid_first_multiple = invalid_first.clone();
        invalid_first_multiple.extend_from_slice(&frame(&command_payload(
            OID_ONE,
            OID_TWO,
            EXPECTED_REFNAME,
        )));
        let (result, _, _) = admit_counted(
            &invalid_first_multiple,
            EXPECTED_REFNAME,
            &advertised,
            &PktLineLimits::default(),
        );
        let rejection = expect_rejection(
            result,
            ProtocolViolationKind::InvalidRefname,
            "invalid first prefers line one",
        )?;
        assert!(rejection.audit_submitted_refname().is_none());
        Ok(())
    }

    #[test]
    fn protocol_rejection_kind_display_is_static() {
        let rejection = ProtocolRejection::new(ProtocolViolationKind::ReadFailed);
        assert_eq!(
            rejection.to_string(),
            "receive-pack protocol violation: read_failed"
        );
        assert_eq!(rejection.kind().as_str(), "read_failed");
    }
}
