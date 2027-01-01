//! Streaming secret redactor for worker logs, PTY streams and artifacts.
//!
//! [`SecretRedactor`] combines two defenses:
//!
//! * a byte-exact Aho-Corasick matcher over known secret values (all
//!   overlapping matches are merged into maximal redacted spans);
//! * a bounded heuristic scanner for common token shapes (`sk-`, `ghp_`,
//!   `glpat-`, JWT-shaped `eyJ...` three-segment tokens) and private-key PEM
//!   blocks.
//!
//! Heuristic recognition runs on the original byte stream before known-secret
//! masking so a configured secret inside a PEM header or token prefix cannot
//! break structural recognition.
//!
//! Known-secret matches are computed on the original byte stream and their
//! intervals are unioned with heuristic redaction spans before any bytes are
//! emitted, so a known secret that contains or overlaps a heuristic token,
//! JWT or PEM span is masked in full.
//!
//! Redaction is byte-level and partition-invariant: feeding the same bytes in
//! any chunk split produces the same output as [`SecretRedactor::redact`],
//! including JWT-shaped runs longer than `max_jwt_bytes` (which are masked as
//! one deterministic over-redacted candidate run). Hold-back memory is
//! bounded by the longest known secret and the configured scanner bounds
//! (with hard upper caps); PEM blocks are suppressed as a state machine without
//! buffering the whole block. Redaction is defense-in-depth, not a guarantee
//! (`review-r7.md` §15.2(4)); arbitrary encodings, compression and unknown
//! high-entropy secrets can evade any pattern scanner.
//!
//! Known-secret values stored by [`SecretRedactor`] are zeroized on drop and
//! on every construction error path. The Aho-Corasick automaton stores an
//! internal copy of the pattern bytes that the dependency does not expose for
//! zeroization; that copy is a documented in-memory residual. Clones of
//! [`SecretRedactor`] share the compiled automaton via `Arc`, while each clone
//! keeps zeroizing copies of the known secret bytes.

use std::fmt;
use std::io::{self, Write};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::{Zeroize, Zeroizing};

/// Marker written in place of redacted bytes.
pub const SECRET_REDACTION_MARKER: &str = "<redacted>";

/// Minimum suffix length after token prefixes (`sk-`, `ghp_`, `glpat-`).
pub const DEFAULT_MIN_TOKEN_SUFFIX_BYTES: usize = 8;
/// Minimum first segment length of a JWT-shaped token (including `eyJ`).
pub const DEFAULT_JWT_MIN_HEADER_BYTES: usize = 8;
/// Minimum second segment length of a JWT-shaped token.
pub const DEFAULT_JWT_MIN_PAYLOAD_BYTES: usize = 4;
/// Minimum third segment length of a JWT-shaped token.
pub const DEFAULT_JWT_MIN_SIGNATURE_BYTES: usize = 4;
/// Maximum PEM header/end-marker line bytes before a candidate is rejected.
pub const DEFAULT_MAX_PEM_HEADER_BYTES: usize = 80;
/// Maximum bytes retained while validating a JWT-shaped candidate.
pub const DEFAULT_MAX_JWT_BYTES: usize = 8192;
/// Hard upper cap for `min_token_suffix` (bounds token candidate hold-back).
pub const MAX_MIN_TOKEN_SUFFIX_BYTES: usize = 4096;
/// Hard upper cap for `max_pem_header_bytes` (bounds PEM header hold-back).
pub const MAX_MAX_PEM_HEADER_BYTES: usize = 4096;
/// Hard upper cap for `max_jwt_bytes` (bounds JWT candidate hold-back).
pub const MAX_MAX_JWT_BYTES: usize = 1024 * 1024;

const TOKEN_PREFIXES: [&[u8]; 3] = [b"sk-", b"ghp_", b"glpat-"];
const JWT_PREFIX: &[u8] = b"eyJ";
const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"-----END ";
const PEM_PRIVATE_KEY_SUFFIX: &[u8] = b"PRIVATE KEY-----";
const MAX_SUPPORTED_PEM_LABEL_BYTES: usize = 32;

#[cfg(test)]
mod scan_work {
    use std::cell::Cell;

    thread_local! {
        static BYTES: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn reset() {
        BYTES.with(|counter| counter.set(0));
    }

    pub(super) fn add(bytes: usize) {
        BYTES.with(|counter| counter.set(counter.get().saturating_add(bytes as u64)));
    }

    pub(super) fn get() -> u64 {
        BYTES.with(Cell::get)
    }
}

#[cfg(test)]
fn record_scan_work(bytes: usize) {
    scan_work::add(bytes);
}

#[cfg(not(test))]
#[inline(always)]
fn record_scan_work(_bytes: usize) {}

/// Stable, secret-free redactor construction errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedactorError {
    EmptyKnownSecret,
    InvalidConfig(&'static str),
    AutomatonBuild,
}

impl fmt::Display for RedactorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKnownSecret => formatter.write_str("known secret must not be empty"),
            Self::InvalidConfig(reason) => write!(formatter, "invalid redactor config: {reason}"),
            Self::AutomatonBuild => formatter.write_str("known-secret matcher build failed"),
        }
    }
}

impl std::error::Error for RedactorError {}

/// Heuristic scanner bounds and redaction marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretRedactorConfig {
    pub marker: String,
    pub min_token_suffix: usize,
    pub jwt_min_header_bytes: usize,
    pub jwt_min_payload_bytes: usize,
    pub jwt_min_signature_bytes: usize,
    pub max_pem_header_bytes: usize,
    pub max_jwt_bytes: usize,
}

impl Default for SecretRedactorConfig {
    fn default() -> Self {
        Self {
            marker: SECRET_REDACTION_MARKER.to_string(),
            min_token_suffix: DEFAULT_MIN_TOKEN_SUFFIX_BYTES,
            jwt_min_header_bytes: DEFAULT_JWT_MIN_HEADER_BYTES,
            jwt_min_payload_bytes: DEFAULT_JWT_MIN_PAYLOAD_BYTES,
            jwt_min_signature_bytes: DEFAULT_JWT_MIN_SIGNATURE_BYTES,
            max_pem_header_bytes: DEFAULT_MAX_PEM_HEADER_BYTES,
            max_jwt_bytes: DEFAULT_MAX_JWT_BYTES,
        }
    }
}

impl SecretRedactorConfig {
    fn validate(&self) -> Result<(), RedactorError> {
        if self.marker.is_empty() {
            return Err(RedactorError::InvalidConfig("marker must not be empty"));
        }
        if self.min_token_suffix == 0 {
            return Err(RedactorError::InvalidConfig(
                "min_token_suffix must be positive",
            ));
        }
        if self.jwt_min_header_bytes == 0
            || self.jwt_min_payload_bytes == 0
            || self.jwt_min_signature_bytes == 0
        {
            return Err(RedactorError::InvalidConfig(
                "jwt segment minimum lengths must be positive",
            ));
        }
        let minimum_jwt_bytes = self
            .jwt_min_header_bytes
            .checked_add(self.jwt_min_payload_bytes)
            .and_then(|value| value.checked_add(self.jwt_min_signature_bytes))
            .and_then(|value| value.checked_add(2))
            .ok_or(RedactorError::InvalidConfig("jwt minimum lengths overflow"))?;
        if self.max_jwt_bytes < minimum_jwt_bytes {
            return Err(RedactorError::InvalidConfig(
                "max_jwt_bytes is smaller than the minimum JWT shape",
            ));
        }
        if self.min_token_suffix > MAX_MIN_TOKEN_SUFFIX_BYTES {
            return Err(RedactorError::InvalidConfig(
                "min_token_suffix exceeds hard cap",
            ));
        }
        if self.max_jwt_bytes > MAX_MAX_JWT_BYTES {
            return Err(RedactorError::InvalidConfig(
                "max_jwt_bytes exceeds hard cap",
            ));
        }
        if self.max_pem_header_bytes > MAX_MAX_PEM_HEADER_BYTES {
            return Err(RedactorError::InvalidConfig(
                "max_pem_header_bytes exceeds hard cap",
            ));
        }
        let minimum_pem_line = PEM_BEGIN_PREFIX
            .len()
            .saturating_add(MAX_SUPPORTED_PEM_LABEL_BYTES)
            .saturating_add(1)
            .saturating_add(PEM_PRIVATE_KEY_SUFFIX.len());
        if self.max_pem_header_bytes < minimum_pem_line {
            return Err(RedactorError::InvalidConfig(
                "max_pem_header_bytes is too small for supported PEM labels",
            ));
        }
        Ok(())
    }
}

/// Streaming secret masker. Known secrets are zeroized on drop (apart from the
/// dependency-owned Aho-Corasick pattern copy) and never printed by `Debug`.
#[derive(Clone)]
pub struct SecretRedactor {
    config: SecretRedactorConfig,
    known_secrets: Vec<Zeroizing<Vec<u8>>>,
    automaton: Option<Arc<AhoCorasick>>,
    max_known_length: usize,
}

impl fmt::Debug for SecretRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretRedactor")
            .field("config", &self.config)
            .field("known_secret_count", &self.known_secrets.len())
            .field("known_secrets", &"<redacted>")
            .finish()
    }
}

impl SecretRedactor {
    /// Builds a redactor with default heuristic bounds.
    pub fn new(
        known_secrets: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<Self, RedactorError> {
        Self::with_config(SecretRedactorConfig::default(), known_secrets)
    }

    /// Builds a redactor with explicit bounds and known secrets.
    ///
    /// Empty known secrets are rejected. Duplicate known secrets are
    /// deduplicated; overlapping matches are merged into a single redaction
    /// span. The marker must not contain a known secret.
    pub fn with_config(
        config: SecretRedactorConfig,
        known_secrets: impl IntoIterator<Item = impl AsRef<[u8]>>,
    ) -> Result<Self, RedactorError> {
        config.validate()?;
        let mut unique: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for secret in known_secrets {
            let bytes = secret.as_ref();
            if bytes.is_empty() {
                return Err(RedactorError::EmptyKnownSecret);
            }
            unique.push(Zeroizing::new(bytes.to_vec()));
        }
        unique.sort_unstable_by(|left, right| left.as_slice().cmp(right.as_slice()));
        unique.dedup_by(|left, right| left.as_slice() == right.as_slice());
        let max_known_length = unique.iter().map(|secret| secret.len()).max().unwrap_or(0);
        let marker_bytes = config.marker.as_bytes();
        if unique.iter().any(|pattern| {
            marker_bytes
                .windows(pattern.len())
                .any(|window| window == pattern.as_slice())
        }) {
            return Err(RedactorError::InvalidConfig(
                "marker must not contain a known secret",
            ));
        }
        let automaton = if unique.is_empty() {
            None
        } else {
            Some(Arc::new(
                AhoCorasick::builder()
                    .match_kind(MatchKind::Standard)
                    .build(unique.iter().map(|pattern| pattern.as_slice()))
                    .map_err(|_| RedactorError::AutomatonBuild)?,
            ))
        };
        Ok(Self {
            config,
            known_secrets: unique,
            automaton,
            max_known_length,
        })
    }

    /// Redacts one complete byte slice.
    pub fn redact(&self, input: &[u8]) -> Vec<u8> {
        let mut stream = self.stream();
        let mut output = stream.push(input);
        output.extend(stream.finish());
        output
    }

    /// Redacts one complete string.
    pub fn redact_str(&self, input: &str) -> String {
        let output = self.redact(input.as_bytes());
        String::from_utf8(output)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
    }

    /// Creates a streaming redactor whose output is independent of chunk
    /// boundaries.
    pub fn stream(&self) -> RedactingStream<'_> {
        RedactingStream {
            redactor: self,
            state: StreamState::default(),
        }
    }

    /// Builds a writer that redacts every write before forwarding to `inner`.
    pub fn writer<W: Write>(&self, inner: W) -> RedactingWriter<W> {
        RedactingWriter {
            inner: Some(inner),
            redactor: self.clone(),
            state: StreamState::default(),
            finished: false,
        }
    }
}

impl Drop for SecretRedactor {
    fn drop(&mut self) {
        for secret in &mut self.known_secrets {
            secret.zeroize();
        }
    }
}

/// Streaming redactor state bound to a [`SecretRedactor`].
pub struct RedactingStream<'a> {
    redactor: &'a SecretRedactor,
    state: StreamState,
}

impl RedactingStream<'_> {
    /// Feeds a chunk and returns the bytes whose redaction is already decided.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.state.push(self.redactor, chunk)
    }

    /// Finishes the stream, flushing any held-back bytes.
    pub fn finish(mut self) -> Vec<u8> {
        self.state.finish(self.redactor)
    }
}

#[derive(Default)]
struct StreamState {
    pending: Vec<u8>,
    base: u64,
    heuristic_state: HeuristicState,
    heuristic_pos: u64,
    heuristic_open: Option<(u64, u64)>,
    spans: Vec<(u64, u64)>,
    known_scanned_end: u64,
    emitted: u64,
    suppress_end: u64,
    cursor: ScanCursor,
}

/// Absolute-offset scan watermarks for streaming heuristic states. Using
/// absolute offsets keeps every watermark valid across pending-buffer
/// compaction and lets each streamed byte be inspected once per candidate.
#[derive(Default)]
struct ScanCursor {
    candidate: u64,
    scanned: u64,
    token_header_start: Option<u64>,
    token_header_scanned: u64,
    token_header_eyj: Option<u64>,
    token_header_match_state: u8,
    token_header_match_start: u64,
    jwt_run_start: u64,
    jwt_run_scanned: u64,
    jwt_continue_dot1: Option<u64>,
    jwt_continue_eyj: u64,
    jwt_continue_token_start: u64,
    jwt_continue_scanned: u64,
    oversize_scanned: u64,
    pem_newline_negative_from: u64,
    pem_newline_negative_until: u64,
    pem_suffix_next_start: u64,
    pem_suffix_found_at: Option<u64>,
    pem_label_invalid_abs: Option<u64>,
}

impl ScanCursor {
    /// Returns the pending-buffer index at which scanning resumes for
    /// `candidate_abs`. A different candidate resets the watermark.
    fn resume(&mut self, candidate_abs: u64, base: u64, pending_len: usize) -> usize {
        let pending_end = base + pending_len as u64;
        if self.candidate != candidate_abs
            || self.scanned < candidate_abs
            || self.scanned > pending_end
        {
            self.candidate = candidate_abs;
            self.scanned = candidate_abs;
        }
        (self.scanned - base) as usize
    }

    fn mark(&mut self, candidate_abs: u64, scanned_abs: u64) {
        self.candidate = candidate_abs;
        self.scanned = scanned_abs;
    }

    fn ensure_token_header(&mut self, start_abs: u64) {
        if self.token_header_start != Some(start_abs) {
            self.token_header_start = Some(start_abs);
            self.token_header_scanned = start_abs;
            self.token_header_eyj = None;
            self.token_header_match_state = 0;
            self.token_header_match_start = 0;
        }
    }

    /// Tracks the first complete `eyJ` in a confirmed token's dot-free header
    /// segment so an embedded JWT can extend the token mask through its
    /// signature. Later `eyJ` occurrences never overwrite the first one.
    fn observe_token_header(&mut self, start_abs: u64, end_abs: u64, base: u64, pending: &[u8]) {
        self.ensure_token_header(start_abs);
        if end_abs <= self.token_header_scanned {
            return;
        }
        let from_abs = self.token_header_scanned.max(start_abs);
        if self.token_header_eyj.is_none() {
            let start_index = (from_abs - base) as usize;
            let end_index = (end_abs - base) as usize;
            for (relative, &byte) in pending[start_index..end_index].iter().enumerate() {
                let absolute = from_abs + relative as u64;
                if byte == b'e' {
                    self.token_header_match_state = 1;
                    self.token_header_match_start = absolute;
                } else if self.token_header_match_state == 1 && byte == b'y' {
                    self.token_header_match_state = 2;
                } else if self.token_header_match_state == 2 && byte == b'J' {
                    self.token_header_eyj = Some(self.token_header_match_start);
                    self.token_header_match_state = 0;
                    break;
                } else {
                    self.token_header_match_state = 0;
                }
            }
        }
        self.token_header_scanned = self.token_header_scanned.max(end_abs);
    }

    /// Returns the absolute `eyJ` start when the confirmed token header ends
    /// at `dot1_abs` and can be the header segment of a valid JWT.
    fn token_header_eyj_admissible(&self, dot1_abs: u64, min_header_bytes: usize) -> Option<u64> {
        let start_abs = self.token_header_start?;
        let eyj_abs = self.token_header_eyj?;
        (eyj_abs >= start_abs && eyj_abs.saturating_add(min_header_bytes as u64) <= dot1_abs)
            .then_some(eyj_abs)
    }

    fn begin_jwt_run(&mut self, start_abs: u64) {
        self.jwt_run_start = start_abs;
        self.jwt_run_scanned = start_abs;
    }

    fn clear_jwt_run(&mut self) {
        self.jwt_run_start = 0;
        self.jwt_run_scanned = 0;
    }

    fn begin_jwt_continue(&mut self, dot1_abs: u64, token_start: u64, eyj_abs: u64) {
        self.jwt_continue_dot1 = Some(dot1_abs);
        self.jwt_continue_eyj = eyj_abs;
        self.jwt_continue_token_start = token_start;
        self.jwt_continue_scanned = dot1_abs;
    }

    fn clear_jwt_continue(&mut self) {
        self.jwt_continue_dot1 = None;
        self.jwt_continue_eyj = 0;
        self.jwt_continue_token_start = 0;
        self.jwt_continue_scanned = 0;
    }
}

impl Drop for StreamState {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

#[derive(Clone, Copy, Default)]
enum HeuristicState {
    #[default]
    Normal,
    TokenSuppress,
    JwtRun,
    JwtContinue,
    Pem,
    JwtOversize,
}

trait HeuristicSink {
    fn begin_mask(&mut self, start: u64);
    fn extend_mask(&mut self, end: u64);
    fn close_mask(&mut self, end: u64);
    fn add_span(&mut self, start: u64, end: u64);
}

struct SpanSink<'a> {
    open: &'a mut Option<(u64, u64)>,
    spans: &'a mut Vec<(u64, u64)>,
}

impl HeuristicSink for SpanSink<'_> {
    fn begin_mask(&mut self, start: u64) {
        debug_assert!(self.open.is_none());
        if self.open.is_none() {
            *self.open = Some((start, start));
        }
    }

    fn extend_mask(&mut self, end: u64) {
        if let Some((_, open_end)) = self.open.as_mut()
            && end > *open_end
        {
            *open_end = end;
        }
    }

    fn close_mask(&mut self, end: u64) {
        self.extend_mask(end);
        if let Some(span) = self.open.take() {
            add_merged_span(self.spans, span.0, span.1);
        }
    }

    fn add_span(&mut self, start: u64, end: u64) {
        add_merged_span(self.spans, start, end);
    }
}

fn add_merged_span(spans: &mut Vec<(u64, u64)>, start: u64, end: u64) {
    if end <= start {
        return;
    }
    let insert_at = spans.partition_point(|&(_, existing_end)| existing_end < start);
    let mut merged_start = start;
    let mut merged_end = end;
    let mut remove_end = insert_at;
    while remove_end < spans.len() && spans[remove_end].0 <= merged_end {
        merged_start = merged_start.min(spans[remove_end].0);
        merged_end = merged_end.max(spans[remove_end].1);
        remove_end += 1;
    }
    spans.splice(
        insert_at..remove_end,
        std::iter::once((merged_start, merged_end)),
    );
}

impl StreamState {
    fn pending_end(&self) -> u64 {
        self.base + self.pending.len() as u64
    }

    fn known_safe_frontier(&self, redactor: &SecretRedactor, finalize: bool) -> u64 {
        if finalize {
            return self.pending_end();
        }
        if redactor.automaton.is_none() || redactor.max_known_length == 0 {
            return self.pending_end();
        }
        let max_len = redactor.max_known_length;
        let len = self.pending.len();
        if len < max_len {
            self.base
        } else {
            self.base + (len - max_len + 1) as u64
        }
    }

    fn scan_known_matches(&mut self, redactor: &SecretRedactor) {
        let Some(automaton) = redactor.automaton.as_deref() else {
            self.known_scanned_end = self.pending_end();
            return;
        };
        let max_len = redactor.max_known_length;
        if max_len == 0 {
            self.known_scanned_end = self.pending_end();
            return;
        }
        let scan_from_absolute = self
            .known_scanned_end
            .saturating_sub((max_len - 1) as u64)
            .max(self.base);
        let start_index = (scan_from_absolute - self.base) as usize;
        if start_index >= self.pending.len() {
            self.known_scanned_end = self.pending_end();
            return;
        }
        let window_start = self.base + start_index as u64;
        let new_matches: Vec<(u64, u64)> = automaton
            .find_overlapping_iter(&self.pending[start_index..])
            .filter_map(|found| {
                let start = window_start + found.start() as u64;
                let end = window_start + found.end() as u64;
                (end > self.known_scanned_end).then_some((start, end))
            })
            .collect();
        for (start, end) in new_matches {
            add_merged_span(&mut self.spans, start, end);
        }
        self.known_scanned_end = self.pending_end();
    }

    fn advance_heuristic(&mut self, redactor: &SecretRedactor, finalize: bool) {
        let base = self.base;
        if self.heuristic_pos < base {
            self.heuristic_pos = base;
        }
        let mut offset = (self.heuristic_pos - base) as usize;
        if offset > self.pending.len() {
            offset = self.pending.len();
        }
        {
            let mut sink = SpanSink {
                open: &mut self.heuristic_open,
                spans: &mut self.spans,
            };
            drain_heuristic(
                &redactor.config,
                &mut self.heuristic_state,
                &mut self.pending,
                &mut offset,
                finalize,
                &mut sink,
                base,
                &mut self.cursor,
            );
            if finalize {
                sink.close_mask(base + offset as u64);
            }
        }
        self.heuristic_pos = base + offset as u64;
    }

    fn emit(&mut self, redactor: &SecretRedactor, output: &mut Vec<u8>, finalize: bool) {
        let plain_safe = if finalize {
            self.pending_end()
        } else {
            self.heuristic_pos
                .min(self.known_safe_frontier(redactor, false))
        }
        .max(self.base);
        let mut effective = self.spans.clone();
        if let Some((start, end)) = self.heuristic_open {
            add_merged_span(&mut effective, start, end);
        }
        let marker = redactor.config.marker.as_bytes();
        let base = self.base;
        let pending_len = self.pending.len();
        let mut cursor = self.emitted.max(base);
        let mut suppress_end = self.suppress_end;
        for (start, end) in effective {
            if end <= cursor {
                continue;
            }
            if suppress_end > 0 && start <= suppress_end {
                suppress_end = suppress_end.max(end);
                cursor = cursor.max(end);
                continue;
            }
            if start >= plain_safe {
                break;
            }
            if start < cursor {
                debug_assert!(
                    suppress_end > 0 && start <= suppress_end,
                    "redaction span starts inside already emitted plain bytes"
                );
                cursor = cursor.max(end);
                suppress_end = suppress_end.max(end);
                continue;
            }
            if start > cursor {
                let from = (cursor - base) as usize;
                let to = (start - base) as usize;
                debug_assert!(from <= to && to <= pending_len);
                output.extend_from_slice(&self.pending[from..to]);
            }
            output.extend_from_slice(marker);
            cursor = end;
            suppress_end = suppress_end.max(end);
        }
        if cursor < plain_safe {
            let from = (cursor - base) as usize;
            let to = (plain_safe - base) as usize;
            debug_assert!(from <= to && to <= pending_len);
            output.extend_from_slice(&self.pending[from..to]);
            cursor = plain_safe;
        }
        self.emitted = cursor;
        self.suppress_end = suppress_end;
        let emitted = self.emitted;
        self.spans
            .retain(|&(start, end)| end > emitted && end > start);
    }

    fn compact(&mut self, redactor: &SecretRedactor) {
        let known_safe = self.known_safe_frontier(redactor, false);
        let limit = self
            .emitted
            .min(self.heuristic_pos)
            .min(known_safe)
            .min(self.pending_end());
        if limit <= self.base {
            return;
        }
        let drop_count = ((limit - self.base) as usize).min(self.pending.len());
        if drop_count == 0 {
            return;
        }
        self.pending[..drop_count].zeroize();
        self.pending.drain(..drop_count);
        self.base += drop_count as u64;
        let emitted = self.emitted;
        self.spans
            .retain(|&(start, end)| end > emitted && end > start);
    }

    fn push(&mut self, redactor: &SecretRedactor, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        self.pending.extend_from_slice(chunk);
        self.scan_known_matches(redactor);
        self.advance_heuristic(redactor, false);
        let mut output = Vec::new();
        self.emit(redactor, &mut output, false);
        self.compact(redactor);
        output
    }

    fn finish(&mut self, redactor: &SecretRedactor) -> Vec<u8> {
        self.advance_heuristic(redactor, true);
        self.scan_known_matches(redactor);
        let mut output = Vec::new();
        self.emit(redactor, &mut output, true);
        self.pending.zeroize();
        self.pending.clear();
        self.spans.clear();
        self.heuristic_open = None;
        output
    }
}

fn emit_plain_prefix(pending: &[u8], offset: &mut usize) {
    if *offset < pending.len() {
        *offset += 1;
    }
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

fn is_jwt_run_char(byte: u8) -> bool {
    is_token_char(byte) || byte == b'.'
}

fn is_label_char(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' ' || byte == b'-'
}

fn is_trigger_byte(byte: u8) -> bool {
    matches!(byte, b'-' | b's' | b'g' | b'e')
}

#[allow(clippy::too_many_arguments)]
fn drain_heuristic(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    finalize: bool,
    sink: &mut dyn HeuristicSink,
    base: u64,
    cursor: &mut ScanCursor,
) {
    while *offset < pending.len() {
        let progressed = match *state {
            HeuristicState::Normal => {
                normal_step(config, state, pending, offset, sink, finalize, base, cursor)
            }
            HeuristicState::TokenSuppress => {
                token_suppress_step(config, state, pending, offset, sink, base, finalize, cursor)
            }
            HeuristicState::JwtRun => {
                jwt_run_step(config, state, pending, offset, sink, base, finalize, cursor)
            }
            HeuristicState::JwtContinue => {
                jwt_continue_step(config, state, pending, offset, sink, base, finalize, cursor)
            }
            HeuristicState::JwtOversize => {
                jwt_oversize_step(state, pending, offset, sink, base, finalize, cursor)
            }
            HeuristicState::Pem => pem_step(
                state,
                pending,
                offset,
                config.max_pem_header_bytes,
                finalize,
                sink,
                base,
                cursor,
            ),
        };
        if !progressed {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn normal_step(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    finalize: bool,
    base: u64,
    cursor: &mut ScanCursor,
) -> bool {
    let rest = &pending[*offset..];
    let Some(trigger) = rest.iter().position(|byte| is_trigger_byte(*byte)) else {
        *offset += rest.len();
        return false;
    };
    if trigger > 0 {
        *offset += trigger;
        return true;
    }
    match rest[0] {
        b'-' => pem_begin_step(config, state, pending, offset, sink, finalize, base, cursor),
        b's' | b'g' => token_step(config, state, pending, offset, sink, finalize, base, cursor),
        b'e' => jwt_step(config, state, pending, offset, sink, finalize, base, cursor),
        _ => {
            emit_plain_prefix(pending, offset);
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pem_begin_step(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    finalize: bool,
    base: u64,
    cursor: &mut ScanCursor,
) -> bool {
    let rest = &pending[*offset..];
    if rest.len() < PEM_BEGIN_PREFIX.len() {
        if PEM_BEGIN_PREFIX.starts_with(rest) {
            if finalize {
                emit_plain_prefix(pending, offset);
                return true;
            }
            return false;
        }
        emit_plain_prefix(pending, offset);
        return true;
    }
    if !rest.starts_with(PEM_BEGIN_PREFIX) {
        emit_plain_prefix(pending, offset);
        return true;
    }
    let max_header = config.max_pem_header_bytes;
    let search_limit = rest.len().min(max_header.saturating_add(2));
    let candidate_abs = base + *offset as u64;
    let scanned_index = cursor.resume(candidate_abs, base, pending.len());
    let scanned_rel = scanned_index
        .saturating_sub(*offset)
        .max(PEM_BEGIN_PREFIX.len())
        .min(search_limit);
    let newline = rest[scanned_rel..search_limit]
        .iter()
        .position(|&byte| byte == b'\n')
        .map(|position| scanned_rel + position);
    match newline {
        Some(newline) => {
            let line = strip_cr(&rest[..newline]);
            if line.len() > max_header {
                emit_plain_prefix(pending, offset);
                return true;
            }
            if is_private_key_begin_line(line) {
                let start = base + *offset as u64;
                *offset += newline + 1;
                let end = base + *offset as u64;
                sink.begin_mask(start);
                sink.extend_mask(end);
                *state = HeuristicState::Pem;
            } else {
                emit_plain_prefix(pending, offset);
            }
            true
        }
        None => {
            if rest.len() >= max_header.saturating_add(2) {
                emit_plain_prefix(pending, offset);
                return true;
            }
            if finalize {
                let line = strip_cr(rest);
                if line.len() <= max_header && is_private_key_begin_line(line) {
                    let start = base + *offset as u64;
                    *offset += rest.len();
                    let end = base + *offset as u64;
                    sink.begin_mask(start);
                    sink.extend_mask(end);
                    *state = HeuristicState::Pem;
                } else {
                    emit_plain_prefix(pending, offset);
                }
                return true;
            }
            cursor.mark(candidate_abs, base + (*offset + search_limit) as u64);
            false
        }
    }
}

fn strip_cr(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\r").unwrap_or(bytes)
}

fn is_private_key_begin_line(line: &[u8]) -> bool {
    if !line.starts_with(PEM_BEGIN_PREFIX) || !line.ends_with(PEM_PRIVATE_KEY_SUFFIX) {
        return false;
    }
    let middle_end = line.len() - PEM_PRIVATE_KEY_SUFFIX.len();
    if middle_end < PEM_BEGIN_PREFIX.len() {
        return false;
    }
    let middle = &line[PEM_BEGIN_PREFIX.len()..middle_end];
    let label = if middle.is_empty() {
        middle
    } else {
        let Some(label) = middle.strip_suffix(b" ") else {
            return false;
        };
        label
    };
    label.len() <= MAX_SUPPORTED_PEM_LABEL_BYTES && label.iter().all(|byte| is_label_char(*byte))
}

fn pem_prefix_ending_at_delimiter(rest: &[u8], delimiter: usize) -> Option<usize> {
    let prefix_len = PEM_BEGIN_PREFIX.len();
    if delimiter + 1 < prefix_len {
        return None;
    }
    let start = delimiter + 1 - prefix_len;
    (rest[start..].starts_with(PEM_BEGIN_PREFIX)
        && rest.get(delimiter) == Some(&b' ')
        && start + prefix_len == delimiter + 1)
        .then_some(start)
}

fn partial_pem_prefix_start(bytes: &[u8]) -> Option<usize> {
    let max_len = (PEM_BEGIN_PREFIX.len() - 1).min(bytes.len());
    (1..=max_len).rev().find_map(|length| {
        let start = bytes.len() - length;
        (bytes[start..] == PEM_BEGIN_PREFIX[..length]).then_some(start)
    })
}

#[allow(clippy::too_many_arguments)]
fn token_step(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    finalize: bool,
    base: u64,
    cursor: &mut ScanCursor,
) -> bool {
    let rest = &pending[*offset..];
    let mut matched_prefix = None;
    let mut waiting_for_prefix = false;
    for prefix in TOKEN_PREFIXES {
        if rest.len() < prefix.len() {
            if prefix.starts_with(rest) {
                waiting_for_prefix = true;
            }
            continue;
        }
        if rest.starts_with(prefix) {
            matched_prefix = Some(prefix);
            break;
        }
    }
    let Some(prefix) = matched_prefix else {
        if waiting_for_prefix && !finalize {
            return false;
        }
        emit_plain_prefix(pending, offset);
        return true;
    };
    let prefix_len = prefix.len();
    let candidate_abs = base + *offset as u64;
    let start = candidate_abs;
    cursor.ensure_token_header(start);
    let scanned_index = cursor.resume(candidate_abs, base, pending.len());
    let scan_start = scanned_index
        .saturating_sub(*offset)
        .max(prefix_len)
        .min(rest.len());
    let delimiter = rest[scan_start..]
        .iter()
        .position(|byte| !is_token_char(*byte))
        .map(|position| scan_start + position);
    let header_end = delimiter.unwrap_or(rest.len());
    cursor.observe_token_header(start, start + header_end as u64, base, pending);
    if let Some(delimiter) = delimiter {
        if let Some(pem_start) = pem_prefix_ending_at_delimiter(rest, delimiter) {
            let confirmed_before =
                pem_start >= prefix_len && pem_start - prefix_len >= config.min_token_suffix;
            if confirmed_before {
                *offset += pem_start;
                sink.begin_mask(start);
                sink.close_mask(base + *offset as u64);
            } else {
                emit_plain_prefix(pending, offset);
            }
            return true;
        }
        let token_run = delimiter - prefix_len;
        let confirmed = token_run >= config.min_token_suffix;
        if confirmed {
            let dot1_abs = start + delimiter as u64;
            if rest[delimiter] == b'.'
                && let Some(eyj_abs) =
                    cursor.token_header_eyj_admissible(dot1_abs, config.jwt_min_header_bytes)
            {
                *offset += delimiter;
                sink.begin_mask(start);
                sink.close_mask(dot1_abs);
                cursor.begin_jwt_continue(dot1_abs, start, eyj_abs);
                *state = HeuristicState::JwtContinue;
                return true;
            }
            *offset += delimiter;
            sink.begin_mask(start);
            sink.close_mask(base + *offset as u64);
        } else {
            emit_plain_prefix(pending, offset);
        }
        return true;
    }
    let rest_len = rest.len();
    if finalize {
        let token_run = rest_len - prefix_len;
        if token_run >= config.min_token_suffix {
            *offset += rest_len;
            sink.begin_mask(start);
            sink.close_mask(base + *offset as u64);
        } else {
            emit_plain_prefix(pending, offset);
        }
        return true;
    }
    // Do not confirm on bytes that may turn out to be a PEM `-----BEGIN `
    // barrier suffix; that keeps one-shot, chunked and resumable output
    // identical for short tokens adjacent to PEM blocks.
    let safe_len = partial_pem_prefix_start(rest).unwrap_or(rest_len);
    let safe_confirmed = safe_len >= prefix_len && safe_len - prefix_len >= config.min_token_suffix;
    if safe_confirmed {
        *offset += safe_len;
        sink.begin_mask(start);
        sink.extend_mask(base + *offset as u64);
        *state = HeuristicState::TokenSuppress;
        return true;
    }
    cursor.mark(candidate_abs, base + pending.len() as u64);
    false
}

#[allow(clippy::too_many_arguments)]
fn jwt_step(
    _config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    _sink: &mut dyn HeuristicSink,
    finalize: bool,
    base: u64,
    cursor: &mut ScanCursor,
) -> bool {
    let rest = &pending[*offset..];
    if rest.len() < JWT_PREFIX.len() {
        if JWT_PREFIX.starts_with(rest) {
            if finalize {
                emit_plain_prefix(pending, offset);
                return true;
            }
            return false;
        }
        emit_plain_prefix(pending, offset);
        return true;
    }
    if !rest.starts_with(JWT_PREFIX) {
        emit_plain_prefix(pending, offset);
        return true;
    }
    cursor.begin_jwt_run(base + *offset as u64);
    *state = HeuristicState::JwtRun;
    true
}

#[derive(Clone, Copy)]
struct SegmentMeta {
    start: u64,
    end: u64,
    eyj: Option<u64>,
}

fn find_earliest_token_prefix(bytes: &[u8]) -> Option<(usize, usize)> {
    for (index, &byte) in bytes.iter().enumerate() {
        if byte != b's' && byte != b'g' {
            continue;
        }
        let rest = &bytes[index..];
        for prefix in TOKEN_PREFIXES {
            if rest.starts_with(prefix) {
                return Some((index, prefix.len()));
            }
        }
    }
    None
}

/// Emits every token span and every valid JWT triple span in a contiguous
/// dot-delimited run segment list. `initial` carries the metadata of an
/// already-consumed first segment (the confirmed token header) whose token
/// span was emitted by the caller. Adjacent/overlapping triples, including a
/// header segment that is also an earlier triple's signature, are all
/// emitted and merged by the span sink.
fn analyze_segments(
    config: &SecretRedactorConfig,
    initial: Option<SegmentMeta>,
    slice_start_abs: u64,
    slice: &[u8],
    emit: &mut dyn FnMut(u64, u64),
) {
    record_scan_work(slice.len());
    let mut previous: Option<SegmentMeta> = None;
    let mut header: Option<SegmentMeta> = None;
    if let Some(initial_segment) = initial {
        previous = Some(initial_segment);
    }
    let mut segment_start = 0usize;
    loop {
        let (end, has_dot) = match slice[segment_start..].iter().position(|&byte| byte == b'.') {
            Some(relative) => (segment_start + relative, true),
            None => (slice.len(), false),
        };
        let segment_start_abs = slice_start_abs + segment_start as u64;
        let segment_end_abs = slice_start_abs + end as u64;
        let bytes = &slice[segment_start..end];
        record_scan_work(bytes.len());
        let eyj =
            find_subslice(bytes, JWT_PREFIX).map(|relative| segment_start_abs + relative as u64);
        if let Some((relative, prefix_len)) = find_earliest_token_prefix(bytes) {
            let token_start_abs = segment_start_abs + relative as u64;
            if segment_end_abs.saturating_sub(token_start_abs + prefix_len as u64)
                >= config.min_token_suffix as u64
            {
                emit(token_start_abs, segment_end_abs);
            }
        }
        let current = SegmentMeta {
            start: segment_start_abs,
            end: segment_end_abs,
            eyj,
        };
        if let (Some(header_segment), Some(payload_segment)) = (header, previous)
            && payload_segment.end.saturating_sub(payload_segment.start)
                >= config.jwt_min_payload_bytes as u64
            && current.end.saturating_sub(current.start) >= config.jwt_min_signature_bytes as u64
            && let Some(header_eyj) = header_segment.eyj
            && header_eyj.saturating_add(config.jwt_min_header_bytes as u64) <= header_segment.end
        {
            emit(header_eyj, current.end);
        }
        header = previous;
        previous = Some(current);
        if !has_dot {
            break;
        }
        segment_start = end + 1;
    }
}

fn partial_pem_suffix_len(bytes: &[u8]) -> usize {
    partial_pem_prefix_start(bytes)
        .map(|start| bytes.len() - start)
        .unwrap_or(0)
}

fn pem_barrier_before_delimiter(
    pending: &[u8],
    base: u64,
    delimiter_abs: u64,
    min_prefix_start_abs: u64,
) -> bool {
    if delimiter_abs < min_prefix_start_abs.saturating_add(10)
        || delimiter_abs < base.saturating_add(10)
    {
        return false;
    }
    let delimiter_index = (delimiter_abs - base) as usize;
    pending.get(delimiter_index) == Some(&b' ')
        && &pending[delimiter_index - 10..delimiter_index] == b"-----BEGIN"
}

#[allow(clippy::too_many_arguments)]
fn jwt_run_step(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    base: u64,
    finalize: bool,
    cursor: &mut ScanCursor,
) -> bool {
    let max_jwt = config.max_jwt_bytes as u64;
    let start_abs = cursor.jwt_run_start;
    if start_abs < base {
        // The candidate cannot be older than the retained buffer; this should
        // only happen after a malformed state transition, so fail safe plain.
        *offset = pending.len();
        *state = HeuristicState::Normal;
        cursor.clear_jwt_run();
        return true;
    }
    let pending_end = base + pending.len() as u64;
    let mut scan_abs = cursor.jwt_run_scanned.max(start_abs);
    if scan_abs > pending_end {
        scan_abs = pending_end;
    }
    let scan_start = (scan_abs - base) as usize;
    record_scan_work(pending.len().saturating_sub(scan_start));
    let delimiter = pending[scan_start..]
        .iter()
        .position(|byte| !is_jwt_run_char(*byte))
        .map(|relative| scan_abs + relative as u64);
    if let Some(delimiter_abs) = delimiter {
        cursor.jwt_run_scanned = delimiter_abs;
        let barrier = pem_barrier_before_delimiter(pending, base, delimiter_abs, start_abs);
        let effective_end = if barrier {
            delimiter_abs.saturating_sub(10)
        } else {
            delimiter_abs
        };
        if effective_end.saturating_sub(start_abs) > max_jwt {
            sink.add_span(start_abs, effective_end);
        } else {
            let slice_start = (start_abs - base) as usize;
            let slice_end = (effective_end - base) as usize;
            analyze_segments(
                config,
                None,
                start_abs,
                &pending[slice_start..slice_end],
                &mut |span_start, span_end| sink.add_span(span_start, span_end),
            );
        }
        *offset = (effective_end - base) as usize;
        *state = HeuristicState::Normal;
        cursor.clear_jwt_run();
        return true;
    }
    cursor.jwt_run_scanned = pending_end;
    if finalize {
        let effective_end = pending_end;
        if effective_end.saturating_sub(start_abs) > max_jwt {
            sink.add_span(start_abs, effective_end);
        } else {
            let slice_start = (start_abs - base) as usize;
            analyze_segments(
                config,
                None,
                start_abs,
                &pending[slice_start..],
                &mut |span_start, span_end| sink.add_span(span_start, span_end),
            );
        }
        *offset = pending.len();
        *state = HeuristicState::Normal;
        cursor.clear_jwt_run();
        return true;
    }
    // A PEM barrier needs 10 run bytes before its space delimiter. Once no
    // barrier can start within max_jwt of the candidate, oversize masking is
    // deterministic and can stream.
    if pending_end.saturating_sub(10) > start_abs.saturating_add(max_jwt) {
        let slice_start = (start_abs - base) as usize;
        let partial_len = partial_pem_suffix_len(&pending[slice_start..]) as u64;
        let safe_end = pending_end - partial_len;
        sink.begin_mask(start_abs);
        sink.extend_mask(safe_end);
        *offset = (safe_end - base) as usize;
        cursor.oversize_scanned = pending_end;
        *state = HeuristicState::JwtOversize;
        cursor.clear_jwt_run();
        return false;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn jwt_continue_step(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    base: u64,
    finalize: bool,
    cursor: &mut ScanCursor,
) -> bool {
    let Some(dot1_abs) = cursor.jwt_continue_dot1 else {
        *state = HeuristicState::Normal;
        return true;
    };
    let max_jwt = config.max_jwt_bytes as u64;
    let eyj_abs = cursor.jwt_continue_eyj;
    let token_start = cursor.jwt_continue_token_start;
    let pending_end = base + pending.len() as u64;
    let mut scan_abs = cursor.jwt_continue_scanned.max(dot1_abs);
    if scan_abs > pending_end {
        scan_abs = pending_end;
    }
    if scan_abs < base {
        scan_abs = base;
    }
    let scan_start = (scan_abs - base) as usize;
    record_scan_work(pending.len().saturating_sub(scan_start));
    let delimiter = pending[scan_start..]
        .iter()
        .position(|byte| !is_jwt_run_char(*byte))
        .map(|relative| scan_abs + relative as u64);
    if let Some(delimiter_abs) = delimiter {
        cursor.jwt_continue_scanned = delimiter_abs;
        let barrier = pem_barrier_before_delimiter(pending, base, delimiter_abs, dot1_abs);
        let effective_end = if barrier {
            delimiter_abs.saturating_sub(10)
        } else {
            delimiter_abs
        };
        if effective_end.saturating_sub(eyj_abs) > max_jwt {
            sink.add_span(eyj_abs, effective_end);
        } else {
            let initial = SegmentMeta {
                start: token_start,
                end: dot1_abs,
                eyj: Some(eyj_abs),
            };
            let slice_start_abs = dot1_abs + 1;
            let slice_start = (slice_start_abs - base) as usize;
            let slice_end = (effective_end - base) as usize;
            analyze_segments(
                config,
                Some(initial),
                slice_start_abs,
                &pending[slice_start..slice_end],
                &mut |span_start, span_end| sink.add_span(span_start, span_end),
            );
        }
        *offset = (effective_end - base) as usize;
        *state = HeuristicState::Normal;
        cursor.clear_jwt_continue();
        return true;
    }
    cursor.jwt_continue_scanned = pending_end;
    if finalize {
        let effective_end = pending_end;
        if effective_end.saturating_sub(eyj_abs) > max_jwt {
            sink.add_span(eyj_abs, effective_end);
        } else {
            let initial = SegmentMeta {
                start: token_start,
                end: dot1_abs,
                eyj: Some(eyj_abs),
            };
            let slice_start_abs = dot1_abs + 1;
            let slice_start = (slice_start_abs - base) as usize;
            analyze_segments(
                config,
                Some(initial),
                slice_start_abs,
                &pending[slice_start..],
                &mut |span_start, span_end| sink.add_span(span_start, span_end),
            );
        }
        *offset = pending.len();
        *state = HeuristicState::Normal;
        cursor.clear_jwt_continue();
        return true;
    }
    if pending_end.saturating_sub(10) > eyj_abs.saturating_add(max_jwt) {
        let dot_slice_start = (dot1_abs - base) as usize;
        let partial_len = partial_pem_suffix_len(&pending[dot_slice_start..]) as u64;
        let safe_end = pending_end - partial_len;
        sink.begin_mask(eyj_abs);
        sink.extend_mask(safe_end);
        *offset = (safe_end - base) as usize;
        cursor.oversize_scanned = pending_end;
        *state = HeuristicState::JwtOversize;
        cursor.clear_jwt_continue();
        return false;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn token_suppress_step(
    config: &SecretRedactorConfig,
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    base: u64,
    finalize: bool,
    cursor: &mut ScanCursor,
) -> bool {
    let rest = &pending[*offset..];
    if rest.is_empty() {
        return false;
    }
    record_scan_work(rest.len());
    let delimiter = rest.iter().position(|byte| !is_token_char(*byte));
    if let Some(header_start) = cursor.token_header_start {
        let header_end = base + (*offset + delimiter.unwrap_or(rest.len())) as u64;
        cursor.observe_token_header(header_start, header_end, base, pending);
    }
    if let Some(delimiter) = delimiter {
        if let Some(pem_start) = pem_prefix_ending_at_delimiter(rest, delimiter) {
            *offset += pem_start;
            sink.extend_mask(base + *offset as u64);
            sink.close_mask(base + *offset as u64);
            *state = HeuristicState::Normal;
            return true;
        }
        let dot1_abs = base + (*offset + delimiter) as u64;
        if rest[delimiter] == b'.'
            && let Some(eyj_abs) =
                cursor.token_header_eyj_admissible(dot1_abs, config.jwt_min_header_bytes)
        {
            let token_start = cursor.token_header_start.unwrap_or(dot1_abs);
            sink.close_mask(dot1_abs);
            *offset += delimiter;
            cursor.begin_jwt_continue(dot1_abs, token_start, eyj_abs);
            *state = HeuristicState::JwtContinue;
            return true;
        }
        sink.close_mask(dot1_abs);
        *offset += delimiter + 1;
        *state = HeuristicState::Normal;
        return true;
    }
    if !finalize && let Some(partial_start) = partial_pem_prefix_start(rest) {
        if partial_start == 0 {
            return false;
        }
        *offset += partial_start;
        sink.extend_mask(base + *offset as u64);
        return false;
    }
    *offset += rest.len();
    sink.extend_mask(base + *offset as u64);
    false
}

#[allow(clippy::too_many_arguments)]
fn jwt_oversize_step(
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    sink: &mut dyn HeuristicSink,
    base: u64,
    finalize: bool,
    cursor: &mut ScanCursor,
) -> bool {
    let pending_end = base + pending.len() as u64;
    let mut scan_abs = cursor.oversize_scanned.max(base);
    if scan_abs > pending_end {
        scan_abs = pending_end;
    }
    let scan_start = (scan_abs - base) as usize;
    record_scan_work(pending.len().saturating_sub(scan_start));
    let delimiter = pending[scan_start..]
        .iter()
        .position(|byte| !is_jwt_run_char(*byte))
        .map(|relative| scan_abs + relative as u64);
    if let Some(delimiter_abs) = delimiter {
        let delimiter_index = (delimiter_abs - base) as usize;
        let barrier = pending.get(delimiter_index) == Some(&b' ')
            && delimiter_index >= 10
            && &pending[delimiter_index - 10..delimiter_index] == b"-----BEGIN";
        let target_end = if barrier {
            delimiter_abs.saturating_sub(10)
        } else {
            delimiter_abs
        };
        sink.extend_mask(target_end);
        sink.close_mask(target_end);
        cursor.oversize_scanned = delimiter_abs;
        *offset = (target_end - base) as usize;
        *state = HeuristicState::Normal;
        return true;
    }
    cursor.oversize_scanned = pending_end;
    if finalize {
        sink.extend_mask(pending_end);
        *offset = pending.len();
        return false;
    }
    let partial_len = partial_pem_suffix_len(&pending[*offset..]) as u64;
    let safe_end = pending_end - partial_len;
    sink.extend_mask(safe_end);
    *offset = (safe_end - base) as usize;
    false
}

fn newline_in_range_skipping_negative(
    rest: &[u8],
    anchor_abs: u64,
    from_rel: usize,
    to_rel: usize,
    negative_from: u64,
    negative_until: u64,
) -> Option<usize> {
    let mut pos_abs = anchor_abs + from_rel as u64;
    let end_abs = anchor_abs + to_rel as u64;
    while pos_abs < end_abs {
        if negative_until > negative_from && pos_abs >= negative_from && pos_abs < negative_until {
            pos_abs = negative_until.min(end_abs);
            continue;
        }
        let stop_abs = if negative_until > negative_from && pos_abs < negative_from {
            end_abs.min(negative_from)
        } else {
            end_abs
        };
        let from = (pos_abs - anchor_abs) as usize;
        let to = (stop_abs - anchor_abs) as usize;
        if from < to {
            let found = rest[from..to].iter().position(|&byte| byte == b'\n');
            let work = found.map(|position| position + 1).unwrap_or(to - from);
            record_scan_work(work);
            if let Some(relative) = found {
                return Some(from + relative);
            }
        }
        pos_abs = stop_abs;
    }
    None
}

fn merge_newline_negative_interval(cursor: &mut ScanCursor, proven_start: u64, proven_end: u64) {
    if proven_end <= proven_start {
        return;
    }
    if cursor.pem_newline_negative_until > cursor.pem_newline_negative_from
        && proven_start <= cursor.pem_newline_negative_until
        && proven_end >= cursor.pem_newline_negative_from
    {
        cursor.pem_newline_negative_from = cursor.pem_newline_negative_from.min(proven_start);
        cursor.pem_newline_negative_until = cursor.pem_newline_negative_until.max(proven_end);
    } else {
        cursor.pem_newline_negative_from = proven_start;
        cursor.pem_newline_negative_until = proven_end;
    }
}

fn find_subslice_recorded(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let found = find_subslice(haystack, needle);
    let work = match found {
        Some(position) => position.saturating_add(needle.len().max(1)),
        None => haystack.len(),
    };
    record_scan_work(work);
    found
}

#[allow(clippy::too_many_arguments)]
fn pem_step(
    state: &mut HeuristicState,
    pending: &mut [u8],
    offset: &mut usize,
    max_line_bytes: usize,
    finalize: bool,
    sink: &mut dyn HeuristicSink,
    base: u64,
    cursor: &mut ScanCursor,
) -> bool {
    let rest = &pending[*offset..];
    let Some(position) = find_subslice_recorded(rest, PEM_END_PREFIX) else {
        let keep = PEM_END_PREFIX.len().saturating_sub(1);
        let advance = if finalize {
            rest.len()
        } else {
            rest.len().saturating_sub(keep)
        };
        *offset += advance;
        sink.extend_mask(base + *offset as u64);
        return false;
    };
    *offset += position;
    sink.extend_mask(base + *offset as u64);
    let rest = &pending[*offset..];
    let search_limit = rest.len().min(max_line_bytes.saturating_add(2));
    if search_limit < PEM_END_PREFIX.len() {
        if finalize {
            *offset += 1;
            sink.extend_mask(base + *offset as u64);
            return true;
        }
        return false;
    }
    let anchor_abs = base + *offset as u64;
    let scanned_index = cursor.resume(anchor_abs, base, pending.len());
    let previous_end = scanned_index.saturating_sub(*offset).min(search_limit);
    let suffix_start = PEM_END_PREFIX.len();
    let overlap = PEM_PRIVATE_KEY_SUFFIX.len().saturating_sub(1);
    let search_start = if previous_end > suffix_start {
        (previous_end.saturating_sub(overlap)).max(suffix_start)
    } else {
        suffix_start
    };
    let newline_start = previous_end.max(suffix_start);
    let search_limit_abs = anchor_abs + search_limit as u64;
    let requested_newline_abs = anchor_abs + newline_start as u64;
    let newline = newline_in_range_skipping_negative(
        rest,
        anchor_abs,
        newline_start,
        search_limit,
        cursor.pem_newline_negative_from,
        cursor.pem_newline_negative_until,
    );
    let newline_abs = newline.map(|position| anchor_abs + position as u64);
    let proven_newline_free_end = newline_abs.unwrap_or(search_limit_abs);
    merge_newline_negative_interval(cursor, requested_newline_abs, proven_newline_free_end);
    let line_end = newline.unwrap_or(search_limit);
    let line_end_abs = anchor_abs + line_end as u64;
    let requested_suffix_abs = anchor_abs + search_start as u64;
    let suffix_search_abs = requested_suffix_abs.max(cursor.pem_suffix_next_start);
    let cached_suffix = cursor.pem_suffix_found_at.filter(|&cached_abs| {
        cached_abs == suffix_search_abs
            && cached_abs >= anchor_abs
            && cached_abs.saturating_add(PEM_PRIVATE_KEY_SUFFIX.len() as u64) <= line_end_abs
    });
    let suffix = if let Some(cached_abs) = cached_suffix {
        Some((cached_abs - anchor_abs) as usize)
    } else if suffix_search_abs < line_end_abs {
        cursor.pem_suffix_found_at = None;
        let from = (suffix_search_abs - anchor_abs) as usize;
        let found = find_subslice_recorded(&rest[from..line_end], PEM_PRIVATE_KEY_SUFFIX)
            .map(|relative| from + relative);
        if let Some(position) = found {
            cursor.pem_suffix_found_at = Some(anchor_abs + position as u64);
        }
        found
    } else {
        cursor.pem_suffix_found_at = None;
        None
    };
    if let Some(suffix_position) = suffix {
        let suffix_abs = anchor_abs + suffix_position as u64;
        cursor.pem_suffix_next_start = cursor.pem_suffix_next_start.max(suffix_abs);
        let middle_start_abs = anchor_abs + PEM_END_PREFIX.len() as u64;
        let cached_invalid = cursor
            .pem_label_invalid_abs
            .is_some_and(|invalid_abs| invalid_abs >= middle_start_abs && invalid_abs < suffix_abs);
        let middle = &rest[PEM_END_PREFIX.len()..suffix_position];
        let label_valid = if cached_invalid {
            false
        } else if let Some(relative_invalid) = middle.iter().position(|byte| !is_label_char(*byte))
        {
            record_scan_work(relative_invalid + 1);
            cursor.pem_label_invalid_abs = Some(middle_start_abs + relative_invalid as u64);
            false
        } else {
            record_scan_work(middle.len());
            true
        };
        if !label_valid {
            *offset += 1;
            sink.extend_mask(base + *offset as u64);
            return true;
        }
        cursor.pem_suffix_found_at = None;
        let consume = suffix_position + PEM_PRIVATE_KEY_SUFFIX.len();
        *offset += consume;
        sink.close_mask(base + *offset as u64);
        *state = HeuristicState::Normal;
        return true;
    }
    cursor.pem_suffix_next_start = cursor
        .pem_suffix_next_start
        .max(line_end_abs.saturating_sub((PEM_PRIVATE_KEY_SUFFIX.len() - 1) as u64));
    let has_newline = newline.is_some();
    let too_long = rest.len() > max_line_bytes.saturating_add(1);
    if finalize || has_newline || too_long {
        *offset += 1;
        sink.extend_mask(base + *offset as u64);
        return true;
    }
    cursor.mark(anchor_abs, base + (*offset + search_limit) as u64);
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Write wrapper that redacts known secrets and heuristic token patterns before
/// forwarding bytes to `inner`.
///
/// Future worker log/PTY/artifact upload sinks (`XF-38`/`XF-51`) and OTel/log
/// sinks (`XF-57`) must wrap their writers with this type. `finish` flushes
/// held-back state explicitly; `Drop` makes a best-effort flush.
pub struct RedactingWriter<W: Write> {
    inner: Option<W>,
    redactor: SecretRedactor,
    state: StreamState,
    finished: bool,
}

impl<W: Write> RedactingWriter<W> {
    /// Wraps `inner` with a clone of `redactor`'s rules.
    pub fn new(inner: W, redactor: &SecretRedactor) -> Self {
        redactor.writer(inner)
    }

    /// Flushes held-back state and returns the underlying writer.
    pub fn finish(mut self) -> io::Result<W> {
        let Some(mut inner) = self.inner.take() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "redacting writer is already finished",
            ));
        };
        self.finished = true;
        let tail = self.state.finish(&self.redactor);
        if !tail.is_empty() {
            inner.write_all(&tail)?;
        }
        inner.flush()?;
        Ok(inner)
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let Some(inner) = self.inner.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "redacting writer is already finished",
            ));
        };
        let redacted = self.state.push(&self.redactor, buffer);
        if !redacted.is_empty() {
            inner.write_all(&redacted)?;
        }
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.inner.as_mut() {
            Some(inner) => inner.flush(),
            None => Ok(()),
        }
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let Some(inner) = self.inner.as_mut() else {
            return;
        };
        let tail = self.state.finish(&self.redactor);
        if !tail.is_empty() {
            let _ = inner.write_all(&tail);
        }
        let _ = inner.flush();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use super::{
        DEFAULT_JWT_MIN_HEADER_BYTES, DEFAULT_JWT_MIN_PAYLOAD_BYTES,
        DEFAULT_JWT_MIN_SIGNATURE_BYTES, DEFAULT_MAX_PEM_HEADER_BYTES,
        DEFAULT_MIN_TOKEN_SUFFIX_BYTES, MAX_MAX_JWT_BYTES, MAX_MAX_PEM_HEADER_BYTES,
        MAX_MIN_TOKEN_SUFFIX_BYTES, RedactorError, SECRET_REDACTION_MARKER, SecretRedactor,
        SecretRedactorConfig, scan_work,
    };

    fn test_error(message: impl Into<String>) -> Box<dyn std::error::Error + Send + Sync> {
        Box::new(std::io::Error::other(message.into()))
    }

    #[test]
    fn defaults_and_construction_validate_without_leaking_secrets()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let config = SecretRedactorConfig::default();
        assert_eq!(config.marker, SECRET_REDACTION_MARKER);
        assert_eq!(config.min_token_suffix, DEFAULT_MIN_TOKEN_SUFFIX_BYTES);
        assert_eq!(config.jwt_min_header_bytes, DEFAULT_JWT_MIN_HEADER_BYTES);
        assert_eq!(config.jwt_min_payload_bytes, DEFAULT_JWT_MIN_PAYLOAD_BYTES);
        assert_eq!(
            config.jwt_min_signature_bytes,
            DEFAULT_JWT_MIN_SIGNATURE_BYTES
        );

        let canary = "sk-ant-test-fixture-only-canary-0123456789";
        let redactor = SecretRedactor::new([canary])?;
        let debug = format!("{redactor:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(canary));

        assert!(matches!(
            SecretRedactor::new([""]),
            Err(RedactorError::EmptyKnownSecret)
        ));
        let mut bad_config = SecretRedactorConfig::default();
        bad_config.marker.clear();
        assert!(matches!(
            SecretRedactor::with_config(bad_config, [canary]),
            Err(RedactorError::InvalidConfig(_))
        ));
        let duplicate = SecretRedactor::new([canary, canary])?;
        assert_eq!(
            duplicate.redact(canary.as_bytes()),
            SECRET_REDACTION_MARKER.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn known_secrets_are_masked_once_across_symbols_and_leftmost_longest()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new([
            "sk-ant-test-fixture-only-0123456789abcdef",
            "fixture-prefix",
            "fixture-prefix-longer",
        ])?;
        let input = b"token sk-ant-test-fixture-only-0123456789abcdef end fixture-prefix-longer and fixture-prefix!";
        let output = redactor.redact(input);
        let rendered = String::from_utf8(output)?;
        assert_eq!(rendered, "token <redacted> end <redacted> and <redacted>!");
        assert!(!rendered.contains("fixture-prefix"));
        assert!(!rendered.contains("0123456789abcdef"));

        let binary = [0xff_u8, b'a', b'b', 0x00, 0xfe];
        assert_eq!(
            redactor.redact(&binary),
            binary.to_vec(),
            "non-UTF8 input without secrets must pass through"
        );
        let with_secret = [
            b"x".as_slice(),
            b"sk-ant-test-fixture-only-0123456789abcdef",
            0xff_u8.to_string().as_bytes(),
        ]
        .concat();
        let redacted = redactor.redact(&with_secret);
        assert!(redacted.starts_with(b"x<redacted>"));
        assert!(!redacted.windows(10).any(|window| window == b"0123456789"));
        Ok(())
    }

    #[test]
    fn heuristic_tokens_require_minimum_suffix_and_keep_delimiters()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let long_token = format!("sk-{}", "a".repeat(DEFAULT_MIN_TOKEN_SUFFIX_BYTES));
        let short_token = format!("sk-{}", "a".repeat(DEFAULT_MIN_TOKEN_SUFFIX_BYTES - 1));
        let input = format!(
            "a {long_token} b ghp_{} glpat-{} {} {} {}",
            "b".repeat(8),
            "c".repeat(12),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sho",
            short_token
        );
        let rendered = redactor.redact_str(&input);
        assert_eq!(
            rendered,
            format!(
                "a <redacted> b <redacted> <redacted> <redacted> eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sho {short_token}"
            )
        );
        assert!(!rendered.contains("ghp_"));
        assert!(!rendered.contains("glpat-"));
        assert!(!rendered.contains("c".repeat(12).as_str()));
        assert!(!rendered.contains("MIIEow"));
        Ok(())
    }

    #[test]
    fn token_suppression_continues_until_delimiter_across_chunks()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let input = b"key sk-abcdefghijklmnop QR ghp_12345678\nend";
        let rendered = String::from_utf8(redactor.redact(input))?;
        assert_eq!(rendered, "key <redacted> QR <redacted>\nend");

        let mut stream = redactor.stream();
        let mut streamed = Vec::new();
        for byte in input.chunks(2) {
            streamed.extend(stream.push(byte));
        }
        streamed.extend(stream.finish());
        assert_eq!(streamed, redactor.redact(input));
        Ok(())
    }

    #[test]
    fn pem_blocks_are_suppressed_and_terminated_blocks_stop_masking()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let pem =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"; // betterleaks:allow
        let input = format!("before\n{pem}after sk-clean-text-here\n");
        let rendered = redactor.redact_str(&input);
        assert_eq!(rendered, "before\n<redacted>\nafter <redacted>\n");
        assert!(!rendered.contains("MIIEowIBAAKCAQEA"));
        assert!(!rendered.contains("BEGIN RSA PRIVATE KEY"));

        let unterminated = "prefix -----BEGIN OPENSSH PRIVATE KEY-----\nline1\nline2";
        let rendered = redactor.redact_str(unterminated);
        assert_eq!(rendered, "prefix <redacted>");
        assert!(!rendered.contains("line1"));

        let crlf = "x -----BEGIN PRIVATE KEY-----\r\nabc\r\n-----END PRIVATE KEY-----\r\ny"; // betterleaks:allow
        let rendered = redactor.redact_str(crlf);
        assert_eq!(rendered, "x <redacted>\r\ny");
        Ok(())
    }

    #[test]
    fn output_is_partition_invariant_for_every_split_point()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let known = "sk-ant-test-fixture-only-0123456789abcdef";
        let redactor = SecretRedactor::new([known])?;
        let input = format!(
            "log {known} token sk-abcdefghijkl mnop ghp_1234567890 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl -----BEGIN RSA PRIVATE KEY-----\nsecret-body\n-----END RSA PRIVATE KEY-----\ntail" // betterleaks:allow
        );
        let expected = redactor.redact(input.as_bytes());
        let bytes = input.as_bytes();
        for split in 0..=bytes.len() {
            let mut stream = redactor.stream();
            let mut output = stream.push(&bytes[..split]);
            output.extend(stream.push(&bytes[split..]));
            output.extend(stream.finish());
            if output != expected {
                return Err(test_error(format!(
                    "partition at {split} differed: {:?}",
                    String::from_utf8_lossy(&output)
                )));
            }
        }
        for chunk_size in [1usize, 2, 3, 5, 7, 11, 13] {
            let mut stream = redactor.stream();
            let mut output = Vec::new();
            for chunk in bytes.chunks(chunk_size) {
                output.extend(stream.push(chunk));
            }
            output.extend(stream.finish());
            if output != expected {
                return Err(test_error(format!(
                    "chunk size {chunk_size} differed: {:?}",
                    String::from_utf8_lossy(&output)
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn redacting_writer_masks_log_and_pty_sinks_and_propagates_errors()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "sk-ant-test-fixture-only-0123456789abcdef";
        let redactor = SecretRedactor::new([canary])?;
        let mut log_sink = Vec::new();
        {
            let mut writer = redactor.writer(&mut log_sink);
            writer.write_all(b"2027-01-01 INFO prompt=")?;
            writer.write_all(canary.as_bytes())?;
            writer.write_all(b"\nTOKEN sk-abcdefghijkl\n")?;
            writer.flush()?;
            let _ = writer.finish()?;
        }
        let rendered = String::from_utf8(log_sink)?;
        assert_eq!(
            rendered,
            "2027-01-01 INFO prompt=<redacted>\nTOKEN <redacted>\n"
        );
        assert!(!rendered.contains(canary));

        let mut pty_sink = Vec::new();
        {
            let mut writer = redactor.writer(&mut pty_sink);
            for chunk in [
                b"$ export KEY=".as_slice(),
                b"sk-ant-test-fixture-only-",
                b"0123456789abcdef\r\n",
            ] {
                writer.write_all(chunk)?;
            }
            let _ = writer.finish()?;
        }
        let rendered = String::from_utf8(pty_sink)?;
        assert_eq!(rendered, "$ export KEY=<redacted>\r\n");
        assert!(!rendered.contains(canary));

        struct FailingSink;
        impl std::io::Write for FailingSink {
            fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("sink failed"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut failing = redactor.writer(FailingSink);
        let error = failing
            .write_all(
                b"plain log line without secrets padded beyond the known-secret hold-back window",
            )
            .err()
            .ok_or_else(|| test_error("failing sink must return an error"))?;
        assert!(!error.to_string().contains(canary));

        let text = "normal log line without token shapes\n";
        assert_eq!(redactor.redact_str(text), text);
        Ok(())
    }

    #[test]
    fn overlapping_known_secrets_are_merged_and_chunk_invariant()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(["ab", "bcdef123456"])?;
        let input = b"abcdef123456";
        let expected = SECRET_REDACTION_MARKER.as_bytes();
        assert_eq!(redactor.redact(input), expected);
        for split in 0..=input.len() {
            let mut stream = redactor.stream();
            let mut output = stream.push(&input[..split]);
            output.extend(stream.push(&input[split..]));
            output.extend(stream.finish());
            assert_eq!(output, expected, "split at {split}");
        }
        let rendered = redactor.redact_str("abcdef123456");
        assert_eq!(rendered, SECRET_REDACTION_MARKER);
        assert!(!rendered.contains("bcdef"));
        Ok(())
    }

    #[test]
    fn known_secret_in_pem_or_jwt_header_keeps_structural_heuristics()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(["RSA", "eyJhbGci"])?;
        let pem =
            "x -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ny";
        let rendered = redactor.redact_str(pem);
        assert_eq!(rendered, "x <redacted>\ny");
        assert!(!rendered.contains("MIIEowIBAAKCAQEA"));
        assert!(!rendered.contains("BEGIN"));

        let jwt = "t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl z"; // betterleaks:allow
        let rendered = redactor.redact_str(jwt);
        assert_eq!(rendered, "t <redacted> z");
        assert!(!rendered.contains("eyJhbGci"));
        assert!(!rendered.contains("c2lnbmF0dXJl"));
        Ok(())
    }

    #[test]
    fn large_plain_chunks_redact_in_linear_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let input = vec![b'a'; 4 * 1024 * 1024];
        let started = Instant::now();
        let no_known = SecretRedactor::new(Vec::<&str>::new())?.redact(&input);
        assert_eq!(no_known.len(), input.len());
        assert_eq!(no_known, input);

        let known = SecretRedactor::new(["unlikely-fixture-secret-token"])?;
        let with_known = known.redact(&input);
        assert_eq!(with_known.len(), input.len());
        assert_eq!(with_known, input);

        let mut writer_sink = Vec::new();
        {
            let mut writer = known.writer(&mut writer_sink);
            writer.write_all(&input)?;
            let _ = writer.finish()?;
        }
        assert_eq!(writer_sink.len(), input.len());
        assert_eq!(writer_sink, input);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "plain redaction took {:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[test]
    fn config_bounds_and_marker_containing_secret_are_rejected() {
        let config = SecretRedactorConfig {
            max_jwt_bytes: 17,
            ..SecretRedactorConfig::default()
        };
        assert!(matches!(
            SecretRedactor::with_config(config, ["fixture-secret"]),
            Err(RedactorError::InvalidConfig(_))
        ));

        let config = SecretRedactorConfig {
            max_jwt_bytes: 18,
            ..SecretRedactorConfig::default()
        };
        assert!(SecretRedactor::with_config(config, Vec::<&str>::new()).is_ok());

        let config = SecretRedactorConfig {
            max_pem_header_bytes: 20,
            ..SecretRedactorConfig::default()
        };
        assert!(matches!(
            SecretRedactor::with_config(config, ["fixture-secret"]),
            Err(RedactorError::InvalidConfig(_))
        ));

        let config = SecretRedactorConfig {
            marker: "has-canary".to_string(),
            ..SecretRedactorConfig::default()
        };
        assert!(matches!(
            SecretRedactor::with_config(config, ["canary"]),
            Err(RedactorError::InvalidConfig(_))
        ));
    }
    fn redact_chunked(redactor: &SecretRedactor, input: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut stream = redactor.stream();
        let mut output = Vec::new();
        for chunk in input.chunks(chunk_size) {
            output.extend(stream.push(chunk));
        }
        output.extend(stream.finish());
        output
    }

    fn assert_all_splits_equal(
        redactor: &SecretRedactor,
        input: &[u8],
        expected: &[u8],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for split in 0..=input.len() {
            let mut stream = redactor.stream();
            let mut output = stream.push(&input[..split]);
            output.extend(stream.push(&input[split..]));
            output.extend(stream.finish());
            if output != expected {
                return Err(test_error(format!(
                    "split at {split} differed: {:?}",
                    String::from_utf8_lossy(&output)
                )));
            }
        }
        for chunk_size in [1usize, 2, 3, 5, 7, 11, 13] {
            let mut stream = redactor.stream();
            let mut output = Vec::new();
            for chunk in input.chunks(chunk_size) {
                output.extend(stream.push(chunk));
            }
            output.extend(stream.finish());
            if output != expected {
                return Err(test_error(format!(
                    "chunk size {chunk_size} differed: {:?}",
                    String::from_utf8_lossy(&output)
                )));
            }
        }
        Ok(())
    }

    #[test]
    fn config_upper_bounds_and_crlf_pem_minimum_are_enforced()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for config in [
            SecretRedactorConfig {
                min_token_suffix: MAX_MIN_TOKEN_SUFFIX_BYTES + 1,
                ..SecretRedactorConfig::default()
            },
            SecretRedactorConfig {
                max_jwt_bytes: MAX_MAX_JWT_BYTES + 1,
                ..SecretRedactorConfig::default()
            },
            SecretRedactorConfig {
                max_pem_header_bytes: MAX_MAX_PEM_HEADER_BYTES + 1,
                ..SecretRedactorConfig::default()
            },
        ] {
            assert!(matches!(
                SecretRedactor::with_config(config, Vec::<&str>::new()),
                Err(RedactorError::InvalidConfig(_))
            ));
        }

        let config = SecretRedactorConfig {
            max_pem_header_bytes: 60,
            ..SecretRedactorConfig::default()
        };
        let redactor = SecretRedactor::with_config(config, Vec::<&str>::new())?;
        let label = "ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        assert_eq!(label.len(), 32);
        let begin_line = format!("-----BEGIN {label} PRIVATE KEY-----");
        // `-----BEGIN ` (11) + 32-char label + separator space (1) +
        // `PRIVATE KEY-----` (16) = 60 bytes; the CRLF slice before the
        // newline is 61 bytes, so stripping `\r` is required at the bound.
        assert_eq!(begin_line.len(), 60);
        let pem =
            format!("{begin_line}\r\nSECRET-BODY\r\n-----END {label} PRIVATE KEY-----\r\ntail");
        assert_eq!(
            pem.as_bytes().iter().position(|&byte| byte == b'\n'),
            Some(61)
        );
        let rendered = redactor.redact_str(&pem);
        assert_eq!(rendered, format!("{SECRET_REDACTION_MARKER}\r\ntail"));
        assert!(!rendered.contains("SECRET-BODY"));
        assert!(!rendered.contains("BEGIN"));

        let over_label = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456";
        assert_eq!(over_label.len(), 33);
        let over_line = format!("-----BEGIN {over_label} PRIVATE KEY-----");
        assert_eq!(over_line.len(), 61);
        let over_pem = format!(
            "{over_line}\r\nSECRET-BODY-UNMASKED\r\n-----END {over_label} PRIVATE KEY-----\r\ntail"
        );
        let over_rendered = redactor.redact_str(&over_pem);
        assert_eq!(over_rendered, over_pem);
        assert!(over_rendered.contains("SECRET-BODY-UNMASKED"));
        assert!(over_rendered.contains(&over_line));
        assert!(!over_rendered.contains(SECRET_REDACTION_MARKER));
        Ok(())
    }

    #[test]
    fn known_secret_heuristic_boundaries_are_unioned_without_leak()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let marker = SECRET_REDACTION_MARKER.as_bytes();

        let token_shaped = SecretRedactor::new(["sk-12345678:topsecret"])?;
        let input = b"sk-12345678:topsecret";
        assert_eq!(token_shaped.redact(input), marker);
        assert_all_splits_equal(&token_shaped, input, marker)?;
        let rendered = token_shaped.redact_str("sk-12345678:topsecret");
        assert!(!rendered.contains("topsecret"));
        assert!(!rendered.contains("12345678"));

        let barrier_overlap = SecretRedactor::new(["abc", "c-longer"])?;
        let input = b"abcsk-abcdefgh ";
        let expected = format!("{SECRET_REDACTION_MARKER} ");
        assert_eq!(String::from_utf8(barrier_overlap.redact(input))?, expected);
        assert_all_splits_equal(&barrier_overlap, input, expected.as_bytes())?;

        let jwt_and_pem = SecretRedactor::new([
            "prefix-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig",
            "PRIVATE KEY-----\nMIIEow",
        ])?;
        let jwt_input = b"x prefix-eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig y";
        let expected_jwt = format!("x {SECRET_REDACTION_MARKER} y");
        assert_all_splits_equal(&jwt_and_pem, jwt_input, expected_jwt.as_bytes())?;
        let pem_input =
            b"x -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ny"; // betterleaks:allow
        let expected_pem = format!("x {SECRET_REDACTION_MARKER}\ny");
        assert_all_splits_equal(&jwt_and_pem, pem_input, expected_pem.as_bytes())?;
        Ok(())
    }

    #[test]
    fn oversized_jwt_is_masked_deterministically_for_every_chunk_split()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let config = SecretRedactorConfig {
            max_jwt_bytes: 64,
            ..SecretRedactorConfig::default()
        };
        let redactor = SecretRedactor::with_config(config, Vec::<&str>::new())?;
        let token = format!("eyJ{}{}.AAAA.AAAA", "A".repeat(40), "sk-ant-canary");
        assert!(token.len() > 64);
        let input = format!("before {token} after");
        let expected = format!("before {SECRET_REDACTION_MARKER} after");
        assert_eq!(
            String::from_utf8(redactor.redact(input.as_bytes()))?,
            expected
        );
        assert_all_splits_equal(&redactor, input.as_bytes(), expected.as_bytes())?;

        let dotted = format!("x {} y", "eyJ.abcdefgh".repeat(20));
        let dotted_expected = format!("x {SECRET_REDACTION_MARKER} y");
        assert_eq!(
            String::from_utf8(redactor.redact(dotted.as_bytes()))?,
            dotted_expected
        );
        assert_all_splits_equal(&redactor, dotted.as_bytes(), dotted_expected.as_bytes())?;

        let default_redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let long_token = format!("eyJ{}canarytail", "b".repeat(20_000));
        let input = format!("{long_token} tail");
        let expected = format!("{SECRET_REDACTION_MARKER} tail");
        assert_eq!(
            String::from_utf8(default_redactor.redact(input.as_bytes()))?,
            expected
        );
        for chunk_size in [1usize, 3, 7, 4096, 8192, 8193] {
            let mut stream = default_redactor.stream();
            let mut output = Vec::new();
            for chunk in input.as_bytes().chunks(chunk_size) {
                output.extend(stream.push(chunk));
            }
            output.extend(stream.finish());
            assert_eq!(
                String::from_utf8(output)?,
                expected,
                "chunk size {chunk_size}"
            );
        }
        assert!(!default_redactor.redact_str(&input).contains("canarytail"));

        let token_long_cases = [
            format!("sk-abcdefghijeyJ{}.AAAA.AAAA tail", "b".repeat(20_000)),
            format!("sk-abcdefghijeyJaaaaaa.{}.cccc tail", "b".repeat(20_000)),
        ];
        for token_input in token_long_cases {
            let token_expected = format!("{SECRET_REDACTION_MARKER} tail");
            assert_eq!(
                String::from_utf8(default_redactor.redact(token_input.as_bytes()))?,
                token_expected
            );
            for chunk_size in [1usize, 3, 7, 4096, 8192, 8193] {
                let output = redact_chunked(&default_redactor, token_input.as_bytes(), chunk_size);
                assert_eq!(
                    String::from_utf8(output)?,
                    token_expected,
                    "token oversize chunk size {chunk_size}"
                );
            }
            assert!(
                !default_redactor
                    .redact_str(&token_input)
                    .contains("canarytail")
            );
        }
        Ok(())
    }

    #[test]
    fn repeated_heuristic_triggers_process_in_bounded_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const TARGET_BYTES: usize = 2 * 1024 * 1024;
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;

        let mut repeated_pem = Vec::with_capacity(TARGET_BYTES + 16);
        while repeated_pem.len() < TARGET_BYTES {
            repeated_pem.extend_from_slice(b"-----BEGIN ");
        }
        let started = Instant::now();
        let pem_output = redactor.redact(&repeated_pem);
        assert_eq!(pem_output.len(), repeated_pem.len());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "repeated PEM prefixes took {:?}",
            started.elapsed()
        );

        let mut repeated_jwt = Vec::with_capacity(TARGET_BYTES + 16);
        while repeated_jwt.len() < TARGET_BYTES {
            repeated_jwt.extend_from_slice(b"eyJ");
        }
        let started = Instant::now();
        let jwt_output = redactor.redact(&repeated_jwt);
        assert_eq!(jwt_output, SECRET_REDACTION_MARKER.as_bytes());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "repeated JWT prefixes took {:?}",
            started.elapsed()
        );
        Ok(())
    }

    fn assert_pem_block_suppressed_all_splits(
        redactor: &SecretRedactor,
        input: &[u8],
        forbidden: &[&str],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let expected = redactor.redact(input);
        let rendered = String::from_utf8_lossy(&expected);
        assert!(
            rendered.contains(SECRET_REDACTION_MARKER),
            "expected redaction marker in {rendered:?}"
        );
        for needle in forbidden {
            assert!(
                !rendered.contains(needle),
                "leaked {needle:?} in {rendered:?}"
            );
        }
        assert_all_splits_equal(redactor, input, &expected)?;
        Ok(())
    }

    #[test]
    fn pem_blocks_adjacent_to_token_jwt_and_oversize_runs_are_not_swallowed()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let begin = "-----BEGIN RSA PRIVATE KEY-----";
        let end = "-----END RSA PRIVATE KEY-----";
        let body = "SECRETKEYBODY0123456789";
        let forbidden = [body, "-----BEGIN", "-----END", "RSA PRIVATE KEY"];
        let cases = [
            format!("sk-abcdefgh{begin}\n{body}\n{end}\ntail"),
            format!("sk-abcdefghijklmnopqrstuvwxyz{begin}\n{body}\n{end}\ntail"),
            format!(
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl{begin}\n{body}\n{end}\ntail"
            ),
            format!(
                "sk-abcdefghijeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl{begin}\n{body}\n{end}\ntail"
            ),
            format!("eyJ{begin}\n{body}\n{end}\ntail"),
            format!("eyJ-----{begin}\n{body}\n{end}\ntail"),
        ];
        for input in cases {
            assert_pem_block_suppressed_all_splits(&redactor, input.as_bytes(), &forbidden)?;
        }
        let token_jwt_pem = format!(
            "sk-abcdefghijeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl{begin}\n{body}\n{end}\ntail"
        );
        let token_jwt_pem_expected = format!("{SECRET_REDACTION_MARKER}\ntail");
        assert_eq!(redactor.redact_str(&token_jwt_pem), token_jwt_pem_expected);
        assert_all_splits_equal(
            &redactor,
            token_jwt_pem.as_bytes(),
            token_jwt_pem_expected.as_bytes(),
        )?;

        let over_config = SecretRedactorConfig {
            max_jwt_bytes: 64,
            ..SecretRedactorConfig::default()
        };
        let over_redactor = SecretRedactor::with_config(over_config, Vec::<&str>::new())?;
        let long_jwt = format!("eyJ{}", "A".repeat(120));
        let oversize_input = format!("x {long_jwt}{begin}\n{body}\n{end}\ntail");
        assert_pem_block_suppressed_all_splits(
            &over_redactor,
            oversize_input.as_bytes(),
            &forbidden,
        )?;

        let token = "sk-abcdefghijklmnopqrstuvwxyz";
        let chunked_input = format!("{token}{begin}\n{body}\n{end}\ntail");
        let expected = redactor.redact(chunked_input.as_bytes());
        let mut stream = redactor.stream();
        let mut output = stream.push(token.as_bytes());
        for chunk in chunked_input.as_bytes()[token.len()..].chunks(1) {
            output.extend(stream.push(chunk));
        }
        output.extend(stream.finish());
        assert_eq!(output, expected);
        let rendered = String::from_utf8_lossy(&output);
        for needle in forbidden {
            assert!(!rendered.contains(needle), "leaked {needle:?}");
        }
        Ok(())
    }

    #[test]
    fn repeated_invalid_dotted_jwt_runs_are_processed_in_bounded_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let max_jwt = SecretRedactorConfig::default().max_jwt_bytes;
        let count = (max_jwt / 4) - 1;
        let run = "eyJ.".repeat(count);
        assert!(run.len() <= max_jwt);
        assert!(run.len() + 8 >= max_jwt);
        let input = format!("{run} {run} {run}");

        let started = Instant::now();
        let expected = redactor.redact(input.as_bytes());
        assert_eq!(expected, input.as_bytes());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot invalid dotted runs took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let mut stream = redactor.stream();
            let mut output = Vec::new();
            for chunk in input.as_bytes().chunks(chunk_size) {
                output.extend(stream.push(chunk));
            }
            output.extend(stream.finish());
            assert_eq!(output, expected, "chunk size {chunk_size}");
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }

        let mut large = Vec::new();
        while large.len() < 2 * 1024 * 1024 {
            large.extend_from_slice(run.as_bytes());
            large.push(b' ');
        }
        let started = Instant::now();
        let large_output = redactor.redact(&large);
        assert_eq!(large_output, large);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "2 MiB invalid dotted runs took {:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[test]
    fn near_bound_chunked_waits_scan_linearly_in_one_byte_chunks()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let config = SecretRedactorConfig {
            max_jwt_bytes: 64 * 1024,
            ..SecretRedactorConfig::default()
        };
        let redactor = SecretRedactor::with_config(config, Vec::<&str>::new())?;
        let token = format!("eyJhbGciOiJIUzI1NiJ9.{}.c2ln", "a".repeat(60_000));
        assert!(token.len() < 64 * 1024);
        let input = format!("x {token} y");
        let expected = format!("x {SECRET_REDACTION_MARKER} y");
        let started = Instant::now();
        let mut stream = redactor.stream();
        let mut output = Vec::new();
        for chunk in input.as_bytes().chunks(1) {
            output.extend(stream.push(chunk));
        }
        output.extend(stream.finish());
        assert_eq!(String::from_utf8(output)?, expected);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "1-byte near-bound JWT wait took {:?}",
            started.elapsed()
        );

        let token_config = SecretRedactorConfig {
            min_token_suffix: MAX_MIN_TOKEN_SUFFIX_BYTES,
            ..SecretRedactorConfig::default()
        };
        let token_redactor = SecretRedactor::with_config(token_config, Vec::<&str>::new())?;
        let near_bound_token = format!(
            "sk-{}",
            "b".repeat(MAX_MIN_TOKEN_SUFFIX_BYTES.saturating_sub(1))
        );
        let token_input = format!("x {near_bound_token} y");
        let started = Instant::now();
        let mut stream = token_redactor.stream();
        let mut output = Vec::new();
        for chunk in token_input.as_bytes().chunks(1) {
            output.extend(stream.push(chunk));
        }
        output.extend(stream.finish());
        assert_eq!(output, token_input.as_bytes());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "1-byte near-bound token wait took {:?}",
            started.elapsed()
        );
        Ok(())
    }

    #[test]
    fn repeated_token_prefixed_jwt_runs_are_processed_in_bounded_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "canary-fixture-0123456789";
        let redactor = SecretRedactor::new([canary])?;
        let max_jwt = SecretRedactorConfig::default().max_jwt_bytes;
        let unit = "eyJsk-.";
        let count = max_jwt / unit.len();
        let run = unit.repeat(count);
        assert!(run.len() <= max_jwt);
        assert!(max_jwt - run.len() < unit.len());
        let input = format!("{run} {run} {run}");

        let started = Instant::now();
        let expected = redactor.redact(input.as_bytes());
        assert_eq!(expected, input.as_bytes());
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot token-prefixed runs took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
            assert_eq!(output, expected, "chunk size {chunk_size}");
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }

        let mut large = Vec::new();
        while large.len() < 2 * 1024 * 1024 {
            large.extend_from_slice(run.as_bytes());
            large.push(b' ');
        }
        let started = Instant::now();
        let large_output = redactor.redact(&large);
        assert_eq!(large_output, large);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "2 MiB token-prefixed runs took {:?}",
            started.elapsed()
        );

        let trailing = format!("sk-{canary}");
        let canary_count = (max_jwt - trailing.len()) / unit.len();
        let mut canary_run = unit.repeat(canary_count);
        canary_run.push_str(&trailing);
        assert!(canary_run.len() <= max_jwt);
        assert!(max_jwt - canary_run.len() < unit.len());
        let canary_input = format!("x {canary_run} y");
        let canary_expected = format!("x {}{SECRET_REDACTION_MARKER} y", unit.repeat(canary_count));
        let started = Instant::now();
        let actual = redactor.redact(canary_input.as_bytes());
        assert_eq!(String::from_utf8(actual)?, canary_expected);
        assert!(!canary_expected.contains(canary));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot canary token-prefixed run took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&redactor, canary_input.as_bytes(), chunk_size);
            assert_eq!(
                String::from_utf8(output)?,
                canary_expected,
                "canary chunk size {chunk_size}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "canary chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    #[test]
    fn repeated_token_prefixed_runs_keep_later_valid_jwt_detection()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "canary-fixture-0123456789";
        let redactor = SecretRedactor::new([canary])?;
        let repeats = "eyJsk-.".repeat(200);
        let jwt = format!("eyJhbGciOiJIUzI1NiJ9.{canary}.c2lnbmF0dXJl");
        let input = format!("{repeats}{jwt} tail");
        let expected = format!("{repeats}{SECRET_REDACTION_MARKER} tail");
        let rendered = String::from_utf8(redactor.redact(input.as_bytes()))?;
        assert_eq!(rendered, expected);
        assert!(!rendered.contains(canary));
        assert_all_splits_equal(&redactor, input.as_bytes(), expected.as_bytes())?;

        let generic_repeats = "eyJ.".repeat(200);
        let generic_input = format!("{generic_repeats}{jwt} tail");
        let generic_expected = format!("{generic_repeats}{SECRET_REDACTION_MARKER} tail");
        let generic_rendered = String::from_utf8(redactor.redact(generic_input.as_bytes()))?;
        assert_eq!(generic_rendered, generic_expected);
        assert!(!generic_rendered.contains(canary));
        assert_all_splits_equal(
            &redactor,
            generic_input.as_bytes(),
            generic_expected.as_bytes(),
        )?;
        Ok(())
    }

    #[test]
    fn repeated_valid_jwt_triples_are_processed_in_bounded_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "canary-fixture-0123456789";
        let redactor = SecretRedactor::new([canary])?;
        let max_jwt = SecretRedactorConfig::default().max_jwt_bytes;
        let unit = "eyJaaaaaa.bbbbb.cccc.";
        let count = max_jwt / unit.len();
        let run = unit.repeat(count);
        assert!(run.len() <= max_jwt);
        assert!(max_jwt - run.len() < unit.len());
        let input = format!("{run} {run} {run}");
        let masked_run = format!("{SECRET_REDACTION_MARKER}.").repeat(count);
        let expected = format!("{masked_run} {masked_run} {masked_run}");

        let started = Instant::now();
        let actual = redactor.redact(input.as_bytes());
        assert_eq!(String::from_utf8(actual)?, expected);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot valid JWT triples took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
            assert_eq!(
                String::from_utf8(output)?,
                expected,
                "chunk size {chunk_size}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }

        let trailing = format!("sk-{canary}");
        let canary_count = (max_jwt - trailing.len()) / unit.len();
        let mut canary_run = unit.repeat(canary_count);
        canary_run.push_str(&trailing);
        assert!(canary_run.len() <= max_jwt);
        assert!(max_jwt - canary_run.len() < unit.len());
        let canary_input = format!("z {canary_run} w");
        let canary_expected = format!(
            "z {}{SECRET_REDACTION_MARKER} w",
            format!("{SECRET_REDACTION_MARKER}.").repeat(canary_count)
        );
        let started = Instant::now();
        let actual_canary = redactor.redact(canary_input.as_bytes());
        assert_eq!(String::from_utf8(actual_canary)?, canary_expected);
        assert!(!canary_expected.contains(canary));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot canary valid JWT triples took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&redactor, canary_input.as_bytes(), chunk_size);
            assert_eq!(
                String::from_utf8(output)?,
                canary_expected,
                "canary chunk size {chunk_size}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "canary chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }

        let large_config = SecretRedactorConfig {
            max_jwt_bytes: 256 * 1024,
            ..SecretRedactorConfig::default()
        };
        let large_redactor = SecretRedactor::with_config(large_config, [canary])?;
        let large_count = (256 * 1024) / unit.len();
        let large_run = unit.repeat(large_count);
        assert!(large_run.len() <= 256 * 1024);
        assert!(256 * 1024 - large_run.len() < unit.len());
        let large_expected = format!("{SECRET_REDACTION_MARKER}.").repeat(large_count);
        let started = Instant::now();
        let actual_large = large_redactor.redact(large_run.as_bytes());
        assert_eq!(String::from_utf8(actual_large)?, large_expected);
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot large valid JWT triples took {:?}",
            started.elapsed()
        );
        for chunk_size in [4093usize, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&large_redactor, large_run.as_bytes(), chunk_size);
            assert_eq!(
                String::from_utf8(output)?,
                large_expected,
                "large chunk size {chunk_size}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "large chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    #[test]
    fn repeated_pem_end_lines_are_processed_in_bounded_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "pem-canary-fixture-0123456789";
        let config = SecretRedactorConfig {
            max_pem_header_bytes: MAX_MAX_PEM_HEADER_BYTES,
            ..SecretRedactorConfig::default()
        };
        let redactor = SecretRedactor::with_config(config, [canary])?;
        let mut body = String::new();
        while body.len() < 512 * 1024 {
            body.push_str("-----END \n");
        }
        body.push_str(canary);
        body.push('\n');
        let input =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----\ntail"); // betterleaks:allow
        let expected = format!("{SECRET_REDACTION_MARKER}\ntail");
        let started = Instant::now();
        let actual = redactor.redact(input.as_bytes());
        assert_eq!(String::from_utf8(actual)?, expected);
        assert!(!expected.contains(canary));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot repeated PEM END lines took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
            assert_eq!(
                String::from_utf8(output)?,
                expected,
                "chunk size {chunk_size}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    #[test]
    fn jwt_adjacent_to_confirmed_token_run_is_masked_across_splits()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "canary-fixture-0123456789";
        let redactor = SecretRedactor::new([canary])?;
        let realistic = format!("eyJhbGciOiJIUzI1NiJ9.{canary}.c2lnbmF0dXJl");
        let cases = [
            "sk-abcdefghijeyJaaaaaa.bbbbb.cccc".to_string(),
            "ghp_abcdefghijeyJaaaaaa.bbbbb.cccc".to_string(),
            "glpat-abcdefghijeyJaaaaaa.bbbbb.cccc".to_string(),
            format!("sk-abcdefghij{realistic}"),
            format!("ghp_abcdefghij{realistic}"),
            format!("glpat-abcdefghij{realistic}"),
        ];
        for case in cases {
            let input = format!("before {case} after");
            let expected = format!("before {SECRET_REDACTION_MARKER} after");
            let actual = String::from_utf8(redactor.redact(input.as_bytes()))?;
            assert_eq!(actual, expected, "one-shot for {case}");
            for needle in [
                "eyJ",
                "aaaaaa",
                "bbbbb",
                "cccc",
                "hGciOiJIUzI1NiJ9",
                "c2lnbmF0dXJl",
                canary,
            ] {
                assert!(!actual.contains(needle), "leaked {needle:?} for {case}");
            }
            assert_all_splits_equal(&redactor, input.as_bytes(), expected.as_bytes())?;
            for chunk_size in [1usize, 2, 7, 4093, 4096] {
                let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
                assert_eq!(
                    String::from_utf8(output)?,
                    expected,
                    "chunk size {chunk_size} for {case}"
                );
            }
        }

        let short_token = "x sk-abcdefg.bbbbb.cccc y";
        assert_eq!(redactor.redact_str(short_token), short_token);
        let short_plain = "x sk-abcdefg y";
        assert_eq!(redactor.redact_str(short_plain), short_plain);
        Ok(())
    }

    #[test]
    fn repeated_pem_end_prefixes_without_newlines_are_processed_in_bounded_time()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "pem-canary-fixture-0123456789";
        let config = SecretRedactorConfig {
            max_pem_header_bytes: MAX_MAX_PEM_HEADER_BYTES,
            ..SecretRedactorConfig::default()
        };
        let redactor = SecretRedactor::with_config(config, [canary])?;
        let mut body = String::new();
        while body.len() < 512 * 1024 {
            body.push_str("-----END ");
        }
        body.push_str(canary);
        let input =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----\ntail"); // betterleaks:allow
        let expected = format!("{SECRET_REDACTION_MARKER}\ntail");
        let started = Instant::now();
        let actual = redactor.redact(input.as_bytes());
        assert_eq!(String::from_utf8(actual)?, expected);
        assert!(!expected.contains(canary));
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "one-shot newline-free PEM END prefixes took {:?}",
            started.elapsed()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            let started = Instant::now();
            let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
            assert_eq!(
                String::from_utf8(output)?,
                expected,
                "chunk size {chunk_size}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "chunk size {chunk_size} took {:?}",
                started.elapsed()
            );
        }
        Ok(())
    }

    #[test]
    fn token_embedded_multiple_eyj_and_jwt_overlaps_are_fully_masked()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let canary = "canary-fixture-0123456789";
        let redactors = [
            SecretRedactor::new(Vec::<&str>::new())?,
            SecretRedactor::new([canary])?,
        ];
        let cases = vec![
            "sk-abcdefghijeyJaaaaaaeyJ.bbbbb.cccc".to_string(),
            "ghp_abcdefghijeyJaaaaaaeyJ.bbbbb.cccc".to_string(),
            "glpat-abcdefghijeyJaaaaaaeyJ.bbbbb.cccc".to_string(), // betterleaks:allow
            format!("sk-abcdefghijeyJhbGciOiJIUzI1NiJ9eyJ.{canary}.c2lnbmF0dXJl"),
            format!("ghp_abcdefghijeyJhbGciOiJIUzI1NiJ9eyJ.{canary}.c2lnbmF0dXJl"),
            format!("glpat-abcdefghijeyJhbGciOiJIUzI1NiJ9eyJ.{canary}.c2lnbmF0dXJl"), // betterleaks:allow
            "eyJaaaaaa.bbbb.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl".to_string(), // betterleaks:allow
            format!("eyJaaaaaa.bbbb.eyJhbGciOiJIUzI1NiJ9.{canary}.c2lnbmF0dXJl"),
            "eyJaaaaaa.eyJaaaaaa.bbbb.cccc".to_string(),
            format!("eyJaaaaaa.eyJaaaaaa.{canary}.cccc"),
            "sk-abcdefghijeyJaaaaaa.eyJaaaaaa.bbbb.cccc".to_string(),
            format!("sk-abcdefghijeyJaaaaaa.eyJaaaaaa.{canary}.cccc"),
            "sk-abcdefghijeyJaaaaaa.bbbbb.eyJaaaaaa.CANARY0123456789.SIG0123456789".to_string(),
            format!("sk-abcdefghijeyJaaaaaa.bbbbb.eyJaaaaaa.{canary}.SIG0123456789"),
            "sk-aaaaaaaaeyJaaaaaa.bbbb.ccccsk-bbbbbbbeyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl".to_string(),
            format!(
                "sk-aaaaaaaaeyJaaaaaa.bbbb.ccccsk-bbbbbbbeyJhbGciOiJIUzI1NiJ9.{canary}.c2lnbmF0dXJl"
            ),
        ];
        for redactor in &redactors {
            for case in &cases {
                let input = format!("before {case} after");
                let expected = format!("before {SECRET_REDACTION_MARKER} after");
                let actual = String::from_utf8(redactor.redact(input.as_bytes()))?;
                assert_eq!(actual, expected, "one-shot for {case}");
                for needle in [
                    "eyJ",
                    "aaaaaa",
                    "bbbbb",
                    "bbbb",
                    "cccc",
                    "c2lnbmF0dXJl",
                    "CANARY0123456789",
                    "SIG0123456789",
                    canary,
                ] {
                    assert!(!actual.contains(needle), "leaked {needle:?} for {case}");
                }
                assert_all_splits_equal(redactor, input.as_bytes(), expected.as_bytes())?;
                for chunk_size in [1usize, 2, 7, 4093, 4096] {
                    let output = redact_chunked(redactor, input.as_bytes(), chunk_size);
                    assert_eq!(
                        String::from_utf8(output)?,
                        expected,
                        "chunk size {chunk_size} for {case}"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn repeated_pem_end_prefixes_without_newlines_have_bounded_work_at_both_caps()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const WORK_BOUND_PER_BYTE: u64 = 40;
        let canary = "pem-canary-fixture-0123456789";
        for cap in [DEFAULT_MAX_PEM_HEADER_BYTES, MAX_MAX_PEM_HEADER_BYTES] {
            let config = SecretRedactorConfig {
                max_pem_header_bytes: cap,
                ..SecretRedactorConfig::default()
            };
            let redactor = SecretRedactor::with_config(config, [canary])?;
            let mut body = String::new();
            while body.len() < 256 * 1024 {
                body.push_str("-----END ");
            }
            body.push_str(canary);
            let input = format!(
                "-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----\ntail" // betterleaks:allow
            );
            let expected = format!("{SECRET_REDACTION_MARKER}\ntail");
            scan_work::reset();
            let actual = String::from_utf8(redactor.redact(input.as_bytes()))?;
            let work = scan_work::get();
            assert_eq!(actual, expected, "one-shot cap {cap}");
            assert!(!actual.contains(canary));
            assert!(
                work <= WORK_BOUND_PER_BYTE * input.len() as u64,
                "one-shot cap {cap} work {work} for {} bytes",
                input.len()
            );
            for chunk_size in [1usize, 2, 7, 4093, 4096] {
                scan_work::reset();
                let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
                let work = scan_work::get();
                assert_eq!(
                    String::from_utf8(output)?,
                    expected,
                    "cap {cap} chunk size {chunk_size}"
                );
                assert!(
                    work <= WORK_BOUND_PER_BYTE * input.len() as u64,
                    "cap {cap} chunk size {chunk_size} work {work} for {} bytes",
                    input.len()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_label_pem_suffixes_have_bounded_work_at_max_cap()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const WORK_BOUND_PER_BYTE: u64 = 40;
        let canary = "pem-canary-fixture-0123456789";
        let config = SecretRedactorConfig {
            max_pem_header_bytes: MAX_MAX_PEM_HEADER_BYTES,
            ..SecretRedactorConfig::default()
        };
        let redactor = SecretRedactor::with_config(config, [canary])?;
        let block = format!("{}aPRIVATE KEY-----", "-----END ".repeat(400));
        let mut body = String::from(canary);
        while body.len() < 128 * 1024 {
            body.push_str(&block);
        }
        let input =
            format!("-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----\ntail"); // betterleaks:allow
        let expected = format!("{SECRET_REDACTION_MARKER}\ntail");
        scan_work::reset();
        let actual = String::from_utf8(redactor.redact(input.as_bytes()))?;
        let work = scan_work::get();
        assert_eq!(actual, expected, "one-shot");
        assert!(!actual.contains(canary));
        assert!(
            work <= WORK_BOUND_PER_BYTE * input.len() as u64,
            "one-shot work {work} for {} bytes",
            input.len()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            scan_work::reset();
            let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
            let work = scan_work::get();
            assert_eq!(
                String::from_utf8(output)?,
                expected,
                "chunk size {chunk_size}"
            );
            assert!(
                work <= WORK_BOUND_PER_BYTE * input.len() as u64,
                "chunk size {chunk_size} work {work} for {} bytes",
                input.len()
            );
        }
        Ok(())
    }

    #[test]
    fn overlapping_jwt_triple_runs_have_bounded_work_and_partition_invariant_output()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const WORK_BOUND_PER_BYTE: u64 = 40;
        let redactor = SecretRedactor::new(Vec::<&str>::new())?;
        let max_jwt = SecretRedactorConfig::default().max_jwt_bytes;
        let unit = "eyJaaaaaa.eyJaaaaaa.bbbb.cccc.";
        let count = max_jwt / unit.len();
        let run = unit.repeat(count);
        assert!(run.len() <= max_jwt);
        let input = format!("x {run} y");
        let marker_units = format!("{SECRET_REDACTION_MARKER}.").repeat(count);
        let expected = format!("x {marker_units} y");
        scan_work::reset();
        let one_shot = redactor.redact(input.as_bytes());
        let one_shot_work = scan_work::get();
        assert_eq!(String::from_utf8(one_shot)?, expected);
        assert!(
            one_shot_work <= WORK_BOUND_PER_BYTE * input.len() as u64,
            "one-shot work {one_shot_work} for {} bytes",
            input.len()
        );
        for chunk_size in [1usize, 2, 7, 4093, 4096] {
            scan_work::reset();
            let output = redact_chunked(&redactor, input.as_bytes(), chunk_size);
            let work = scan_work::get();
            assert_eq!(
                String::from_utf8(output)?,
                expected,
                "chunk size {chunk_size}"
            );
            assert!(
                work <= WORK_BOUND_PER_BYTE * input.len() as u64,
                "chunk size {chunk_size} work {work} for {} bytes",
                input.len()
            );
        }
        Ok(())
    }
}
