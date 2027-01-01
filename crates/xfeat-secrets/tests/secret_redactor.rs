use std::error::Error;
use std::io::Write;

use xfeat_secrets::{
    DEFAULT_MIN_TOKEN_SUFFIX_BYTES, RedactorError, SECRET_REDACTION_MARKER, SecretRedactor,
    SecretRedactorConfig,
};

type TestError = Box<dyn Error + Send + Sync>;
type TestResult = Result<(), TestError>;

const TEST_SECRET: &str = "sk-ant-test-fixture-only-0123456789abcdef";

fn test_error(message: impl Into<String>) -> TestError {
    Box::new(std::io::Error::other(message.into()))
}

fn assert_absent(haystack: &[u8], needle: &str, label: &str) -> TestResult {
    if haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
    {
        return Err(test_error(format!(
            "{label} unexpectedly contains {needle:?}"
        )));
    }
    Ok(())
}

#[test]
fn known_secret_is_masked_across_every_chunk_partition() -> TestResult {
    let redactor = SecretRedactor::new([TEST_SECRET])?;
    let input = format!("before {TEST_SECRET} middle {TEST_SECRET} after");
    let expected = redactor.redact(input.as_bytes());
    let expected_text = String::from_utf8(expected.clone())?;
    assert_eq!(expected_text, "before <redacted> middle <redacted> after");
    assert_absent(&expected, TEST_SECRET, "redacted output")?;

    let bytes = input.as_bytes();
    for split in 0..=bytes.len() {
        let mut stream = redactor.stream();
        let mut output = stream.push(&bytes[..split]);
        output.extend(stream.push(&bytes[split..]));
        output.extend(stream.finish());
        if output != expected {
            return Err(test_error(format!(
                "split at {split} did not match full redaction"
            )));
        }
    }
    for chunk_size in [1usize, 2, 3, 5, 9, 17, 64] {
        let mut stream = redactor.stream();
        let mut output = Vec::new();
        for chunk in bytes.chunks(chunk_size) {
            output.extend(stream.push(chunk));
        }
        output.extend(stream.finish());
        if output != expected {
            return Err(test_error(format!(
                "chunk size {chunk_size} did not match full redaction"
            )));
        }
        assert_absent(&output, TEST_SECRET, "stream output")?;
    }
    Ok(())
}

#[test]
fn heuristic_tokens_and_pem_blocks_are_masked_with_chunk_boundaries() -> TestResult {
    let redactor = SecretRedactor::new(Vec::<&str>::new())?;
    let long_sk = format!("sk-{}", "a".repeat(DEFAULT_MIN_TOKEN_SUFFIX_BYTES));
    let short_sk = format!("sk-{}", "b".repeat(DEFAULT_MIN_TOKEN_SUFFIX_BYTES - 1));
    let input = format!(
        "log {long_sk} ghp_{} glpat-{} eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.signature64 {short_sk} -----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\ntail", // betterleaks:allow
        "g".repeat(8),
        "l".repeat(12)
    );
    let expected = redactor.redact(input.as_bytes());
    let expected_text = String::from_utf8(expected.clone())?;
    assert_eq!(
        expected_text,
        format!("log <redacted> <redacted> <redacted> <redacted> {short_sk} <redacted>\ntail")
    );
    for forbidden in [
        "ghp_",
        "glpat-",
        "eyJhbGci",
        "MIIEowIBAAKCAQEA",
        "BEGIN RSA PRIVATE KEY",
    ] {
        assert_absent(&expected, forbidden, "redacted output")?;
    }

    let bytes = input.as_bytes();
    for split in [0usize, 1, 2, 5, 10, 20, 30, 40, 60, 80, bytes.len()] {
        if split > bytes.len() {
            continue;
        }
        let mut stream = redactor.stream();
        let mut output = stream.push(&bytes[..split]);
        output.extend(stream.push(&bytes[split..]));
        output.extend(stream.finish());
        if output != expected {
            return Err(test_error(format!(
                "heuristic split at {split} differed: {:?}",
                String::from_utf8_lossy(&output)
            )));
        }
    }
    for chunk_size in [1usize, 2, 3, 7] {
        let mut stream = redactor.stream();
        let mut output = Vec::new();
        for chunk in bytes.chunks(chunk_size) {
            output.extend(stream.push(chunk));
        }
        output.extend(stream.finish());
        if output != expected {
            return Err(test_error(format!(
                "heuristic chunk size {chunk_size} differed"
            )));
        }
    }
    Ok(())
}

#[test]
fn unterminated_pem_is_suppressed_and_trailing_text_after_end_is_preserved() -> TestResult {
    let redactor = SecretRedactor::new(Vec::<&str>::new())?;
    let unterminated = "prompt -----BEGIN OPENSSH PRIVATE KEY-----\nsecret line 1\nsecret line 2";
    let rendered = redactor.redact_str(unterminated);
    assert_eq!(rendered, "prompt <redacted>");
    assert_absent(rendered.as_bytes(), "secret line 1", "unterminated PEM")?;

    let complete = "a -----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY----- trailing text";
    let rendered = redactor.redact_str(complete);
    assert_eq!(rendered, "a <redacted> trailing text");
    assert_absent(rendered.as_bytes(), "body", "complete PEM")?;
    Ok(())
}

#[test]
fn simulated_log_and_pty_sinks_contain_no_raw_key() -> TestResult {
    let redactor = SecretRedactor::new([TEST_SECRET, "literal-known-secret-fixture"])?;
    let mut log_bytes = Vec::new();
    {
        let mut writer = redactor.writer(&mut log_bytes);
        for chunk in [
            b"2027-01-01T00:00:00Z INFO start prompt=".as_slice(),
            b"sk-ant-test-fixture-only-",
            b"0123456789abcdef\n",
            b"literal-known-secret-fixture\n",
        ] {
            writer.write_all(chunk)?;
        }
        let _ = writer.finish()?;
    }
    let log = String::from_utf8(log_bytes)?;
    assert_eq!(
        log,
        "2027-01-01T00:00:00Z INFO start prompt=<redacted>\n<redacted>\n"
    );
    assert_absent(log.as_bytes(), TEST_SECRET, "log sink")?;
    assert_absent(log.as_bytes(), "literal-known-secret-fixture", "log sink")?;

    let mut pty_bytes = Vec::new();
    {
        let mut writer = redactor.writer(&mut pty_bytes);
        for chunk in [
            b"$ claude --api-key ".as_slice(),
            b"sk-ant-test-fixture-only-0123",
            b"456789abcdef\r\nagent> ".as_slice(),
            b"sk-abcdefghijklmnop\r\n",
        ] {
            writer.write_all(chunk)?;
        }
        let _ = writer.finish()?;
    }
    let pty = String::from_utf8(pty_bytes)?;
    assert_eq!(
        pty,
        "$ claude --api-key <redacted>\r\nagent> <redacted>\r\n"
    );
    assert_absent(pty.as_bytes(), TEST_SECRET, "PTY sink")?;
    assert_absent(pty.as_bytes(), "abcdefghijklmnop", "PTY sink")?;
    Ok(())
}

#[test]
fn binary_empty_and_large_inputs_stay_bounded_and_leave_plain_text_unchanged() -> TestResult {
    let redactor = SecretRedactor::new([TEST_SECRET])?;
    assert_eq!(redactor.redact(b""), Vec::<u8>::new());
    let plain = "nothing sensitive here: status=ok count=7 reason=done\n";
    assert_eq!(redactor.redact_str(plain), plain);

    let mut binary = vec![0u8, 0xff, 0xfe, b'x', b'y', 0x00];
    binary.extend_from_slice(TEST_SECRET.as_bytes());
    binary.extend_from_slice(&[0x80, 0x81]);
    let redacted = redactor.redact(&binary);
    assert!(redacted.starts_with(&[0u8, 0xff, 0xfe, b'x', b'y', 0x00]));
    assert!(
        redacted
            .windows(SECRET_REDACTION_MARKER.len())
            .any(|window| window == SECRET_REDACTION_MARKER.as_bytes())
    );
    assert_absent(&redacted, TEST_SECRET, "binary output")?;

    let large = format!("{}{}", "line without secrets\n".repeat(20_000), TEST_SECRET);
    let mut stream = redactor.stream();
    let mut output = Vec::new();
    for chunk in large.as_bytes().chunks(4096) {
        output.extend(stream.push(chunk));
    }
    output.extend(stream.finish());
    assert_absent(&output, TEST_SECRET, "large stream")?;
    let rendered = String::from_utf8(output)?;
    assert!(rendered.ends_with(SECRET_REDACTION_MARKER));

    let redactor_debug = format!("{redactor:?}");
    assert_absent(redactor_debug.as_bytes(), TEST_SECRET, "redactor Debug")?;
    assert!(redactor_debug.contains("<redacted>"));

    let config = SecretRedactorConfig::default();
    let config_debug = format!("{config:?}");
    assert_absent(config_debug.as_bytes(), TEST_SECRET, "config Debug")?;

    let empty_error = SecretRedactor::new([""]);
    assert!(matches!(empty_error, Err(RedactorError::EmptyKnownSecret)));
    if let Err(error) = empty_error {
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(TEST_SECRET));
    }
    Ok(())
}

#[test]
fn duplicate_and_overlapping_known_secrets_are_deterministic() -> TestResult {
    let redactor = SecretRedactor::new([
        TEST_SECRET,
        TEST_SECRET,
        "sk-ant-test-fixture-only",
        "prefix",
        "prefix-longer",
    ])?;
    let input = format!("{TEST_SECRET} prefix-longer prefix");
    let rendered = redactor.redact_str(&input);
    assert_eq!(rendered, "<redacted> <redacted> <redacted>");
    Ok(())
}
