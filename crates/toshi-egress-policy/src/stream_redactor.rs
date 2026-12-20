//! Streaming encoded-variant secret redactor backed by a multi-pattern `aho-corasick` automaton.
//!
//! Each secret of at least [`MIN_SECRET_LEN`] bytes is expanded into:
//! - the plain secret (and the inner credential of a `Bearer <token>` or `Basic <base64>` value);
//! - Base64 standard and Base64URL, padded and unpadded;
//! - URL-encoded, `%XX` in upper and lower case, with a space as `%20` or `+`;
//! - JSON-escaped, with and without `\/` for a forward slash.
//!
//! [`StreamingRedactor`] keeps a rolling `max_pattern_len - 1` holdback buffer, so a secret split across chunk
//! boundaries (HTTP bodies, SSE frames, pipes) is still caught and redacted.

use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickKind, FindIter, MatchKind};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde_json::Value;

/// Minimum length in bytes for a secret to be indexed for redaction.
pub const MIN_SECRET_LEN: usize = 6;

/// Replacement marker substituted for any matched secret variant.
pub const REDACTED_MARKER: &[u8] = b"[redacted]";

/// Compiled multi-pattern secret redactor.
#[derive(Clone, Debug, Default)]
pub struct SecretRedactor {
    matcher: Option<Arc<AhoCorasick>>,
    max_pattern_len: usize,
}

impl SecretRedactor {
    /// Builds a redactor from raw secret values; values shorter than [`MIN_SECRET_LEN`] bytes are ignored.
    pub fn from_secrets<I, S>(secrets: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();
        for secret in secrets {
            expand_secret(secret.as_ref(), &mut patterns);
        }
        if patterns.is_empty() {
            return Self::default();
        }
        let max_pattern_len = patterns.iter().map(Vec::len).max().unwrap_or(0);
        let list: Vec<Vec<u8>> = patterns.into_iter().collect();
        let matcher = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&list)
            .ok()
            .map(Arc::new);
        Self {
            matcher,
            max_pattern_len,
        }
    }

    /// Whether no secret patterns are loaded.
    pub fn is_empty(&self) -> bool {
        self.matcher.is_none()
    }

    /// Longest compiled pattern in bytes (0 when empty).
    pub fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    /// Redacts all secret variants in a complete byte slice.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.matcher else {
            return input.to_vec();
        };
        let mut out = Vec::with_capacity(input.len());
        let mut cursor = 0;
        for mat in ac.find_iter(input) {
            out.extend_from_slice(&input[cursor..mat.start()]);
            out.extend_from_slice(REDACTED_MARKER);
            cursor = mat.end();
        }
        out.extend_from_slice(&input[cursor..]);
        out
    }

    /// Whether `input` holds any secret variant: the outbound credential-exfiltration check.
    pub fn contains_secret(&self, input: &[u8]) -> bool {
        self.matcher
            .as_ref()
            .is_some_and(|ac| ac.find(input).is_some())
    }

    /// Redacts all secret variants in a UTF-8 string.
    pub fn redact_str(&self, input: &str) -> String {
        if self.is_empty() {
            return input.to_owned();
        }
        let redacted = self.redact_bytes(input.as_bytes());
        String::from_utf8_lossy(&redacted).into_owned()
    }

    /// Recursively redacts every string leaf of a JSON value (object keys are kept as they are).
    pub fn redact_json(&self, value: &Value) -> Value {
        if self.is_empty() {
            return value.clone();
        }
        match value {
            Value::String(s) => Value::String(self.redact_str(s)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| self.redact_json(v)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), self.redact_json(v)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    /// Creates a stateful, chunk-boundary-safe [`StreamingRedactor`].
    pub fn streaming(&self) -> StreamingRedactor {
        StreamingRedactor {
            redactor: self.clone(),
            holdback: Vec::new(),
        }
    }
}

/// Streaming redactor with a rolling `max_pattern_len - 1` chunk-boundary holdback buffer.
#[derive(Clone, Debug)]
pub struct StreamingRedactor {
    redactor: SecretRedactor,
    holdback: Vec<u8>,
}

impl StreamingRedactor {
    /// Feeds the next chunk and returns all bytes guaranteed safe to emit immediately.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let Some(ac) = &self.redactor.matcher else {
            return chunk.to_vec();
        };
        if chunk.is_empty() {
            return Vec::new();
        }
        self.holdback.extend_from_slice(chunk);
        let keep = self.redactor.max_pattern_len.saturating_sub(1);
        let safe_limit = self.holdback.len().saturating_sub(keep);
        if safe_limit == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(safe_limit);
        let mut cursor = 0;
        for mat in ac.find_iter(&self.holdback) {
            if mat.start() >= safe_limit {
                break;
            }
            out.extend_from_slice(&self.holdback[cursor..mat.start()]);
            out.extend_from_slice(REDACTED_MARKER);
            cursor = mat.end();
        }
        if cursor < safe_limit {
            out.extend_from_slice(&self.holdback[cursor..safe_limit]);
            cursor = safe_limit;
        }
        if cursor > 0 {
            self.holdback.drain(..cursor);
        }
        out
    }

    /// Flushes and redacts any remaining bytes held in the boundary buffer.
    pub fn finish(&mut self) -> Vec<u8> {
        let tail = std::mem::take(&mut self.holdback);
        if tail.is_empty() {
            return Vec::new();
        }
        self.redactor.redact_bytes(&tail)
    }

    /// Copies all bytes from `reader` to `writer` through this redactor, flushing the final holdback tail at EOF,
    /// and returns the number of bytes written. On a read error the redacted tail is still written before the
    /// error is returned.
    pub fn copy<R: Read, W: Write>(&mut self, reader: &mut R, writer: &mut W) -> io::Result<u64> {
        let mut buf = [0u8; 8192];
        let mut total: u64 = 0;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let out = self.push(&buf[..n]);
                    if !out.is_empty() {
                        writer.write_all(&out)?;
                        total = total.saturating_add(out.len() as u64);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let tail = self.finish();
                    if !tail.is_empty() {
                        let _ = writer.write_all(&tail);
                    }
                    return Err(e);
                }
            }
        }
        let tail = self.finish();
        if !tail.is_empty() {
            writer.write_all(&tail)?;
            total = total.saturating_add(tail.len() as u64);
        }
        Ok(total)
    }
}

/// Upper bound on total pattern bytes eligible for `aho-corasick`'s default auto/DFA selection.
/// Above this threshold, [`ExactByteMatcher`] selects [`AhoCorasickKind::ContiguousNFA`] (with
/// [`AhoCorasickKind::NoncontiguousNFA`] fallback) so large binary file bindings keep linear memory instead of
/// allocating an `O(total_bytes * alphabet)` dense DFA transition table.
const MAX_DFA_PATTERN_BYTES: usize = 4096;

#[derive(Clone, Debug, Default)]
enum ExactByteBackend {
    #[default]
    Empty,
    Automaton(Arc<AhoCorasick>),
    /// Fail-closed longest-first fallback if automaton construction ever returns an error.
    Fallback(Arc<Vec<Vec<u8>>>),
}

/// Exact byte-pattern multi-pattern matcher backed by `aho-corasick` (`LeftmostLongest`).
///
/// Unlike [`SecretRedactor`], this matcher indexes arbitrary raw byte slices of any non-zero length without
/// encoded-variant expansion, for callers that need exact byte-for-byte streaming redaction with custom
/// replacement markers or cut boundaries.
#[derive(Clone, Debug, Default)]
pub struct ExactByteMatcher {
    backend: ExactByteBackend,
    max_pattern_len: usize,
}

impl ExactByteMatcher {
    /// Builds a leftmost-longest matcher over raw byte patterns; empty patterns are ignored.
    pub fn new<I, P>(patterns: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: AsRef<[u8]>,
    {
        let mut unique: BTreeSet<Vec<u8>> = BTreeSet::new();
        for pattern in patterns {
            let bytes = pattern.as_ref();
            if !bytes.is_empty() {
                unique.insert(bytes.to_vec());
            }
        }
        if unique.is_empty() {
            return Self::default();
        }
        let max_pattern_len = unique.iter().map(Vec::len).max().unwrap_or(0);
        let list: Vec<Vec<u8>> = unique.into_iter().collect();
        let total_bytes: usize = list.iter().map(Vec::len).sum();
        let preferred_kind =
            (total_bytes > MAX_DFA_PATTERN_BYTES).then_some(AhoCorasickKind::ContiguousNFA);
        let built = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .kind(preferred_kind)
            .build(&list)
            .or_else(|_| {
                AhoCorasick::builder()
                    .match_kind(MatchKind::LeftmostLongest)
                    .kind(Some(AhoCorasickKind::NoncontiguousNFA))
                    .build(&list)
            });
        let backend = match built {
            Ok(ac) => ExactByteBackend::Automaton(Arc::new(ac)),
            Err(_) => {
                let mut by_len = list;
                by_len.sort_by_key(|p| std::cmp::Reverse(p.len()));
                ExactByteBackend::Fallback(Arc::new(by_len))
            }
        };
        Self {
            backend,
            max_pattern_len,
        }
    }

    /// Whether no patterns are loaded.
    pub fn is_empty(&self) -> bool {
        matches!(self.backend, ExactByteBackend::Empty)
    }

    /// Longest compiled pattern in bytes (`0` when empty).
    pub fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    /// Non-overlapping leftmost-longest match spans `(start, end)` in `input`.
    pub fn find_iter<'a>(&'a self, input: &'a [u8]) -> impl Iterator<Item = (usize, usize)> + 'a {
        match &self.backend {
            ExactByteBackend::Empty => ExactByteMatchIter::Empty,
            ExactByteBackend::Automaton(ac) => ExactByteMatchIter::Automaton(ac.find_iter(input)),
            ExactByteBackend::Fallback(patterns) => ExactByteMatchIter::Fallback {
                patterns,
                input,
                at: 0,
            },
        }
    }
}

enum ExactByteMatchIter<'a> {
    Empty,
    Automaton(FindIter<'a, 'a>),
    Fallback {
        patterns: &'a [Vec<u8>],
        input: &'a [u8],
        at: usize,
    },
}

impl Iterator for ExactByteMatchIter<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            ExactByteMatchIter::Empty => None,
            ExactByteMatchIter::Automaton(iter) => iter.next().map(|m| (m.start(), m.end())),
            ExactByteMatchIter::Fallback {
                patterns,
                input,
                at,
            } => {
                while *at < input.len() {
                    let rest = &input[*at..];
                    if let Some(pat) = patterns.iter().find(|p| rest.starts_with(p)) {
                        let start = *at;
                        let end = start + pat.len();
                        *at = end;
                        return Some((start, end));
                    }
                    *at += 1;
                }
                None
            }
        }
    }
}

/// Case of the hex digits in a `%XX` escape.
#[derive(Clone, Copy)]
enum HexCase {
    Upper,
    Lower,
}

/// How a URL encoding writes a space.
#[derive(Clone, Copy)]
enum UrlSpace {
    Percent,
    Plus,
}

/// How a JSON encoding writes a forward slash.
#[derive(Clone, Copy)]
enum JsonSlash {
    Plain,
    Escaped,
}

fn expand_secret(raw: &str, out: &mut BTreeSet<Vec<u8>>) {
    add_variants(raw, out);
    // Also index the inner credential of an Authorization value such as `Bearer <tok>` or `Basic <b64>`.
    if let Some((scheme, rest)) = raw.split_once(' ')
        && (scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic"))
    {
        let trimmed = rest.trim();
        add_variants(trimmed, out);
        if scheme.eq_ignore_ascii_case("basic")
            && let Ok(decoded) = STANDARD.decode(trimmed)
            && let Ok(text) = String::from_utf8(decoded)
        {
            add_variants(&text, out);
            if let Some((_, pass)) = text.split_once(':') {
                add_variants(pass, out);
            }
        }
    }
}

fn add_variants(secret: &str, out: &mut BTreeSet<Vec<u8>>) {
    if secret.len() < MIN_SECRET_LEN {
        return;
    }
    let bytes = secret.as_bytes();
    out.insert(bytes.to_vec());
    let encoded = [
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
        url_encode(bytes, HexCase::Upper, UrlSpace::Percent),
        url_encode(bytes, HexCase::Lower, UrlSpace::Percent),
        url_encode(bytes, HexCase::Upper, UrlSpace::Plus),
        url_encode(bytes, HexCase::Lower, UrlSpace::Plus),
        json_escape(secret, JsonSlash::Plain),
        json_escape(secret, JsonSlash::Escaped),
    ];
    for variant in encoded {
        if variant.len() >= MIN_SECRET_LEN {
            out.insert(variant.into_bytes());
        }
    }
}

fn is_url_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn url_encode(bytes: &[u8], case: HexCase, space: UrlSpace) -> String {
    let hex: &[u8; 16] = match case {
        HexCase::Upper => b"0123456789ABCDEF",
        HexCase::Lower => b"0123456789abcdef",
    };
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
        if is_url_unreserved(b) {
            out.push(b as char);
        } else if b == b' ' && matches!(space, UrlSpace::Plus) {
            out.push('+');
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn json_escape(s: &str, slash: JsonSlash) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '/' if matches!(slash, JsonSlash::Escaped) => out.push_str("\\/"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn stream_in_chunks(redactor: &SecretRedactor, input: &[u8], step: usize) -> String {
        let mut stream = redactor.streaming();
        let mut out = Vec::new();
        for chunk in input.chunks(step) {
            out.extend_from_slice(&stream.push(chunk));
        }
        out.extend_from_slice(&stream.finish());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn redacts_plain_base64_base64url_url_and_json_variants() {
        for secret in ["tok/a\"b\\c d+e=f", "pkce_ver/if\"ier\\x y+z=1"] {
            let redactor = SecretRedactor::from_secrets([secret]);
            for (label, variant) in [
                ("plain", secret.to_owned()),
                ("b64_std", STANDARD.encode(secret)),
                ("b64_nopad", STANDARD_NO_PAD.encode(secret)),
                ("b64_url", URL_SAFE.encode(secret)),
                ("b64_url_nopad", URL_SAFE_NO_PAD.encode(secret)),
                (
                    "url_up",
                    url_encode(secret.as_bytes(), HexCase::Upper, UrlSpace::Percent),
                ),
                (
                    "url_lo",
                    url_encode(secret.as_bytes(), HexCase::Lower, UrlSpace::Percent),
                ),
                (
                    "url_plus",
                    url_encode(secret.as_bytes(), HexCase::Upper, UrlSpace::Plus),
                ),
                (
                    "url_plus_lo",
                    url_encode(secret.as_bytes(), HexCase::Lower, UrlSpace::Plus),
                ),
                ("json_std", json_escape(secret, JsonSlash::Plain)),
                ("json_slash", json_escape(secret, JsonSlash::Escaped)),
            ] {
                assert_eq!(
                    redactor.redact_str(&format!("prefix-{variant}-suffix")),
                    "prefix-[redacted]-suffix",
                    "{secret}: variant {label}"
                );
            }
            // Non-secret text passes untouched.
            assert_eq!(
                redactor.redact_str("hello world status=200 ok"),
                "hello world status=200 ok"
            );
        }
    }

    #[test]
    fn ignores_secrets_shorter_than_min_len() {
        let redactor = SecretRedactor::from_secrets(["abcde"]);
        assert!(redactor.is_empty());
        assert_eq!(redactor.max_pattern_len(), 0);
        assert_eq!(redactor.redact_str("abcde"), "abcde");
        let redactor = SecretRedactor::from_secrets(["abcdef"]);
        assert!(!redactor.is_empty());
        assert!(redactor.max_pattern_len() >= MIN_SECRET_LEN);
        assert_eq!(redactor.redact_str("xabcdefx"), "x[redacted]x");
    }

    #[test]
    fn streaming_redactor_catches_one_byte_and_arbitrary_chunk_splits() {
        let secret = "sk_live_9876543210/secret\"val";
        let redactor = SecretRedactor::from_secrets([secret]);
        let b64 = STANDARD.encode(secret);
        let url = url_encode(secret.as_bytes(), HexCase::Lower, UrlSpace::Percent);
        let full = format!("start|{secret}|mid|{b64}|end|{url}|tail");
        let expected = redactor.redact_str(&full);
        assert_eq!(
            expected,
            "start|[redacted]|mid|[redacted]|end|[redacted]|tail"
        );
        for step in [1, 2, 3, 5, 7, 11, 13, full.len()] {
            assert_eq!(
                stream_in_chunks(&redactor, full.as_bytes(), step),
                expected,
                "chunk size {step}"
            );
        }
    }

    #[test]
    fn streaming_redactor_handles_one_byte_sse_splits() {
        let secret = "oauth_access_tok_99887766";
        let redactor = SecretRedactor::from_secrets([secret]);
        let b64 = URL_SAFE_NO_PAD.encode(secret);
        let sse = format!("data: {{\"tok\":\"{secret}\",\"b64\":\"{b64}\"}}\n\n");
        let expected = redactor.redact_str(&sse);
        assert_eq!(stream_in_chunks(&redactor, sse.as_bytes(), 1), expected);
        assert!(!expected.contains(secret));
        assert!(!expected.contains(&b64));
    }

    #[test]
    fn empty_redactor_passes_stream_through() {
        let redactor = SecretRedactor::default();
        let mut stream = redactor.streaming();
        assert_eq!(stream.push(b"abc"), b"abc");
        assert!(stream.finish().is_empty());
        assert_eq!(redactor.redact_bytes(b"xyz"), b"xyz");
    }

    /// Attack: a secret leaves in any encoding the redactor knows; twin: text without it, and an empty redactor,
    /// match nothing.
    #[test]
    fn contains_secret_finds_each_encoded_variant_and_nothing_else() {
        let secret = "ghp_s3cr3t/value";
        let redactor = SecretRedactor::from_secrets([secret]);
        for leaked in [
            secret.to_owned(),
            STANDARD.encode(secret),
            URL_SAFE_NO_PAD.encode(secret),
            url_encode(secret.as_bytes(), HexCase::Upper, UrlSpace::Percent),
            url_encode(secret.as_bytes(), HexCase::Lower, UrlSpace::Percent),
        ] {
            assert!(
                redactor.contains_secret(format!("q={leaked}&x=1").as_bytes()),
                "{leaked}"
            );
        }
        assert!(!redactor.contains_secret(b"q=ghp_s3cr3t&x=1"));
        assert!(!SecretRedactor::default().contains_secret(secret.as_bytes()));
    }

    #[test]
    fn redacts_inner_bearer_and_basic_credentials() {
        let basic_raw = format!("Basic {}", STANDARD.encode("alice:s3cr3tPass!"));
        let redactor = SecretRedactor::from_secrets(["Bearer tok_abc123456", &basic_raw]);
        assert_eq!(
            redactor.redact_str("leaked tok_abc123456"),
            "leaked [redacted]"
        );
        assert_eq!(redactor.redact_str("pw=s3cr3tPass!"), "pw=[redacted]");
        assert_eq!(redactor.redact_str("u=alice:s3cr3tPass!"), "u=[redacted]");
    }

    #[test]
    fn redact_json_rewrites_string_leaves_only() {
        let secret = "oauth_access_tok_99887766";
        let redactor = SecretRedactor::from_secrets([secret]);
        let val = json!({
            "isError": true,
            "code": 7,
            "message": format!("failed with {secret}"),
            "nested": {"items": [secret, null, 1.5]},
        });
        let redacted = redactor.redact_json(&val);
        assert_eq!(
            redacted,
            json!({
                "isError": true,
                "code": 7,
                "message": "failed with [redacted]",
                "nested": {"items": ["[redacted]", null, 1.5]},
            })
        );
        assert_eq!(SecretRedactor::default().redact_json(&val), val);
    }

    /// A reader that hands out its bytes a few at a time, so `copy` sees chunk boundaries inside the secret.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn copy_redacts_across_reads_and_counts_written_bytes() {
        let secret = "sk_live_9876543210";
        let redactor = SecretRedactor::from_secrets([secret]);
        let input = format!("head {secret} mid {} tail", STANDARD.encode(secret));
        let expected = "head [redacted] mid [redacted] tail";
        for step in [1, 3, 8192] {
            let mut reader = Trickle {
                data: input.as_bytes(),
                step,
            };
            let mut writer = Vec::new();
            let written = redactor.streaming().copy(&mut reader, &mut writer).unwrap();
            assert_eq!(String::from_utf8(writer).unwrap(), expected, "step {step}");
            assert_eq!(written, expected.len() as u64, "step {step}");
        }
    }

    #[test]
    fn exact_byte_matcher_handles_short_binary_and_leftmost_longest() {
        let matcher = ExactByteMatcher::new([b"".as_slice(), b"ab", b"abcd", b"\xff\x00"]);
        assert!(!matcher.is_empty());
        assert_eq!(matcher.max_pattern_len(), 4);
        let matches: Vec<(usize, usize)> = matcher.find_iter(b"x abcd ab \xff\x00 y").collect();
        assert_eq!(matches, vec![(2, 6), (7, 9), (10, 12)]);
        assert!(ExactByteMatcher::new([b"".as_slice()]).is_empty());
    }

    #[test]
    fn exact_byte_matcher_uses_bounded_memory_nfa_for_large_full_alphabet_binding() {
        // 256 KiB high-entropy pattern spanning all 256 byte values (0x00..=0xFF).
        let big: Vec<u8> = (0..262_144usize)
            .map(|i| ((i.wrapping_mul(131) ^ (i >> 8)) & 0xFF) as u8)
            .collect();
        let matcher = ExactByteMatcher::new([big.as_slice()]);
        assert_eq!(matcher.max_pattern_len(), big.len());
        match &matcher.backend {
            ExactByteBackend::Automaton(ac) => {
                assert_ne!(
                    ac.kind(),
                    AhoCorasickKind::DFA,
                    "large binary binding must not allocate a dense DFA transition table"
                );
            }
            other => panic!("expected NFA automaton backend, got {other:?}"),
        }
        let mut haystack = b"prefix:".to_vec();
        haystack.extend_from_slice(&big);
        haystack.extend_from_slice(b":suffix");
        let spans: Vec<(usize, usize)> = matcher.find_iter(&haystack).collect();
        assert_eq!(spans, vec![(7, 7 + big.len())]);
    }
}
