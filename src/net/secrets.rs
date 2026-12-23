//! Host-side secret placeholder injection & streaming response scrubbing for `--mitm-tls`.
//!
//! Security model:
//! - The guest VM only ever sees a per-VM random placeholder (`UK_SECRET_<NAME>_<16hex>`).
//! - Real secrets are never serialized into snapshots, logged to audit JSONL, or printed in `Debug`.
//! - Substitution happens exclusively inside validated HTTPS `--mitm-tls` HTTP/1.x request
//!   headers (including `Authorization: Basic <base64>` for `git push`) when the verified `Host`
//!   (matching TLS SNI) is permitted by `allowed_hosts`.
//! - Any placeholder seen on an unauthorized host, plaintext HTTP, raw TCP, request line, or
//!   request body hard-blocks the connection and emits `AuditEvent::SecretBlocked`.
//! - Responses flowing upstream -> guest are scrubbed chunk-by-chunk (preserving cross-chunk
//!   matches) so reflected secrets are replaced back with their placeholders.

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};
use wasmtime::{Result, bail};

/// Binds a guest-visible environment variable name to a host-only secret value and host allowlist.
#[derive(Clone, Serialize, Deserialize)]
pub struct SecretBinding {
    /// Environment variable name exposed to the guest (e.g. `GITHUB_TOKEN`).
    pub name: String,
    /// Per-VM random placeholder string handed to the guest instead of the real secret.
    pub placeholder: String,
    /// Real secret value kept strictly in host memory; never serialized or debug-printed.
    #[serde(skip_serializing, default)]
    pub secret: String,
    /// Normalized allowed destination hosts (exact match or `.suffix` subdomain match).
    pub allowed_hosts: Vec<String>,
}

impl fmt::Debug for SecretBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBinding")
            .field("name", &self.name)
            .field("placeholder", &self.placeholder)
            .field("secret", &"[REDACTED]")
            .field("allowed_hosts", &self.allowed_hosts)
            .finish()
    }
}

impl Drop for SecretBinding {
    fn drop(&mut self) {
        // Best-effort zeroization of secret bytes on drop.
        unsafe {
            let bytes = self.secret.as_bytes_mut();
            for b in bytes.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

fn is_valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn normalize_host_pattern(raw: &str) -> Option<String> {
    let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty()
        || s == "."
        || s.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#' | b':')
        })
    {
        return None;
    }
    Some(s)
}

fn generate_placeholder(name: &str) -> Result<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 8];
    rng.fill(&mut bytes)
        .map_err(|_| wasmtime::format_err!("CSPRNG failed generating secret placeholder"))?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(format!("UK_SECRET_{name}_{hex}"))
}

impl SecretBinding {
    /// Construct a new host-side secret binding with a fresh random placeholder token.
    pub fn new(
        name: impl Into<String>,
        secret: impl Into<String>,
        allowed_hosts: Vec<String>,
    ) -> Result<Self> {
        let name = name.into().trim().to_string();
        if !is_valid_env_name(&name) {
            bail!("invalid secret env name {name:?} (expected [A-Za-z_][A-Za-z0-9_]*)");
        }
        let secret = secret.into();
        if secret.is_empty() {
            bail!("secret value for {name} must not be empty");
        }
        if secret.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            bail!("secret value for {name} must not contain CR, LF, or NUL");
        }
        if allowed_hosts.is_empty() {
            bail!("secret {name} requires at least one allowed host");
        }
        let mut normalized = Vec::with_capacity(allowed_hosts.len());
        for h in allowed_hosts {
            let Some(n) = normalize_host_pattern(&h) else {
                bail!("invalid allowed host {h:?} for secret {name}");
            };
            if !normalized.contains(&n) {
                normalized.push(n);
            }
        }
        let placeholder = generate_placeholder(&name)?;
        Ok(Self {
            name,
            placeholder,
            secret,
            allowed_hosts: normalized,
        })
    }

    /// Returns true if `host` matches one of this binding's allowed hosts (exact or `.suffix`).
    pub fn host_allowed(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        self.allowed_hosts.iter().any(|pat| {
            if let Some(suffix) = pat.strip_prefix('.') {
                h == suffix || h.ends_with(pat)
            } else {
                h == *pat
            }
        })
    }
}

/// Parse CLI `--secret` syntax: `NAME=ENV_VAR@HOST[,HOST2...]` or `ENV_VAR@HOST[,HOST2...]`.
pub fn parse_secret_spec(spec: &str) -> Result<SecretBinding> {
    let (left, hosts_part) = spec.split_once('@').ok_or_else(|| {
        wasmtime::format_err!(
            "invalid --secret spec {spec:?} (expected [NAME=]ENV_VAR@host[,host2])"
        )
    })?;
    let (name, env_var) = if let Some((n, e)) = left.split_once('=') {
        (n.trim(), e.trim())
    } else {
        let e = left.trim();
        (e, e)
    };
    if !is_valid_env_name(name) {
        bail!("invalid secret name {name:?} in --secret spec");
    }
    if !is_valid_env_name(env_var) {
        bail!("invalid host env var name {env_var:?} in --secret spec");
    }
    let hosts: Vec<String> = hosts_part
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if hosts.is_empty() {
        bail!("--secret spec {spec:?} must specify at least one allowed host after '@'");
    }
    let secret = std::env::var(env_var).map_err(|_| {
        wasmtime::format_err!("host env var {env_var:?} for --secret {name} is not set")
    })?;
    SecretBinding::new(name, secret, hosts)
}

/// Result of inspecting/rewriting outbound request bytes for secret placeholders.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RewriteOutcome {
    Forward {
        bytes: Vec<u8>,
        injected: Vec<String>,
    },
    Blocked {
        name: String,
        reason: &'static str,
    },
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn replace_all_bytes(input: &[u8], needle: &[u8], replacement: &[u8]) -> (Vec<u8>, usize) {
    if needle.is_empty() || needle.len() > input.len() {
        return (input.to_vec(), 0);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut count = 0;
    while i <= input.len() {
        if i + needle.len() <= input.len() && &input[i..i + needle.len()] == needle {
            out.extend_from_slice(replacement);
            i += needle.len();
            count += 1;
        } else if i < input.len() {
            out.push(input[i]);
            i += 1;
        } else {
            break;
        }
    }
    (out, count)
}

/// Returns the first secret name whose placeholder appears verbatim in `data`.
pub(super) fn contains_any_placeholder(data: &[u8], secrets: &[SecretBinding]) -> Option<String> {
    for b in secrets {
        if find_subslice(data, b.placeholder.as_bytes()).is_some() {
            return Some(b.name.clone());
        }
    }
    None
}

/// Standard RFC 4648 base64 encoder (used for `Authorization: Basic` header re-encoding).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Standard RFC 4648 base64 decoder (ignores ASCII whitespace).
fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad { 0 } else { val(chunk[2])? };
        let d = if d_pad { 0 } else { val(chunk[3])? };
        let n = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if !c_pad {
            out.push(((n >> 8) & 0xff) as u8);
        } else if !d_pad {
            return None;
        }
        if !d_pad {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

/// Inspect and rewrite an outbound HTTP/1.x request chunk for secret placeholders.
///
/// Only placeholders inside HTTP request headers on verified HTTPS (`is_mitm_tls == true`)
/// requests targeting an authorized `host` are rewritten. Any other occurrence hard-blocks.
pub(super) fn rewrite_http_request_secrets(
    req_bytes: &[u8],
    host: Option<&str>,
    is_mitm_tls: bool,
    secrets: &[SecretBinding],
) -> RewriteOutcome {
    if secrets.is_empty() || req_bytes.is_empty() {
        return RewriteOutcome::Forward {
            bytes: req_bytes.to_vec(),
            injected: Vec::new(),
        };
    }

    let Some(header_end) = find_subslice(req_bytes, b"\r\n\r\n") else {
        if let Some(name) = contains_any_placeholder(req_bytes, secrets) {
            return RewriteOutcome::Blocked {
                name,
                reason: if !is_mitm_tls {
                    "plaintext_http_forbidden"
                } else {
                    "placeholder_outside_headers"
                },
            };
        }
        return RewriteOutcome::Forward {
            bytes: req_bytes.to_vec(),
            injected: Vec::new(),
        };
    };

    let head = &req_bytes[..header_end];
    let body = &req_bytes[header_end + 4..];

    let Some(req_line_end) = find_subslice(head, b"\r\n") else {
        if let Some(name) = contains_any_placeholder(req_bytes, secrets) {
            return RewriteOutcome::Blocked {
                name,
                reason: "placeholder_outside_headers",
            };
        }
        return RewriteOutcome::Forward {
            bytes: req_bytes.to_vec(),
            injected: Vec::new(),
        };
    };

    let req_line = &head[..req_line_end];
    let headers_raw = &head[req_line_end + 2..];

    // Never allow secret placeholders in request line (URL/query) or body.
    if let Some(name) = contains_any_placeholder(req_line, secrets) {
        return RewriteOutcome::Blocked {
            name,
            reason: "placeholder_outside_headers",
        };
    }
    if let Some(name) = contains_any_placeholder(body, secrets) {
        return RewriteOutcome::Blocked {
            name,
            reason: "placeholder_outside_headers",
        };
    }

    let mut out = Vec::with_capacity(req_bytes.len() + 64);
    out.extend_from_slice(req_line);
    out.extend_from_slice(b"\r\n");

    let mut injected = Vec::new();
    for line in headers_raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let mut rewritten = line.to_vec();

        // Check `Authorization: Basic <base64>` first so git HTTPS push works seamlessly.
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let key = &line[..colon];
            let val_raw = &line[colon + 1..];
            let trimmed = val_raw
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t'))
                .map(|i| &val_raw[i..])
                .unwrap_or(&[]);
            if key.eq_ignore_ascii_case(b"authorization")
                && trimmed.len() >= 6
                && trimmed[..6].eq_ignore_ascii_case(b"basic ")
            {
                let b64 = &trimmed[6..];
                if let Some(mut decoded) = base64_decode(b64) {
                    let mut basic_changed = false;
                    for b in secrets {
                        if find_subslice(&decoded, b.placeholder.as_bytes()).is_some() {
                            if !is_mitm_tls {
                                return RewriteOutcome::Blocked {
                                    name: b.name.clone(),
                                    reason: "plaintext_http_forbidden",
                                };
                            }
                            if !host.is_some_and(|h| b.host_allowed(h)) {
                                return RewriteOutcome::Blocked {
                                    name: b.name.clone(),
                                    reason: "unauthorized_host",
                                };
                            }
                            let (next, count) = replace_all_bytes(
                                &decoded,
                                b.placeholder.as_bytes(),
                                b.secret.as_bytes(),
                            );
                            if count > 0 {
                                decoded = next;
                                basic_changed = true;
                                if !injected.contains(&b.name) {
                                    injected.push(b.name.clone());
                                }
                            }
                        }
                    }
                    if basic_changed {
                        let new_b64 = base64_encode(&decoded);
                        rewritten.clear();
                        rewritten.extend_from_slice(key);
                        rewritten.extend_from_slice(b": Basic ");
                        rewritten.extend_from_slice(new_b64.as_bytes());
                        // Best-effort zeroize decoded credential buffer.
                        for byte in decoded.iter_mut() {
                            unsafe { std::ptr::write_volatile(byte, 0) };
                        }
                        compiler_fence(Ordering::SeqCst);
                    }
                }
            }
        }

        // Standard direct placeholder replacement in header value (e.g. Bearer, x-api-key).
        for b in secrets {
            if find_subslice(&rewritten, b.placeholder.as_bytes()).is_some() {
                if !is_mitm_tls {
                    return RewriteOutcome::Blocked {
                        name: b.name.clone(),
                        reason: "plaintext_http_forbidden",
                    };
                }
                if !host.is_some_and(|h| b.host_allowed(h)) {
                    return RewriteOutcome::Blocked {
                        name: b.name.clone(),
                        reason: "unauthorized_host",
                    };
                }
                let (next, count) =
                    replace_all_bytes(&rewritten, b.placeholder.as_bytes(), b.secret.as_bytes());
                if count > 0 {
                    rewritten = next;
                    if !injected.contains(&b.name) {
                        injected.push(b.name.clone());
                    }
                }
            }
        }

        out.extend_from_slice(&rewritten);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);

    RewriteOutcome::Forward {
        bytes: out,
        injected,
    }
}

/// Returns a byte-for-byte length-preserving mask so HTTP `Content-Length` headers stay exact.
fn redaction_mask(len: usize) -> Vec<u8> {
    let prefix: &[u8] = if len >= 12 {
        b"UK_REDACTED_"
    } else if len >= 8 {
        b"REDACTED"
    } else {
        b""
    };
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(prefix);
    out.resize(len, b'*');
    out
}

/// Chunk-boundary-safe streaming scrubber replacing reflected secrets with a length-preserving mask.
#[derive(Default)]
pub(super) struct SecretScrubber {
    pending: Vec<u8>,
}

impl SecretScrubber {
    fn scrub_buf(buf: &[u8], secrets: &[SecretBinding]) -> Vec<u8> {
        let mut out = buf.to_vec();
        for b in secrets {
            if find_subslice(&out, b.secret.as_bytes()).is_some() {
                let mask = redaction_mask(b.secret.len());
                let (next, _) = replace_all_bytes(&out, b.secret.as_bytes(), &mask);
                out = next;
            }
        }
        out
    }

    pub(super) fn scrub_chunk(&mut self, input: &[u8], secrets: &[SecretBinding]) -> Vec<u8> {
        if secrets.is_empty() {
            return input.to_vec();
        }
        let max_len = secrets.iter().map(|b| b.secret.len()).max().unwrap_or(0);
        if max_len <= 1 {
            return Self::scrub_buf(input, secrets);
        }
        self.pending.extend_from_slice(input);
        let scrubbed = Self::scrub_buf(&self.pending, secrets);
        let keep = (max_len - 1).min(scrubbed.len());
        let emit_len = scrubbed.len() - keep;
        let emit = scrubbed[..emit_len].to_vec();
        self.pending = scrubbed[emit_len..].to_vec();
        emit
    }

    pub(super) fn flush(&mut self, secrets: &[SecretBinding]) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let rest = std::mem::take(&mut self.pending);
        if secrets.is_empty() {
            rest
        } else {
            Self::scrub_buf(&rest, secrets)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_injection_respects_allowed_hosts_and_suffixes() {
        let b = SecretBinding::new(
            "GITHUB_TOKEN",
            "ghp_real_secret_123456",
            vec!["api.github.com".into(), ".example.com".into()],
        )
        .unwrap();
        assert!(b.placeholder.starts_with("UK_SECRET_GITHUB_TOKEN_"));
        assert!(!format!("{b:?}").contains("ghp_real_secret_123456"));
        assert!(format!("{b:?}").contains("[REDACTED]"));

        let req = format!(
            "GET /user HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: Bearer {}\r\n\r\n",
            b.placeholder
        );
        match rewrite_http_request_secrets(
            req.as_bytes(),
            Some("api.github.com"),
            true,
            std::slice::from_ref(&b),
        ) {
            RewriteOutcome::Forward { bytes, injected } => {
                let s = String::from_utf8(bytes).unwrap();
                assert!(s.contains("Authorization: Bearer ghp_real_secret_123456"));
                assert!(!s.contains(&b.placeholder));
                assert_eq!(injected, vec!["GITHUB_TOKEN"]);
            }
            other => panic!("expected Forward, got {other:?}"),
        }

        // Subdomain suffix allowed.
        match rewrite_http_request_secrets(
            req.as_bytes(),
            Some("sub.example.com"),
            true,
            std::slice::from_ref(&b),
        ) {
            RewriteOutcome::Forward { injected, .. } => {
                assert_eq!(injected, vec!["GITHUB_TOKEN"]);
            }
            other => panic!("expected Forward for subdomain, got {other:?}"),
        }

        // Unauthorized host blocked.
        match rewrite_http_request_secrets(
            req.as_bytes(),
            Some("evil.org"),
            true,
            std::slice::from_ref(&b),
        ) {
            RewriteOutcome::Blocked { name, reason } => {
                assert_eq!(name, "GITHUB_TOKEN");
                assert_eq!(reason, "unauthorized_host");
            }
            other => panic!("expected Blocked, got {other:?}"),
        }

        // Plaintext HTTP blocked even for allowed host.
        match rewrite_http_request_secrets(req.as_bytes(), Some("api.github.com"), false, &[b]) {
            RewriteOutcome::Blocked { name, reason } => {
                assert_eq!(name, "GITHUB_TOKEN");
                assert_eq!(reason, "plaintext_http_forbidden");
            }
            other => panic!("expected Blocked for plaintext HTTP, got {other:?}"),
        }
    }

    #[test]
    fn basic_auth_base64_injection_works_for_git_https() {
        let b =
            SecretBinding::new("GIT_TOKEN", "glpat_REAL9876", vec!["github.com".into()]).unwrap();
        let fake_creds = base64_encode(format!("x-access-token:{}", b.placeholder).as_bytes());
        let req = format!(
            "GET /org/repo.git/info/refs HTTP/1.1\r\nHost: github.com\r\nAuthorization: Basic {fake_creds}\r\n\r\n"
        );
        match rewrite_http_request_secrets(
            req.as_bytes(),
            Some("github.com"),
            true,
            std::slice::from_ref(&b),
        ) {
            RewriteOutcome::Forward { bytes, injected } => {
                let s = String::from_utf8(bytes).unwrap();
                let want = base64_encode(b"x-access-token:glpat_REAL9876");
                assert!(
                    s.contains(&format!("Authorization: Basic {want}")),
                    "got: {s}"
                );
                assert_eq!(injected, vec!["GIT_TOKEN"]);
            }
            other => panic!("expected Forward, got {other:?}"),
        }

        // Basic auth to wrong host must be blocked.
        match rewrite_http_request_secrets(req.as_bytes(), Some("attacker.io"), true, &[b]) {
            RewriteOutcome::Blocked { name, reason } => {
                assert_eq!(name, "GIT_TOKEN");
                assert_eq!(reason, "unauthorized_host");
            }
            other => panic!("expected Blocked, got {other:?}"),
        }
    }

    #[test]
    fn blocks_placeholder_in_url_or_body() {
        let b = SecretBinding::new("API_KEY", "sk-real-secret", vec!["api.test".into()]).unwrap();
        let url_req = format!(
            "GET /leak?k={} HTTP/1.1\r\nHost: api.test\r\n\r\n",
            b.placeholder
        );
        assert_eq!(
            rewrite_http_request_secrets(
                url_req.as_bytes(),
                Some("api.test"),
                true,
                std::slice::from_ref(&b)
            ),
            RewriteOutcome::Blocked {
                name: "API_KEY".into(),
                reason: "placeholder_outside_headers",
            }
        );

        let body_req = format!(
            "POST /leak HTTP/1.1\r\nHost: api.test\r\nContent-Length: {}\r\n\r\n{}",
            b.placeholder.len(),
            b.placeholder
        );
        assert_eq!(
            rewrite_http_request_secrets(body_req.as_bytes(), Some("api.test"), true, &[b]),
            RewriteOutcome::Blocked {
                name: "API_KEY".into(),
                reason: "placeholder_outside_headers",
            }
        );
    }

    #[test]
    fn streaming_scrubber_handles_single_byte_splits_and_flush() {
        let b =
            SecretBinding::new("TOK", "sk-super-secret-value", vec!["api.test".into()]).unwrap();
        let full = "echo=[sk-super-secret-value] tail!";
        let mut scrubber = SecretScrubber::default();
        let mut out = Vec::new();
        for byte in full.as_bytes() {
            out.extend_from_slice(&scrubber.scrub_chunk(&[*byte], std::slice::from_ref(&b)));
        }
        out.extend_from_slice(&scrubber.flush(std::slice::from_ref(&b)));
        let result = String::from_utf8(out).unwrap();
        assert_eq!(result.len(), full.len());
        assert!(result.contains("UK_REDACTED_"), "got: {result:?}");
        assert!(result.ends_with("] tail!"), "got: {result:?}");
        assert!(!result.contains("sk-super-secret-value"));
    }

    #[test]
    fn parse_secret_spec_supports_shorthand_and_alias() {
        unsafe {
            std::env::set_var("UK_UNIT_SECRET_SRC", "tok_value_abc");
        }
        let s1 = parse_secret_spec("UK_UNIT_SECRET_SRC@api.github.com,.internal.test").unwrap();
        assert_eq!(s1.name, "UK_UNIT_SECRET_SRC");
        assert_eq!(s1.secret, "tok_value_abc");
        assert!(s1.host_allowed("api.github.com"));
        assert!(s1.host_allowed("foo.internal.test"));
        assert!(!s1.host_allowed("evil.com"));

        let s2 = parse_secret_spec("GH=UK_UNIT_SECRET_SRC@github.com").unwrap();
        assert_eq!(s2.name, "GH");
        assert_eq!(s2.secret, "tok_value_abc");
        assert!(parse_secret_spec("MISSING_AT_SIGN").is_err());
        unsafe {
            std::env::remove_var("UK_UNIT_SECRET_SRC");
        }
    }
}
