use std::collections::BTreeMap;

use http::{HeaderMap, HeaderValue};
pub use prefixscope_core::{scrub_secrets_in_text, scrub_secrets_in_value, scrub_segment_secrets};

/// Explicit sensitive HTTP header names always redacted before any trace data leaves memory.
pub const REDACTED_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-auth-token",
    "cookie",
    "set-cookie",
];

/// Non-secret header names permitted through substring header filtering (their values are still
/// scrubbed via [`scrub_secrets_in_text`] in case a caller embeds a secret inside them).
const SAFE_HEADER_ALLOWLIST: &[&str] = &[
    "x-prefixscope-session",
    "x-prefixscope-provider",
    "x-session-id",
    "anthropic-session-id",
    "x-thread-id",
    "anthropic-version",
    "anthropic-beta",
    "content-type",
    "accept",
    "user-agent",
    "x-request-id",
    "openai-organization",
    "openai-project",
    "cache-control",
];

fn is_sensitive_header_name(lower: &str) -> bool {
    if REDACTED_HEADERS.contains(&lower) {
        return true;
    }
    if SAFE_HEADER_ALLOWLIST.contains(&lower) {
        return false;
    }
    lower.contains("key")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("auth")
        || lower.contains("cookie")
}

/// Returns a copy of `headers` with all credential headers (exact list plus any non-allowlisted
/// header containing `key`, `token`, `secret`, `auth`, or `cookie`) replaced by `[REDACTED]`,
/// and any embedded credentials scrubbed from remaining header values.
#[must_use]
pub fn redact_headers(headers: &HeaderMap) -> HeaderMap {
    let mut sanitized = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if is_sensitive_header_name(&lower) {
            sanitized.insert(name.clone(), HeaderValue::from_static("[REDACTED]"));
        } else if let Ok(text) = value.to_str() {
            let scrubbed = scrub_secrets_in_text(text);
            if scrubbed == text {
                sanitized.insert(name.clone(), value.clone());
            } else if let Ok(hv) = HeaderValue::from_str(&scrubbed) {
                sanitized.insert(name.clone(), hv);
            } else {
                sanitized.insert(name.clone(), HeaderValue::from_static("[REDACTED]"));
            }
        } else {
            sanitized.insert(name.clone(), HeaderValue::from_static("[REDACTED]"));
        }
    }
    sanitized
}

/// Converts a `HeaderMap` into a deterministically ordered redacted `BTreeMap<String, String>`
/// safe for JSONL trace persistence.
#[must_use]
pub fn redact_headers_to_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let redacted = redact_headers(headers);
    let mut out = BTreeMap::new();
    for (name, value) in &redacted {
        let val = value.to_str().unwrap_or("[REDACTED]").to_string();
        out.insert(name.as_str().to_ascii_lowercase(), val);
    }
    out
}
