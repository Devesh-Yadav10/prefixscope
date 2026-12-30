use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

use crate::models::PrefixSegment;

fn query_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)([?&](?:key|api_key|apikey|x-api-key|x_api_key|token|access_token|secret|auth|password)=)[^&\s"'<>]+"#,
        )
        .expect("valid query secret regex")
    })
}

fn kv_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b((?:x-api-key|x_api_key|api_key|apikey|access_token|auth_token|client_secret)\s*=\s*)[^\s&"',;)}\]<>]+"#,
        )
        .expect("valid kv secret regex")
    })
}

fn bearer_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/=]+").expect("valid bearer regex")
    })
}

fn basic_auth_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{4,}").expect("valid basic auth regex")
    })
}

fn secret_token_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(concat!(
            r"(?:",
            r"sk-ant-[A-Za-z0-9_\-]{6,}",
            r"|sk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_\-]{8,}",
            r"|AIza[0-9A-Za-z_\-]{10,}",
            r"|gh[pousr]_[A-Za-z0-9]{8,}",
            r"|github_pat_[A-Za-z0-9_]{10,}",
            r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            r")"
        ))
        .expect("valid secret token regex")
    })
}

/// Scrubs Bearer/Basic credentials, provider API keys (`sk-*`, `sk-ant-*`, `AIza*`),
/// GitHub tokens (`ghp_*`, `gho_*`, `github_pat_*`), AWS access keys (`AKIA*`/`ASIA*`),
/// and sensitive query / key-value parameters (`?key=`, `api_key=`, `x-api-key=`, `&token=`).
#[must_use]
pub fn scrub_secrets_in_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let s1 = query_secret_regex().replace_all(input, "${1}[REDACTED]");
    let s2 = kv_secret_regex().replace_all(&s1, "${1}[REDACTED]");
    let s3 = bearer_regex().replace_all(&s2, "Bearer [REDACTED]");
    let s4 = basic_auth_regex().replace_all(&s3, "Basic [REDACTED]");
    let s5 = secret_token_regex().replace_all(&s4, "[REDACTED]");
    s5.into_owned()
}

/// Recursively scrubs all string values inside a JSON `Value`, strictly preserving
/// object key order and non-string primitives.
#[must_use]
pub fn scrub_secrets_in_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_secrets_in_text(s)),
        Value::Array(items) => Value::Array(items.iter().map(scrub_secrets_in_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(scrub_secrets_in_text(k), scrub_secrets_in_value(v));
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

/// Returns a copy of `seg` with secrets scrubbed from `value`, `canonical_bytes`, and `json_path`,
/// while keeping `sha256`, `item_hashes`, and `token_count` intact for accurate diffing.
#[must_use]
pub fn scrub_segment_secrets(seg: &PrefixSegment) -> PrefixSegment {
    PrefixSegment {
        kind: seg.kind,
        json_path: scrub_secrets_in_text(&seg.json_path),
        value: scrub_secrets_in_value(&seg.value),
        canonical_bytes: scrub_secrets_in_text(&seg.canonical_bytes),
        token_count: seg.token_count,
        sha256: seg.sha256.clone(),
        item_hashes: seg.item_hashes.clone(),
        array_index_offset: seg.array_index_offset,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn scrubs_all_supported_credential_formats() {
        let samples = [
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            "ghp_1234567890abcdef1234567890abcdef1234",
            "gho_abcdef1234567890abcdef",
            "github_pat_11ABCDEF0123456789_secretvalue",
            "aws_key=AKIAIOSFODNN7EXAMPLE",
            "url?key=AIzaSySecretKey123456789&x-api-key=secret-x-999",
            "header x-api-key=mysecretvalue123 api_key=anothersecret456",
            "sk-ant-api03-supersecret",
            "sk-proj-livekey987654321",
        ];

        for raw in samples {
            let scrubbed = scrub_secrets_in_text(raw);
            assert!(
                scrubbed.contains("[REDACTED]"),
                "expected redaction in `{raw}`, got `{scrubbed}`"
            );
        }

        let scrubbed_basic = scrub_secrets_in_text("Basic dXNlcjpwYXNzd29yZA==");
        assert!(!scrubbed_basic.contains("dXNlcjpwYXNzd29yZA=="));
        assert_eq!(scrubbed_basic, "Basic [REDACTED]");

        let scrubbed_aws = scrub_secrets_in_text("key is AKIAIOSFODNN7EXAMPLE done");
        assert!(!scrubbed_aws.contains("AKIAIOSFODNN7EXAMPLE"));
        assert_eq!(scrubbed_aws, "key is [REDACTED] done");

        let val = json!({
            "messages": [{"role": "user", "content": "my token is ghp_secretToken1234567890"}]
        });
        let clean = scrub_secrets_in_value(&val);
        let rendered = clean.to_string();
        assert!(!rendered.contains("ghp_secretToken1234567890"));
        assert!(rendered.contains("[REDACTED]"));
    }
}
