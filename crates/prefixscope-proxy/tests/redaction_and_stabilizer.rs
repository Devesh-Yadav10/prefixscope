use chrono::DateTime;
use http::{HeaderMap, HeaderValue};
use prefixscope_core::{json_semantically_equal, preserve_order_json_string};
use prefixscope_proxy::{InspectRequest, Stabilizer, TurnInspector, redact_headers};
use serde_json::Value;

#[test]
fn redact_headers_strips_all_credentials_and_preserves_safe_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        HeaderValue::from_static("Bearer sk-secret-123"),
    );
    headers.insert("x-api-key", HeaderValue::from_static("sk-ant-secret-456"));
    headers.insert("api-key", HeaderValue::from_static("azure-secret-789"));
    headers.insert("x-goog-api-key", HeaderValue::from_static("AIza-secret"));
    headers.insert("cookie", HeaderValue::from_static("session=abc"));
    headers.insert("anthropic-version", HeaderValue::from_static("2023-06-01"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));

    let redacted = redact_headers(&headers);
    assert_eq!(redacted.get("authorization").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("x-api-key").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("api-key").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("x-goog-api-key").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("cookie").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("anthropic-version").unwrap(), "2023-06-01");
    assert_eq!(redacted.get("content-type").unwrap(), "application/json");
}

#[test]
fn stabilizer_eliminates_ps002_without_modifying_messages() {
    let req0: Value = serde_json::from_str(
        r#"{
            "model": "claude-sonnet-4-5",
            "tools": [{"name": "search", "input_schema": {"properties": {"query": {"type": "string"}, "limit": {"type": "integer"}}, "type": "object"}}],
            "system": "Stable   prompt",
            "messages": [{"role": "user", "content": "Hello"}]
        }"#,
    )
    .expect("req0");
    let req1: Value = serde_json::from_str(
        r#"{
            "model": "claude-sonnet-4-5",
            "tools": [{"input_schema": {"type": "object", "properties": {"limit": {"type": "integer"}, "query": {"type": "string"}}}, "name": "search"}],
            "system": "Stable   prompt",
            "messages": [{"role": "user", "content": "Hello"}, {"role": "assistant", "content": "Hi"}]
        }"#,
    )
    .expect("req1");

    let stabilizer = Stabilizer::new(true);
    let stab0 = stabilizer.stabilize(&req0);
    let stab1 = stabilizer.stabilize(&req1);

    assert!(json_semantically_equal(&req0, &stab0));
    assert!(json_semantically_equal(&req1, &stab1));
    assert_eq!(
        preserve_order_json_string(&stab0["messages"]),
        preserve_order_json_string(&req0["messages"])
    );

    let inspector = TurnInspector::default();
    let headers = HeaderMap::new();
    let ts0 = DateTime::from_timestamp(1_767_110_000, 0).expect("ts0");
    let ts1 = DateTime::from_timestamp(1_767_110_010, 0).expect("ts1");

    // Unstabilized triggers PS002.
    let (u0, _) = inspector
        .inspect_turn(&InspectRequest {
            path: "/v1/messages",
            headers: &headers,
            session_id: "raw",
            turn_index: 0,
            timestamp: ts0,
            request_body: &req0,
            response_bytes: None,
            prev: None,
            hash_only: false,
        })
        .expect("u0");
    let (_, raw_rep) = inspector
        .inspect_turn(&InspectRequest {
            path: "/v1/messages",
            headers: &headers,
            session_id: "raw",
            turn_index: 1,
            timestamp: ts1,
            request_body: &req1,
            response_bytes: None,
            prev: Some(&u0),
            hash_only: false,
        })
        .expect("raw_rep");
    assert!(raw_rep.findings.iter().any(|f| f.rule_code == "PS002"));

    // Stabilized eliminates PS002 completely (0 divergence, 0 findings).
    let (s0, _) = inspector
        .inspect_turn(&InspectRequest {
            path: "/v1/messages",
            headers: &headers,
            session_id: "stab",
            turn_index: 0,
            timestamp: ts0,
            request_body: &stab0,
            response_bytes: None,
            prev: None,
            hash_only: false,
        })
        .expect("s0");
    let (_, stab_rep) = inspector
        .inspect_turn(&InspectRequest {
            path: "/v1/messages",
            headers: &headers,
            session_id: "stab",
            turn_index: 1,
            timestamp: ts1,
            request_body: &stab1,
            response_bytes: None,
            prev: Some(&s0),
            hash_only: false,
        })
        .expect("stab_rep");
    assert!(stab_rep.divergence.is_none());
    assert!(stab_rep.findings.is_empty());
}

#[test]
fn regression_c3_redact_dynamic_secret_headers_and_extended_patterns() {
    use prefixscope_proxy::scrub_secrets_in_text;

    let mut headers = HeaderMap::new();
    headers.insert(
        "x-vendor-api-key",
        HeaderValue::from_static("vendor-secret-1"),
    );
    headers.insert("x-custom-secret", HeaderValue::from_static("secret-2"));
    headers.insert("x-access-token", HeaderValue::from_static("tok-3"));
    headers.insert("x-internal-auth", HeaderValue::from_static("auth-4"));
    headers.insert("x-session-cookie", HeaderValue::from_static("cookie-5"));
    headers.insert(
        "x-prefixscope-session",
        HeaderValue::from_static("sess-Bearer sk-ant-leak999999"),
    );

    let redacted = redact_headers(&headers);
    assert_eq!(redacted.get("x-vendor-api-key").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("x-custom-secret").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("x-access-token").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("x-internal-auth").unwrap(), "[REDACTED]");
    assert_eq!(redacted.get("x-session-cookie").unwrap(), "[REDACTED]");

    let sess_val = redacted
        .get("x-prefixscope-session")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!sess_val.contains("sk-ant-leak999999"));
    assert!(sess_val.contains("[REDACTED]"));

    let raw_text = "Basic dXNlcjpwYXNz ghp_abcdefgh12345678 gho_12345678abcdefgh github_pat_11ABC_secret123 AKIAIOSFODNN7EXAMPLE x-api-key=secretA api_key=secretB";
    let clean = scrub_secrets_in_text(raw_text);
    for secret in [
        "dXNlcjpwYXNz",
        "ghp_abcdefgh12345678",
        "gho_12345678abcdefgh",
        "github_pat_11ABC_secret123",
        "AKIAIOSFODNN7EXAMPLE",
        "secretA",
        "secretB",
    ] {
        assert!(
            !clean.contains(secret),
            "secret `{secret}` leaked in `{clean}`"
        );
    }
}
