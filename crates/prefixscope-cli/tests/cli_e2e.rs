use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn cli_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_prefixscope"))
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

#[test]
fn cli_info_lists_all_providers_rules_and_adapters() {
    let output = cli_bin().arg("info").output().expect("run info");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("anthropic"));
    assert!(stdout.contains("openai"));
    assert!(stdout.contains("gemini"));
    assert!(stdout.contains("vllm"));
    assert!(stdout.contains("PS001"));
    assert!(stdout.contains("PS008"));
    assert!(stdout.contains("claude-code"));
    assert!(stdout.contains("codex"));
    assert!(stdout.contains("opencode"));
}

#[test]
fn cli_audit_supports_terminal_json_sarif_and_markdown_on_golden_fixtures() {
    let busted = fixture_path("busted_mcp_session.jsonl");

    // Terminal
    let term = cli_bin()
        .args(["audit", busted.to_str().unwrap(), "--format", "terminal"])
        .output()
        .expect("audit terminal");
    assert!(term.status.success());
    let term_out = String::from_utf8_lossy(&term.stdout);
    assert!(term_out.contains("PS001"));
    assert!(term_out.contains("PS002"));
    assert!(term_out.contains("PS005"));

    // JSON
    let json_res = cli_bin()
        .args(["audit", busted.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("audit json");
    assert!(json_res.status.success());
    let parsed: Value = serde_json::from_slice(&json_res.stdout).expect("valid json");
    assert_eq!(parsed["total_turns"], 6);

    // SARIF
    let sarif_res = cli_bin()
        .args(["audit", busted.to_str().unwrap(), "--format", "sarif"])
        .output()
        .expect("audit sarif");
    assert!(sarif_res.status.success());
    let sarif: Value = serde_json::from_slice(&sarif_res.stdout).expect("valid sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"][0]["results"].as_array().unwrap().len() >= 3);

    // Markdown
    let md_res = cli_bin()
        .args(["audit", busted.to_str().unwrap(), "--format", "markdown"])
        .output()
        .expect("audit markdown");
    assert!(md_res.status.success());
    let md = String::from_utf8_lossy(&md_res.stdout);
    assert!(md.contains("| Rule | Severity |"));
}

#[test]
fn cli_gate_exits_0_on_healthy_anthropic_fixture() {
    let healthy = fixture_path("healthy_anthropic.jsonl");
    let out = cli_bin()
        .args([
            "gate",
            healthy.to_str().unwrap(),
            "--min-hit-rate",
            "0.90",
            "--fail-on",
            "PS001,PS002,PS005",
            "--format",
            "json",
        ])
        .output()
        .expect("gate healthy");
    assert_eq!(
        out.status.code(),
        Some(0),
        "healthy fixture must pass gate; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("gate json");
    assert_eq!(val["gate_passed"], true);
}

#[test]
fn cli_gate_exits_1_on_busted_mcp_session_for_hit_rate_and_rules() {
    let busted = fixture_path("busted_mcp_session.jsonl");
    let out = cli_bin()
        .args([
            "gate",
            busted.to_str().unwrap(),
            "--min-hit-rate",
            "0.80",
            "--fail-on",
            "PS001,PS002",
            "--format",
            "json",
        ])
        .output()
        .expect("gate busted");
    assert_eq!(
        out.status.code(),
        Some(1),
        "busted fixture must fail gate with exit code 1"
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("gate json");
    assert_eq!(val["gate_passed"], false);
    assert!(val["gate_reasons"].as_array().unwrap().len() >= 2);
}

#[test]
fn cli_gate_exits_1_when_max_wasted_usd_exceeded() {
    let busted = fixture_path("busted_mcp_session.jsonl");
    let out = cli_bin()
        .args([
            "gate",
            busted.to_str().unwrap(),
            "--min-hit-rate",
            "0.0",
            "--max-wasted-usd",
            "0.001",
        ])
        .output()
        .expect("gate max-wasted-usd");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn cli_gate_exits_2_on_missing_path_or_invalid_threshold() {
    let missing = cli_bin()
        .args(["gate", "does-not-exist-trace-999.jsonl"])
        .output()
        .expect("gate missing");
    assert_eq!(missing.status.code(), Some(2));

    let healthy = fixture_path("healthy_anthropic.jsonl");
    let bad_threshold = cli_bin()
        .args(["gate", healthy.to_str().unwrap(), "--min-hit-rate", "1.5"])
        .output()
        .expect("gate bad threshold");
    assert_eq!(bad_threshold.status.code(), Some(2));
}

#[test]
fn cli_report_generates_standalone_html_flamegraph_file() {
    let busted = fixture_path("busted_mcp_session.jsonl");
    let out_html = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli-report-{}.html", std::process::id()));
    let _ = fs::remove_file(&out_html);

    let out = cli_bin()
        .args([
            "report",
            busted.to_str().unwrap(),
            "--out",
            out_html.to_str().unwrap(),
        ])
        .output()
        .expect("cli report");
    assert!(
        out.status.success(),
        "report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let html = fs::read_to_string(&out_html).expect("read html");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Prefix Stability Flamegraph"));
    assert!(html.contains("PS001"));
    assert!(html.contains("PS002"));
    assert!(html.contains("PS005"));
    assert!(!html.contains("<script src="));

    let _ = fs::remove_file(&out_html);
}

// ============================================================================
// Compound Hardening Regression Tests (C6, C7, H3, H13, M1, M6, L3)
// ============================================================================

#[test]
fn regression_c6_c7_m6_cli_gate_passes_on_claude_code_and_codex_with_zero_findings() {
    let cc = fixture_path("claude_code_sample.jsonl");
    let cc_audit = cli_bin()
        .args(["audit", cc.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("audit claude code");
    assert!(cc_audit.status.success());
    let cc_json: Value = serde_json::from_slice(&cc_audit.stdout).expect("cc json");
    assert_eq!(
        cc_json["findings_by_code"].as_object().unwrap().len(),
        0,
        "claude_code_sample.jsonl must have 0 findings: {cc_json}"
    );

    let cc_gate = cli_bin()
        .args(["gate", cc.to_str().unwrap(), "--min-hit-rate", "0.80"])
        .output()
        .expect("gate claude code");
    assert_eq!(
        cc_gate.status.code(),
        Some(0),
        "claude_code_sample.jsonl must pass gate --min-hit-rate 0.80: {}",
        String::from_utf8_lossy(&cc_gate.stdout)
    );

    let codex = fixture_path("codex_sample.jsonl");
    let codex_audit = cli_bin()
        .args(["audit", codex.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("audit codex");
    assert!(codex_audit.status.success());
    let codex_json: Value = serde_json::from_slice(&codex_audit.stdout).expect("codex json");
    assert_eq!(
        codex_json["findings_by_code"].as_object().unwrap().len(),
        0,
        "codex_sample.jsonl must have 0 findings: {codex_json}"
    );

    let codex_gate = cli_bin()
        .args(["gate", codex.to_str().unwrap(), "--min-hit-rate", "0.80"])
        .output()
        .expect("gate codex");
    assert_eq!(
        codex_gate.status.code(),
        Some(0),
        "codex_sample.jsonl must pass gate --min-hit-rate 0.80: {}",
        String::from_utf8_lossy(&codex_gate.stdout)
    );
}

#[test]
fn regression_h13_cli_gate_rejects_nan_negative_and_unknown_fail_on() {
    let busted = fixture_path("busted_mcp_session.jsonl");
    let busted_str = busted.to_str().unwrap();

    for args in [
        vec!["gate", busted_str, "--max-wasted-usd", "NaN"],
        vec!["gate", busted_str, "--max-wasted-usd", "-0.5"],
        vec!["gate", busted_str, "--min-hit-rate", "NaN"],
        vec!["gate", busted_str, "--fail-on", "PS999"],
        vec!["gate", busted_str, "--fail-on", "PS001,UNKNOWN_RULE"],
    ] {
        let out = cli_bin().args(&args).output().expect("run gate validation");
        assert_eq!(
            out.status.code(),
            Some(2),
            "args {:?} must fail with exit code 2, got {:?}; stderr={}",
            args,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn regression_m1_cli_proxy_rejects_non_loopback_without_flag() {
    let out = cli_bin()
        .args(["proxy", "--host", "0.0.0.0", "--port", "0"])
        .output()
        .expect("run proxy 0.0.0.0");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--allow-non-loopback"),
        "expected actionable --allow-non-loopback guidance, got: {stderr}"
    );
}

#[test]
fn regression_h3_cli_report_normalizes_absolute_path() {
    let abs_busted = fs::canonicalize(fixture_path("busted_mcp_session.jsonl")).expect("canon");
    let out_html = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli-report-h3-{}.html", std::process::id()));
    let _ = fs::remove_file(&out_html);

    let out = cli_bin()
        .args([
            "report",
            abs_busted.to_str().unwrap(),
            "--out",
            out_html.to_str().unwrap(),
        ])
        .output()
        .expect("cli report h3");
    assert!(out.status.success());

    let html = fs::read_to_string(&out_html).expect("read html");
    assert!(!html.contains(r"D:\"));
    assert!(!html.contains(r"C:\"));
    assert!(!html.contains("D:/"));
    assert!(html.contains("prefixscope: Prefix Stability Flamegraph"));
    let _ = fs::remove_file(&out_html);
}

#[test]
fn regression_l3_cli_kv_block_size_flag_supported_and_validated() {
    let codex = fixture_path("codex_sample.jsonl");
    let ok = cli_bin()
        .args([
            "audit",
            codex.to_str().unwrap(),
            "--provider",
            "vllm",
            "--kv-block-size",
            "64",
            "--format",
            "json",
        ])
        .output()
        .expect("audit kv-block-size");
    assert!(ok.status.success());

    let bad = cli_bin()
        .args(["audit", codex.to_str().unwrap(), "--kv-block-size", "0"])
        .output()
        .expect("audit kv-block-size 0");
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn regression_l1_cli_accepts_sglang_provider_alias_and_double_dash_paths() {
    let codex = fixture_path("codex_sample.jsonl");
    let ok_audit = cli_bin()
        .args([
            "audit",
            "--provider",
            "sglang",
            "--kv-block-size",
            "64",
            "--format",
            "json",
            "--",
            codex.to_str().unwrap(),
        ])
        .output()
        .expect("audit --provider sglang");
    assert!(
        ok_audit.status.success(),
        "expected --provider sglang to succeed; stderr={}",
        String::from_utf8_lossy(&ok_audit.stderr)
    );
    let val: Value = serde_json::from_slice(&ok_audit.stdout).expect("valid sglang json");
    assert_eq!(val["provider"], "vllm");

    let ok_gate = cli_bin()
        .args([
            "gate",
            "--provider",
            "sglang",
            "--min-hit-rate",
            "0.80",
            "--format",
            "json",
            "--",
            codex.to_str().unwrap(),
        ])
        .output()
        .expect("gate --provider sglang");
    assert_eq!(
        ok_gate.status.code(),
        Some(0),
        "expected gate --provider sglang to pass; stderr={}",
        String::from_utf8_lossy(&ok_gate.stderr)
    );
}
