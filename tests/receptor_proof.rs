use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn rusteron_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rusteron")
}

fn run_hook_stop(payload: &str) -> (Option<i32>, Value) {
    let mut child = Command::new(rusteron_bin())
        .arg("hook-stop")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rusteron hook-stop");

    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();

    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "hook-stop did not emit valid JSON: {e}; stdout={stdout:?}, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), parsed)
}

fn write_config(dir: &Path, check_cmd: &str) {
    fs::write(
        dir.join("rusteron.toml"),
        format!(
            r#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 10

[field]
max_steps = 1
parallel = 1
collapse = "ask"

[[invariant]]
name = "truth-check"
kind = "command"
run = "{check_cmd}"
weight = 10
"#
        ),
    )
    .unwrap();
}

#[test]
fn receptor_is_silent_when_no_rusteron_toml_exists() {
    let dir = TempDir::new().unwrap();
    let payload = serde_json::json!({
        "cwd": dir.path(),
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": false,
        "fullyIdle": true
    })
    .to_string();

    let (code, val) = run_hook_stop(&payload);
    assert_eq!(code, Some(0));
    assert_eq!(val, serde_json::json!({}));
}

#[test]
fn receptor_is_silent_at_equilibrium() {
    let dir = TempDir::new().unwrap();
    write_config(dir.path(), "true");
    let payload = serde_json::json!({
        "cwd": dir.path(),
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": false,
        "fullyIdle": true
    })
    .to_string();

    let (code, val) = run_hook_stop(&payload);
    assert_eq!(code, Some(0));
    assert_eq!(val, serde_json::json!({}));
}

#[test]
fn receptor_activates_gravity_when_tension_is_positive() {
    let dir = TempDir::new().unwrap();
    write_config(dir.path(), "echo broken >&2; exit 1");
    let payload = serde_json::json!({
        "cwd": dir.path(),
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": false,
        "fullyIdle": true
    })
    .to_string();

    let (code, val) = run_hook_stop(&payload);
    assert_eq!(code, Some(0));
    assert_eq!(val["decision"], "continue");
    let reason = val["reason"].as_str().unwrap_or("");
    assert!(reason.contains("T=10"), "expected T=10 in reason: {reason}");
    assert!(
        reason.contains("truth-check"),
        "expected invariant name in reason: {reason}"
    );
}

#[test]
fn receptor_respects_continuation_active_and_user_cancel() {
    let dir = TempDir::new().unwrap();
    write_config(dir.path(), "exit 1");

    for payload in [
        serde_json::json!({
            "cwd": dir.path(),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": true,
            "fullyIdle": true
        }),
        serde_json::json!({
            "cwd": dir.path(),
            "terminationReason": "USER_CANCELED",
            "continuationActive": false,
            "fullyIdle": true
        }),
    ] {
        let (code, val) = run_hook_stop(&payload.to_string());
        assert_eq!(code, Some(0));
        assert_eq!(val, serde_json::json!({}));
    }
}
