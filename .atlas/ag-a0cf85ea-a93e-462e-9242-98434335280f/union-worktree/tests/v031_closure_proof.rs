use rusteron::field::{FailingInvariant, TensionSnapshot};
use rusteron::oracle::{AgyPatchOracle, build_patch_projection, build_projection};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;
use tempfile::TempDir;

fn rusteron_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rusteron")
}

fn run_rusteron(ws: &Path, cache_home: &Path, args: &[&str]) -> Output {
    Command::new(rusteron_bin())
        .args(args)
        .current_dir(ws)
        .env("XDG_CACHE_HOME", cache_home)
        .output()
        .expect("failed to execute rusteron binary")
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, content).unwrap();
}

#[cfg(unix)]
#[test]
fn proof_existing_symlink_cannot_be_written_through_by_patch() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let cache = tmp.path().join("cache");
    let outside = tmp.path().join("outside_secret.txt");
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::write(&outside, "UNTOUCHED\n").unwrap();

    // Existing symlink inside workspace pointing outside W
    std::os::unix::fs::symlink(&outside, ws.join("docs/ext.txt")).unwrap();
    write_file(&ws, "value.txt", "BROKEN\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
mode = "patch"
command = "cat >/dev/null; printf '%s' '{\"ops\":[{\"op\":\"write\",\"path\":\"value.txt\",\"content\":\"OK\\n\"},{\"op\":\"write\",\"path\":\"docs/ext.txt\",\"content\":\"PWNED\\n\"}]}'"
timeout_secs = 15

[field]
max_steps = 1
parallel = 1
collapse = "auto"

[[invariant]]
name = "check-ok"
kind = "command"
run = "grep -qx OK value.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(out.status.code(), Some(1), "symlink write-through must be rejected");
    assert_eq!(fs::read_to_string(&outside).unwrap(), "UNTOUCHED\n");
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "BROKEN\n");
}

#[cfg(target_os = "linux")]
#[test]
fn proof_status_honors_tension_offline_isolation() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&cache).unwrap();

    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[tension]
offline = true
sandbox = false

[[invariant]]
name = "status-offline-check"
kind = "command"
run = "case \"$TMPDIR\" in */.rusteron-tmp) ;; *) exit 1 ;; esac; test ! -e /proc/net/route || [ \"$(wc -l < /proc/net/route)\" -le 1 ]"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["status"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "rusteron status ignored [tension] offline: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn proof_agy_patch_prompt_stays_strictly_below_linux_max_arg_strlen() {
    let dir = TempDir::new().unwrap();
    let mut files = Vec::new();
    // Create 200 KiB of tracked text files (well over Linux MAX_ARG_STRLEN = 128 KiB)
    for i in 0..20 {
        let rel = PathBuf::from(format!("mod_{i}.rs"));
        fs::write(dir.path().join(&rel), "a".repeat(10_240)).unwrap();
        files.push(rel);
    }

    let snap = TensionSnapshot {
        energy: 10,
        failing: vec![FailingInvariant {
            name: "check".into(),
            run: "cargo check".into(),
            weight: 10,
            exit_code: Some(1),
            stdout_tail: "x".repeat(4096),
            stderr_tail: "y".repeat(4096),
        }],
    };

    let proj = build_patch_projection(dir.path(), &files, &["fix".into()], &snap);
    let agy = AgyPatchOracle {
        binary: "agy".into(),
        args: vec![],
        timeout: Duration::from_secs(30),
    };
    let prompt = agy.render_patch_prompt(&proj).unwrap();
    // Linux MAX_ARG_STRLEN is 131072 bytes (128 KiB); keep generous headroom (< 96 KiB).
    assert!(
        prompt.len() < 96 * 1024,
        "prompt length {} exceeds safe <96 KiB argv budget",
        prompt.len()
    );
}

#[test]
fn proof_redaction_scrubs_json_pem_and_stderr_tails() {
    let dir = TempDir::new().unwrap();
    let cfg_path = PathBuf::from("settings.json");
    fs::write(
        dir.path().join(&cfg_path),
        r#"{
  "api_key": "super_secret_json_val",
  "cert": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj\n-----END PRIVATE KEY-----"
}"#,
    )
    .unwrap();

    let snap = TensionSnapshot {
        energy: 10,
        failing: vec![FailingInvariant {
            name: "leak".into(),
            run: "false".into(),
            weight: 10,
            exit_code: Some(1),
            stdout_tail: String::new(),
            stderr_tail: "leaked API_KEY=LEAKED_FROM_STDERR_999\n".into(),
        }],
    };

    let base_proj = build_projection(std::slice::from_ref(&cfg_path), &[], &snap);
    assert!(
        !base_proj.failing_invariants[0]
            .stderr_tail
            .contains("LEAKED_FROM_STDERR_999"),
        "stderr_tail secret was not redacted: {}",
        base_proj.failing_invariants[0].stderr_tail
    );

    let patch_proj = build_patch_projection(dir.path(), &[cfg_path], &[], &snap);
    let content = &patch_proj.file_snapshots[0].content;
    assert!(!content.contains("super_secret_json_val"), "JSON secret leaked: {content}");
    assert!(!content.contains("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"), "PEM key leaked: {content}");
}
