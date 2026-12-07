use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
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

fn setup_workspace() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&cache).unwrap();
    (tmp, ws, cache)
}

#[test]
fn proof_quantum_tunneling_crosses_energy_barrier_to_zero() {
    let (_tmp, ws, cache) = setup_workspace();
    // State "A": inv1 passes, inv2 fails -> T = 10
    // Step 1 transitions "A" -> "B": BOTH inv1 and inv2 fail -> T = 20 (energy barrier!)
    // Step 2 transitions "B" -> "C": BOTH inv1 and inv2 pass -> T = 0 (equilibrium!)
    write_file(&ws, "state.txt", "A\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "if grep -qx A state.txt; then printf 'B\n' > state.txt; elif grep -qx B state.txt; then printf 'C\n' > state.txt; fi"
timeout_secs = 15

[field]
max_steps = 3
parallel = 1
collapse = "auto"
tunneling = true

[[invariant]]
name = "not-mid-refactor"
kind = "command"
run = "! grep -qx B state.txt"
weight = 10

[[invariant]]
name = "reached-goal"
kind = "command"
run = "grep -qx C state.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "tunneling failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "C\n");
}

#[test]
fn proof_quantum_tunneling_never_collapses_if_barrier_not_cleared() {
    let (_tmp, ws, cache) = setup_workspace();
    // State "A" (T=10) -> "B" (T=20) -> stuck at "B" (T=20) -> must NOT collapse!
    write_file(&ws, "state.txt", "A\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'B\n' > state.txt"
timeout_secs = 15

[field]
max_steps = 2
parallel = 1
collapse = "auto"
tunneling = true

[[invariant]]
name = "not-mid-refactor"
kind = "command"
run = "! grep -qx B state.txt"
weight = 10

[[invariant]]
name = "reached-goal"
kind = "command"
run = "grep -qx C state.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "A\n");
}

#[test]
fn proof_pure_patch_oracle_has_zero_disk_access_and_collapses_only_patch() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "BROKEN\n");
    // Oracle runs in an EMPTY directory (must see 0 files via `ls -A`) and emits a JSON patch on stdout.
    // Meanwhile, the invariant intentionally writes `rogue_from_test.txt` during Tension evaluation;
    // because Collapse applies ONLY the Oracle's Patch, `rogue_from_test.txt` must NEVER enter W!
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
mode = "patch"
command = "if [ -n \"$(ls -A)\" ]; then exit 99; fi; cat >/dev/null; printf '%s' '{\"ops\":[{\"op\":\"write\",\"path\":\"value.txt\",\"content\":\"OK\\n\"}]}'"
timeout_secs = 15

[field]
max_steps = 2
parallel = 1
collapse = "auto"

[[invariant]]
name = "check-ok-with-side-effect"
kind = "command"
run = "printf 'LEAKED' > rogue_from_test.txt; grep -qx OK value.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "patch oracle failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "OK\n");
    assert!(
        !ws.join("rogue_from_test.txt").exists(),
        "Tension side-effect file must NEVER collapse into W!"
    );
}

#[test]
fn proof_secret_redaction_strips_secrets_from_projection() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "BROKEN\n");
    write_file(&ws, "config.txt", "API_KEY=sk-proj-SUPERSECRET1234567890ABCDEF\n");
    // Patch oracle fails with exit 77 if the raw secret string ever appears in stdin Projection!
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
mode = "patch"
command = "if grep -q 'SUPERSECRET1234567890ABCDEF'; then exit 77; fi; printf '%s' '{\"ops\":[{\"op\":\"write\",\"path\":\"value.txt\",\"content\":\"OK\\n\"}]}'"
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
    assert_eq!(
        out.status.code(),
        Some(0),
        "secret redaction failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "OK\n");
}
