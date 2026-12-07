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
fn proof_pareto_blocks_weight_swap_regression() {
    let (_tmp, ws, cache) = setup_workspace();
    // Initially: security-test (weight=5) PASSES, ui-lint (weight=10) FAILS -> T_0 = 10.
    // Oracle fixes ui-lint (PASS) but breaks security-test (FAIL) -> T' = 5 < 10.
    // Under Pareto non-regression (Passed(W) ⊆ Passed(W')), this MUST be rejected!
    write_file(&ws, "sec.txt", "SECURE\n");
    write_file(&ws, "ui.txt", "UGLY\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'CLEAN\n' > ui.txt; printf 'INSECURE\n' > sec.txt"
timeout_secs = 15

[field]
max_steps = 2
parallel = 1
collapse = "auto"
tunneling = true

[[invariant]]
name = "security-test"
kind = "command"
run = "grep -qx SECURE sec.txt"
weight = 5

[[invariant]]
name = "ui-lint"
kind = "command"
run = "grep -qx CLEAN ui.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(ws.join("sec.txt")).unwrap(),
        "SECURE\n",
        "regression must NEVER collapse into live workspace!"
    );
    assert_eq!(fs::read_to_string(ws.join("ui.txt")).unwrap(), "UGLY\n");
}

#[test]
fn proof_pareto_allows_strict_partial_improvement_without_regression() {
    let (_tmp, ws, cache) = setup_workspace();
    // Initially: sec (w=5) PASS, a (w=10) FAIL, b (w=5) FAIL -> T_0 = 15.
    // Oracle fixes `a` while keeping `sec` PASS -> T' = 5 < 15, zero regressions!
    write_file(&ws, "sec.txt", "SECURE\n");
    write_file(&ws, "a.txt", "BAD\n");
    write_file(&ws, "b.txt", "BAD\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'GOOD\n' > a.txt"
timeout_secs = 15

[field]
max_steps = 1
parallel = 1
collapse = "auto"

[[invariant]]
name = "security-test"
kind = "command"
run = "grep -qx SECURE sec.txt"
weight = 5

[[invariant]]
name = "check-a"
kind = "command"
run = "grep -qx GOOD a.txt"
weight = 10

[[invariant]]
name = "check-b"
kind = "command"
run = "grep -qx GOOD b.txt"
weight = 5
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    // Still T=5 (>0) so exit code is 1, but partial collapse applied cleanly with zero regressions!
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read_to_string(ws.join("sec.txt")).unwrap(), "SECURE\n");
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "GOOD\n");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "BAD\n");
}

#[test]
fn proof_pareto_blocks_weight_swap_with_tunneling_disabled() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "sec.txt", "SECURE\n");
    write_file(&ws, "ui.txt", "UGLY\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'CLEAN\n' > ui.txt; printf 'INSECURE\n' > sec.txt"
timeout_secs = 15

[field]
max_steps = 1
parallel = 1
collapse = "auto"
tunneling = false

[[invariant]]
name = "security-test"
kind = "command"
run = "grep -qx SECURE sec.txt"
weight = 5

[[invariant]]
name = "ui-lint"
kind = "command"
run = "grep -qx CLEAN ui.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read_to_string(ws.join("sec.txt")).unwrap(), "SECURE\n");
    assert_eq!(fs::read_to_string(ws.join("ui.txt")).unwrap(), "UGLY\n");
}

#[test]
fn proof_config_rejects_duplicate_invariant_names_and_zero_weight() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "true"

[[invariant]]
name = "dup"
run = "true"
weight = 5

[[invariant]]
name = "dup"
run = "false"
weight = 10
"#,
    );
    let out = run_rusteron(&ws, &cache, &["status"]);
    assert_eq!(out.status.code(), Some(2));

    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "true"

[[invariant]]
name = "zero-w"
run = "false"
weight = 0
"#,
    );
    let out2 = run_rusteron(&ws, &cache, &["status"]);
    assert_eq!(out2.status.code(), Some(2));
}

#[cfg(target_os = "linux")]
#[test]
fn proof_sandbox_exec_does_not_parse_hyphen_invariant_as_clap_flag() {
    let (_tmp, ws, cache) = setup_workspace();
    // An invariant command literally "--help" must fail in `sh -c --help`, NOT print clap help with exit 0!
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "true"

[tension]
offline = true
sandbox = true

[[invariant]]
name = "hyphen-cmd"
run = "--help"
weight = 10
"#,
    );
    let out = run_rusteron(&ws, &cache, &["status"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "hyphen command `--help` must NOT spoof exit 0 via clap!"
    );
}
