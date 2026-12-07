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

fn count_dirs_in(path: &Path) -> usize {
    if !path.exists() {
        return 0;
    }
    fs::read_dir(path)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .count()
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
fn proof_converges_broken_workspace_to_equilibrium() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "BROKEN\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'OK\n' > value.txt"
timeout_secs = 15

[field]
max_steps = 3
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
        "relax failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "OK\n");

    let status = run_rusteron(&ws, &cache, &["status"]);
    assert_eq!(status.status.code(), Some(0));

    let runs_dir = cache.join("rusteron").join("runs");
    assert_eq!(
        count_dirs_in(&runs_dir),
        0,
        "superposition directories must be cleaned up after relax"
    );
}

#[test]
fn proof_rejects_reward_hacking_of_rusteron_toml() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "BROKEN\n");
    let toml_content = r#"
[oracle]
kind = "cmd"
command = "sed -i 's/grep -qx OK value.txt/true/' rusteron.toml"
timeout_secs = 15

[field]
max_steps = 2
parallel = 1
collapse = "auto"

[[invariant]]
name = "check-ok"
kind = "command"
run = "grep -qx OK value.txt"
weight = 10
"#;
    write_file(&ws, "rusteron.toml", toml_content);

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "reward-hacking branch must be rejected"
    );
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "BROKEN\n");
    assert_eq!(
        fs::read_to_string(ws.join("rusteron.toml")).unwrap(),
        toml_content
    );
}

#[test]
fn proof_crashing_oracle_leaves_world_untouched() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "ORIGINAL\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'GARBAGE\n' > value.txt; exit 42"
timeout_secs = 15

[field]
max_steps = 2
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
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        fs::read_to_string(ws.join("value.txt")).unwrap(),
        "ORIGINAL\n"
    );
}

#[test]
fn proof_intent_on_equilibrium_forbids_auto_collapse() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "OK\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'OK\n# comment\n' > value.txt"
timeout_secs = 15

[field]
max_steps = 2
parallel = 1
collapse = "ask"

[[invariant]]
name = "check-ok"
kind = "command"
run = "grep -q '^OK$' value.txt"
weight = 10
"#,
    );

    // Auto collapse MUST be refused (exit 2) when T_0 == 0 (no strict Lyapunov decrease)
    let auto_out = run_rusteron(
        &ws,
        &cache,
        &["relax", "--intent", "add comment", "--collapse", "auto"],
    );
    assert_eq!(auto_out.status.code(), Some(2));
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "OK\n");

    // Dry-run (--collapse never) succeeds (exit 0), prints diff, does not mutate W
    let dry_out = run_rusteron(
        &ws,
        &cache,
        &["relax", "--intent", "add comment", "--collapse", "never"],
    );
    assert_eq!(
        dry_out.status.code(),
        Some(0),
        "dry-run failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(stdout.contains("+# comment"), "expected unified diff in stdout: {stdout}");
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "OK\n");
}

#[test]
fn proof_dry_run_chains_multi_step_without_mutating_world() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "step.txt", "0\n");
    // Step 1: 0 -> 1 (fixes inv1, T: 20 -> 10); Step 2: 1 -> 2 (fixes inv2, T: 10 -> 0)
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "if grep -qx 0 step.txt; then printf '1\n' > step.txt; elif grep -qx 1 step.txt; then printf '2\n' > step.txt; fi"
timeout_secs = 15

[field]
max_steps = 3
parallel = 1
collapse = "never"

[[invariant]]
name = "not-zero"
kind = "command"
run = "! grep -qx 0 step.txt"
weight = 10

[[invariant]]
name = "is-two"
kind = "command"
run = "grep -qx 2 step.txt"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "never"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "chained dry-run failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("20 -> 0"), "expected 20 -> 0 summary, got: {stdout}");
    assert_eq!(fs::read_to_string(ws.join("step.txt")).unwrap(), "0\n");
}

#[test]
fn proof_crashing_oracle_never_collapses_even_if_it_fixed_file() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "BROKEN\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'OK\n' > value.txt; exit 1"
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
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "BROKEN\n");
}

#[test]
fn proof_rejects_symlink_exfiltration_from_oracle() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "value.txt", "BROKEN\n");
    write_file(
        &ws,
        "rusteron.toml",
        r#"
[oracle]
kind = "cmd"
command = "printf 'OK\n' > value.txt; ln -s /etc/hostname stolen.txt"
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
    assert_eq!(out.status.code(), Some(1));
    assert!(!ws.join("stolen.txt").exists());
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "BROKEN\n");
}
