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
fn proof_tension_offline_isolates_network_and_tmpdir() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "ok.txt", "OK\n");
    // In an isolated network namespace (`unshare -rn`), only `lo` exists (down, no default route),
    // and TMPDIR must be redirected inside the superposition (`/.rusteron-tmp`).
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

[field]
max_steps = 1
parallel = 1
collapse = "never"

[[invariant]]
name = "verify-offline-and-tmpdir"
kind = "command"
run = "case \"$TMPDIR\" in */.rusteron-tmp) ;; *) echo \"bad TMPDIR=$TMPDIR\" >&2; exit 1 ;; esac; test ! -e /proc/net/route || [ \"$(wc -l < /proc/net/route)\" -le 1 ]"
weight = 10
"#,
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "never"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "offline isolation failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn proof_tension_landlock_blocks_writes_outside_superposition() {
    let (_tmp, ws, cache) = setup_workspace();
    let outside_dir = TempDir::new().unwrap();
    let escape_target = outside_dir.path().join("escaped.txt");

    write_file(&ws, "value.txt", "BROKEN\n");
    // The invariant tries to write outside W' (into `escape_target`).
    // Under Landlock (`sandbox = true`), that write MUST fail with Permission Denied,
    // while writing inside W' (`./local_ok.txt`) MUST succeed!
    write_file(
        &ws,
        "rusteron.toml",
        &format!(
            r#"
[oracle]
kind = "cmd"
mode = "patch"
command = "cat >/dev/null; printf '%s' '{{\"ops\":[{{\"op\":\"write\",\"path\":\"value.txt\",\"content\":\"OK\\n\"}}]}}'"
timeout_secs = 15

[tension]
offline = true
sandbox = true

[field]
max_steps = 1
parallel = 1
collapse = "auto"

[[invariant]]
name = "verify-landlock-write-boundary"
kind = "command"
run = "touch local_ok.txt && ! touch '{}'; grep -qx OK value.txt"
weight = 10
"#,
            escape_target.display()
        ),
    );

    let out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "landlock write-gate failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !escape_target.exists(),
        "Landlock MUST block writes outside W'!"
    );
    assert_eq!(fs::read_to_string(ws.join("value.txt")).unwrap(), "OK\n");
}
