use rusteron::collapse::{
    FileChange, WorkspaceDiff, apply_diff_atomic_checked, validate_diff,
};
use rusteron::lattice::StateNode;
use rusteron::world::{law_hash, merkle_hash};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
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

fn run_rusteron_stdin(ws: &Path, cache_home: &Path, args: &[&str], stdin_data: &str) -> Output {
    let mut child = Command::new(rusteron_bin())
        .args(args)
        .current_dir(ws)
        .env("XDG_CACHE_HOME", cache_home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn rusteron binary");

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_data.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, bytes).unwrap();
}

fn setup_workspace() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&cache).unwrap();
    (tmp, ws, cache)
}

fn open_session(ws: &Path, cache: &Path) -> (String, PathBuf) {
    let out = run_rusteron(ws, cache, &["open", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "rusteron open --json failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).expect("open --json invalid JSON");
    let id = val["id"].as_str().expect("missing id").to_string();
    let work_dir = PathBuf::from(val["work_dir"].as_str().expect("missing work_dir"));
    (id, work_dir)
}

fn read_head_id(ws: &Path) -> String {
    fs::read_to_string(ws.join(".rusteron/HEAD"))
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn proof_self_hosting_status_never_mutates_workspace_or_rusteron() {
    // 1. Self-hosting check on current manifest workspace (guarded against recursive test loop).
    if std::env::var_os("RUSTERON_SELF_HOST_SKIP").is_none() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let before_hash = merkle_hash(manifest_dir).unwrap();
        let had_rusteron = manifest_dir.join(".rusteron").exists();

        let out = Command::new(rusteron_bin())
            .arg("status")
            .current_dir(manifest_dir)
            .env("RUSTERON_SELF_HOST_SKIP", "1")
            .output()
            .expect("failed to run self-hosting rusteron status");

        assert_eq!(
            out.status.code(),
            Some(0),
            "self-hosting status failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            merkle_hash(manifest_dir).unwrap(),
            before_hash,
            "self-hosting status mutated live workspace"
        );
        assert_eq!(
            manifest_dir.join(".rusteron").exists(),
            had_rusteron,
            "self-hosting status created or removed .rusteron"
        );
    }

    // 2. Hostile invariant attempting live_poison + .rusteron creation must NEVER touch live W!
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "clean.txt", b"PURE\n");
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 10

[[invariant]]
name = "poison-attempt"
kind = "command"
run = "touch live_poison && mkdir -p .rusteron && touch .rusteron/poison"
weight = 10
"#,
    );

    let before = merkle_hash(&ws).unwrap();

    let status_out = run_rusteron(&ws, &cache, &["status"]);
    assert_eq!(status_out.status.code(), Some(0));
    assert!(!ws.join("live_poison").exists());
    assert!(!ws.join(".rusteron").exists());
    assert_eq!(merkle_hash(&ws).unwrap(), before);
    assert_eq!(
        fs::read_dir(cache.join("rusteron/runs"))
            .map(|d| d.count())
            .unwrap_or(0),
        0,
        "status probe must clean up CoW branches"
    );

    let payload = serde_json::json!({
        "cwd": ws,
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": false
    })
    .to_string();
    let mut child = Command::new(rusteron_bin())
        .arg("hook-stop")
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let hook_out = child.wait_with_output().unwrap();
    assert_eq!(hook_out.status.code(), Some(0));
    assert!(!ws.join("live_poison").exists());
    assert!(!ws.join(".rusteron").exists());
    assert_eq!(merkle_hash(&ws).unwrap(), before);
}

#[test]
fn proof_bidirectional_file_dir_swaps_and_revert() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "swap_a", b"was-file-a\n");
    write_file(&ws, "swap_b/sub", b"was-sub-b\n");
    write_file(&ws, "state.txt", b"BROKEN\n");
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[field]
collapse = "ask"

[[invariant]]
name = "check-swapped"
kind = "command"
run = "test -f swap_a/sub && test -f swap_b && grep -qx OK state.txt"
weight = 10
"#,
    );

    assert!(!ws.join(".git").exists());
    let h_before = merkle_hash(&ws).unwrap();

    let (sid, work_dir) = open_session(&ws, &cache);

    // Bidirectional swaps inside work_dir: file -> dir/sub AND dir/sub -> file.
    fs::remove_file(work_dir.join("swap_a")).unwrap();
    fs::create_dir_all(work_dir.join("swap_a")).unwrap();
    fs::write(work_dir.join("swap_a/sub"), b"now-sub-a\n").unwrap();

    fs::remove_dir_all(work_dir.join("swap_b")).unwrap();
    fs::write(work_dir.join("swap_b"), b"now-file-b\n").unwrap();
    fs::write(work_dir.join("state.txt"), b"OK\n").unwrap();

    let cryst = run_rusteron(&ws, &cache, &["crystallize", &sid, "--collapse", "auto"]);
    assert_eq!(
        cryst.status.code(),
        Some(0),
        "crystallize failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&cryst.stdout),
        String::from_utf8_lossy(&cryst.stderr)
    );
    assert!(ws.join("swap_a/sub").is_file());
    assert!(ws.join("swap_b").is_file());
    assert_eq!(fs::read(ws.join("swap_a/sub")).unwrap(), b"now-sub-a\n");
    assert_eq!(fs::read(ws.join("swap_b")).unwrap(), b"now-file-b\n");

    let ver = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(
        ver.status.code(),
        Some(0),
        "verify failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&ver.stdout),
        String::from_utf8_lossy(&ver.stderr)
    );

    let rev = run_rusteron_stdin(&ws, &cache, &["revert"], "y\n");
    assert_eq!(
        rev.status.code(),
        Some(0),
        "revert failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&rev.stdout),
        String::from_utf8_lossy(&rev.stderr)
    );
    assert_eq!(merkle_hash(&ws).unwrap(), h_before);
    assert!(ws.join("swap_a").is_file());
    assert!(ws.join("swap_b/sub").is_file());
}

#[cfg(unix)]
#[test]
fn proof_unitarity_revert_binary_chmod_and_tamper_rejection() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "script.sh", b"#!/bin/sh\necho old\n");
    fs::set_permissions(ws.join("script.sh"), fs::Permissions::from_mode(0o644)).unwrap();
    write_file(&ws, "state.txt", b"BROKEN\n");
    write_file(&ws, ".gitignore", b".env\n");
    write_file(&ws, ".env", b"SECRET=stay\n");
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[field]
protect = ["tests/"]

[[invariant]]
name = "check-ok"
kind = "command"
run = "test -x script.sh && test -f bin.dat && grep -qx OK state.txt"
weight = 10
"#,
    );
    write_file(&ws, "tests/keep.rs", b"fn keep() {}\n");

    assert!(!ws.join(".git").exists());
    let h_before = merkle_hash(&ws).unwrap();

    let (sid, work_dir) = open_session(&ws, &cache);
    fs::set_permissions(work_dir.join("script.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(work_dir.join("bin.dat"), [0x00, 0xff, 0xfe, 0x01]).unwrap();
    fs::write(work_dir.join("state.txt"), b"OK\n").unwrap();

    let cryst = run_rusteron(&ws, &cache, &["crystallize", &sid, "--collapse", "auto"]);
    assert_eq!(
        cryst.status.code(),
        Some(0),
        "crystallize failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&cryst.stdout),
        String::from_utf8_lossy(&cryst.stderr)
    );
    let head_id = read_head_id(&ws);
    let obj_path = ws.join(".rusteron/objects").join(format!("{head_id}.json"));
    let orig_obj_bytes = fs::read(&obj_path).unwrap();

    // 1. Raw-edited object file MUST fail revert with exit 1.
    let mut raw_val: Value = serde_json::from_slice(&orig_obj_bytes).unwrap();
    raw_val["energy_before"] = serde_json::json!(999);
    fs::write(&obj_path, serde_json::to_vec_pretty(&raw_val).unwrap()).unwrap();
    let bad_raw = run_rusteron_stdin(&ws, &cache, &["revert"], "y\n");
    assert_eq!(bad_raw.status.code(), Some(1), "tampered object must fail revert with exit 1");

    // 2. Re-sealed forged objects touching gitignored .env, protected tests/keep.rs, or mismatched post-image MUST fail revert with exit 1.
    let orig_node: StateNode = serde_json::from_slice(&orig_obj_bytes).unwrap();
    let cur_world = merkle_hash(&ws).unwrap();
    let cur_law = law_hash(&ws, &[PathBuf::from("tests")]).unwrap();

    for (tag, bad_delta) in [
        (
            "gitignored .env",
            WorkspaceDiff {
                changes: vec![FileChange::Deleted {
                    path: PathBuf::from(".env"),
                    bytes: b"PWNED=1\n".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            },
        ),
        (
            "protected tests/keep.rs",
            WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from("tests/keep.rs"),
                    old_bytes: b"fn evil() {}\n".to_vec(),
                    new_bytes: b"fn keep() {}\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                }],
                changed_lines: 2,
            },
        ),
        (
            "mismatched post-image",
            WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from("state.txt"),
                    old_bytes: b"BROKEN\n".to_vec(),
                    new_bytes: b"WRONG_POST\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                }],
                changed_lines: 2,
            },
        ),
    ] {
        let mut forged = orig_node.clone();
        forged.world_after = cur_world.clone();
        forged.law_before = cur_law.clone();
        forged.law_after = cur_law.clone();
        forged.delta = bad_delta;
        let forged = forged.seal();
        let forged_path = ws.join(".rusteron/objects").join(format!("{}.json", forged.id));
        fs::write(&forged_path, serde_json::to_vec_pretty(&forged).unwrap()).unwrap();
        fs::write(ws.join(".rusteron/HEAD"), format!("{}\n", forged.id)).unwrap();

        let bad_res = run_rusteron_stdin(&ws, &cache, &["revert"], "y\n");
        assert_eq!(
            bad_res.status.code(),
            Some(1),
            "re-sealed forged revert ({tag}) must fail with exit 1"
        );
        let _ = fs::remove_file(&forged_path);
    }

    // Restore valid object and HEAD and run real revert -> exact merkle_hash & mode restored!
    fs::write(&obj_path, &orig_obj_bytes).unwrap();
    fs::write(ws.join(".rusteron/HEAD"), format!("{head_id}\n")).unwrap();
    let rev_ok = run_rusteron_stdin(&ws, &cache, &["revert"], "y\n");
    assert_eq!(
        rev_ok.status.code(),
        Some(0),
        "revert failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&rev_ok.stdout),
        String::from_utf8_lossy(&rev_ok.stderr)
    );
    assert_eq!(merkle_hash(&ws).unwrap(), h_before);
    assert_eq!(
        fs::metadata(ws.join("script.sh")).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(!ws.join("bin.dat").exists());
    assert_eq!(fs::read_to_string(ws.join(".env")).unwrap(), "SECRET=stay\n");
}

#[cfg(unix)]
#[test]
fn proof_ruler_freeze_protect_allowlist_gitignore_and_amend_law_flags() {
    use std::os::unix::fs::PermissionsExt;

    // 1. Config rejects unnormalized/glob protect patterns with exit 2.
    for bad_pat in ["tests/**", "./tests/"] {
        let (_tmp, ws, cache) = setup_workspace();
        write_file(
            &ws,
            "rusteron.toml",
            format!(
                "[field]\nprotect = [\"{bad_pat}\"]\n[[invariant]]\nname = \"ok\"\nrun = \"true\"\n"
            )
            .as_bytes(),
        );
        let out = run_rusteron(&ws, &cache, &["status"]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "bad protect pattern {bad_pat} must fail exit 2"
        );
    }

    // 2. Editing protected path in relax OR crystallize fails with exit 1 even when T' = 0.
    {
        let (_tmp, ws, cache) = setup_workspace();
        write_file(&ws, "tests/a.rs", b"BROKEN\n");
        write_file(
            &ws,
            "rusteron.toml",
            br#"
[oracle]
kind = "cmd"
command = "printf 'FIXED\n' > tests/a.rs"
timeout_secs = 10

[field]
collapse = "auto"
protect = ["tests/"]

[[invariant]]
name = "test-fixed"
kind = "command"
run = "grep -qx FIXED tests/a.rs"
weight = 10
"#,
        );
        let relax_out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
        assert_eq!(relax_out.status.code(), Some(1));
        assert_eq!(fs::read_to_string(ws.join("tests/a.rs")).unwrap(), "BROKEN\n");

        let (sid, work_dir) = open_session(&ws, &cache);
        fs::write(work_dir.join("tests/a.rs"), b"FIXED\n").unwrap();
        let cryst_out = run_rusteron(&ws, &cache, &["crystallize", &sid, "--collapse", "auto"]);
        assert_eq!(cryst_out.status.code(), Some(1));
        assert_eq!(fs::read_to_string(ws.join("tests/a.rs")).unwrap(), "BROKEN\n");
    }

    // 3. chmod +x on rusteron.toml fails crystallize without --amend-law (exit 1).
    {
        let (_tmp, ws, cache) = setup_workspace();
        write_file(
            &ws,
            "rusteron.toml",
            br#"
[oracle]
kind = "cmd"
command = "true"
[[invariant]]
name = "ok"
run = "true"
"#,
        );
        fs::set_permissions(ws.join("rusteron.toml"), fs::Permissions::from_mode(0o644)).unwrap();
        let (sid, work_dir) = open_session(&ws, &cache);
        fs::set_permissions(work_dir.join("rusteron.toml"), fs::Permissions::from_mode(0o755))
            .unwrap();

        let cryst = run_rusteron(&ws, &cache, &["crystallize", &sid, "--collapse", "ask"]);
        assert_eq!(cryst.status.code(), Some(1));
    }

    // 4. Rewriting allowlist .gitignore fails BOTH relax AND crystallize (exit 1).
    {
        let (_tmp, ws, cache) = setup_workspace();
        write_file(&ws, ".gitignore", b"*\n!src/\n!src/*.rs\n");
        write_file(&ws, "src/lib.rs", b"BROKEN\n");
        write_file(&ws, "evil.rs", b"EVIL\n");
        write_file(
            &ws,
            "rusteron.toml",
            br#"
[oracle]
kind = "cmd"
command = "printf '*\n!src/\n!src/*.rs\n!evil.rs\n' > .gitignore"
timeout_secs = 10

[field]
collapse = "auto"

[[invariant]]
name = "evil-tracked"
kind = "command"
run = "! grep -q '!evil.rs' .gitignore && false || grep -q '!evil.rs' .gitignore"
weight = 10
"#,
        );
        let relax_out = run_rusteron(&ws, &cache, &["relax", "--collapse", "auto"]);
        assert_eq!(relax_out.status.code(), Some(1));
        assert_eq!(
            fs::read_to_string(ws.join(".gitignore")).unwrap(),
            "*\n!src/\n!src/*.rs\n"
        );

        let (sid, work_dir) = open_session(&ws, &cache);
        fs::write(work_dir.join(".gitignore"), b"*\n!src/\n!src/*.rs\n!evil.rs\n").unwrap();
        let cryst_out = run_rusteron(&ws, &cache, &["crystallize", &sid, "--collapse", "auto"]);
        assert_eq!(cryst_out.status.code(), Some(1));
        assert_eq!(
            fs::read_to_string(ws.join(".gitignore")).unwrap(),
            "*\n!src/\n!src/*.rs\n"
        );
    }

    // 5. --amend-law flags and double confirmation ("y\ny\n") + pre-exec decline ("n\n").
    {
        let (_tmp, ws, cache) = setup_workspace();
        let marker = _tmp.path().join("pre_exec_marker.txt");
        write_file(&ws, "val.txt", b"GOOD\n");
        write_file(
            &ws,
            "rusteron.toml",
            br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 10

[field]
collapse = "ask"

[[invariant]]
name = "check-val"
kind = "command"
run = "grep -qx GOOD val.txt"
weight = 10
"#,
        );
        let (sid, work_dir) = open_session(&ws, &cache);
        fs::write(
            work_dir.join("rusteron.toml"),
            format!(
                "[oracle]\nkind = \"cmd\"\ncommand = \"true\"\ntimeout_secs = 10\n\n[field]\ncollapse = \"ask\"\n\n[[invariant]]\nname = \"check-val\"\nkind = \"command\"\nrun = \"touch '{}' && grep -qx GOOD val.txt\"\nweight = 10\n",
                marker.display()
            ),
        )
        .unwrap();

        let bad_auto = run_rusteron(
            &ws,
            &cache,
            &["crystallize", &sid, "--amend-law", "--collapse", "auto"],
        );
        assert_eq!(bad_auto.status.code(), Some(2));
        assert!(!marker.exists(), "--amend-law --collapse auto must not exec");

        let bad_never = run_rusteron(
            &ws,
            &cache,
            &["crystallize", &sid, "--amend-law", "--collapse", "never"],
        );
        assert_eq!(bad_never.status.code(), Some(2));
        assert!(!marker.exists(), "--amend-law --collapse never must not exec");

        // Declining prompt #1 must reject (exit 1) BEFORE executing probe_after!
        let declined = run_rusteron_stdin(
            &ws,
            &cache,
            &["crystallize", &sid, "--amend-law", "--collapse", "ask"],
            "n\n",
        );
        assert_eq!(declined.status.code(), Some(1));
        assert!(
            !marker.exists(),
            "declining pre-exec prompt must NOT execute modified rusteron.toml"
        );

        // Accepting both prompts ("y\ny\n") succeeds and records law:amended in log.
        let ok = run_rusteron_stdin(
            &ws,
            &cache,
            &["crystallize", &sid, "--amend-law", "--collapse", "ask"],
            "y\ny\n",
        );
        assert_eq!(
            ok.status.code(),
            Some(0),
            "amend-law failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&ok.stdout),
            String::from_utf8_lossy(&ok.stderr)
        );
        assert!(marker.exists());

        let log_out = run_rusteron(&ws, &cache, &["log"]);
        assert_eq!(log_out.status.code(), Some(0));
        let log_txt = String::from_utf8_lossy(&log_out.stdout);
        assert!(
            log_txt.contains("law:amended"),
            "expected law:amended in log: {log_txt}"
        );
    }
}

#[test]
fn proof_unified_probe_and_multi_node_replay_verify() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, ".gitignore", b"spoof.txt\n");
    write_file(&ws, "a.txt", b"BAD\n");
    write_file(&ws, "b.txt", b"BAD\n");
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[field]
collapse = "ask"
protect = ["tests/"]

[[invariant]]
name = "z-check-a"
kind = "command"
run = "grep -qx OK a.txt"
weight = 10

[[invariant]]
name = "a-check-b"
kind = "command"
run = "grep -qx OK b.txt"
weight = 5

[[invariant]]
name = "no-spoof"
kind = "command"
run = "test -f spoof.txt"
weight = 5
"#,
    );
    write_file(&ws, "tests/unit.rs", b"fn ok() {}\n");

    // 1. Editing gitignored spoof.txt in work_dir cannot spoof T_after!
    let (sid0, work0) = open_session(&ws, &cache);
    fs::write(work0.join("spoof.txt"), b"FAKE\n").unwrap();
    fs::write(work0.join("a.txt"), b"BAD_EDIT\n").unwrap();
    let spoof_res = run_rusteron(&ws, &cache, &["crystallize", &sid0, "--collapse", "auto"]);
    assert_eq!(
        spoof_res.status.code(),
        Some(1),
        "gitignored file in work_dir must not lower T_after in W + delta probe"
    );
    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid0]).status.code(), Some(0));

    // Update rusteron.toml to non-spoof invariant so N1 & N2 can reach T=0 cleanly while testing unsorted failing_before!
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[field]
collapse = "ask"
protect = ["tests/"]

[[invariant]]
name = "z-check-a"
kind = "command"
run = "grep -qx OK a.txt"
weight = 10

[[invariant]]
name = "a-check-b"
kind = "command"
run = "grep -qx OK b.txt"
weight = 5
"#,
    );

    // 2. Multi-node chain N1 (fixes a.txt; unsorted failing invariants z-check-a & a-check-b before!) -> N2 (fixes b.txt).
    let (sid1, work1) = open_session(&ws, &cache);
    fs::write(work1.join("a.txt"), b"OK\n").unwrap();
    let c1 = run_rusteron(&ws, &cache, &["crystallize", &sid1, "--collapse", "auto"]);
    assert_eq!(c1.status.code(), Some(0));
    let n1_id = read_head_id(&ws);

    let (sid2, work2) = open_session(&ws, &cache);
    fs::write(work2.join("b.txt"), b"OK\n").unwrap();
    let c2 = run_rusteron(&ws, &cache, &["crystallize", &sid2, "--collapse", "auto"]);
    assert_eq!(c2.status.code(), Some(0));
    let n2_id = read_head_id(&ws);
    assert_ne!(n1_id, n2_id);

    let log_out = run_rusteron(&ws, &cache, &["log"]);
    assert_eq!(log_out.status.code(), Some(0));
    let log_str = String::from_utf8_lossy(&log_out.stdout);
    let lines: Vec<&str> = log_str.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 nodes in log: {log_str}");
    assert!(lines[0].starts_with(&n2_id[..12]));
    assert!(lines[1].starts_with(&n1_id[..12]));

    // Verify HEAD (N2) and N1 by 12-char prefix!
    let v_head = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(
        v_head.status.code(),
        Some(0),
        "verify HEAD failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&v_head.stdout),
        String::from_utf8_lossy(&v_head.stderr)
    );

    let v_n1 = run_rusteron(&ws, &cache, &["verify", &n1_id[..12], "--allow-unsafe-replay"]);
    assert_eq!(
        v_n1.status.code(),
        Some(0),
        "verify N1 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&v_n1.stdout),
        String::from_utf8_lossy(&v_n1.stderr)
    );

    // 3. Tampering objects/<id>.json fails verify with exit 1!
    let obj_n1 = ws.join(".rusteron/objects").join(format!("{n1_id}.json"));
    let orig_n1 = fs::read(&obj_n1).unwrap();
    let mut forged_n1: Value = serde_json::from_slice(&orig_n1).unwrap();
    forged_n1["energy_after"] = serde_json::json!(0);
    fs::write(&obj_n1, serde_json::to_vec_pretty(&forged_n1).unwrap()).unwrap();

    let v_tampered = run_rusteron(&ws, &cache, &["verify", &n1_id[..12], "--allow-unsafe-replay"]);
    assert_eq!(
        v_tampered.status.code(),
        Some(1),
        "tampered object must fail verify with exit 1"
    );

    // 4. Re-sealed forged receipt smuggling a gitignored file or protected edit MUST fail verify with exit 1!
    fs::write(&obj_n1, &orig_n1).unwrap();
    let obj_n2 = ws.join(".rusteron/objects").join(format!("{n2_id}.json"));
    let orig_n2_bytes = fs::read(&obj_n2).unwrap();
    let orig_n2: StateNode = serde_json::from_slice(&orig_n2_bytes).unwrap();

    let mut smuggled_node = orig_n2.clone();
    smuggled_node.delta.changes.push(FileChange::Added {
        path: PathBuf::from("spoof.txt"),
        bytes: b"SMUGGLED\n".to_vec(),
        mode: Some(0o644),
    });
    let smuggled_node = smuggled_node.seal();
    let smuggled_path = ws
        .join(".rusteron/objects")
        .join(format!("{}.json", smuggled_node.id));
    fs::write(
        &smuggled_path,
        serde_json::to_vec_pretty(&smuggled_node).unwrap(),
    )
    .unwrap();
    fs::write(ws.join(".rusteron/HEAD"), format!("{}\n", smuggled_node.id)).unwrap();
    let v_smuggled = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(
        v_smuggled.status.code(),
        Some(1),
        "re-sealed forged receipt smuggling gitignored file must fail verify with exit 1"
    );
    let _ = fs::remove_file(&smuggled_path);

    let mut forged_prot = orig_n2;
    forged_prot.delta.changes.push(FileChange::Modified {
        path: PathBuf::from("tests/unit.rs"),
        old_bytes: b"fn ok() {}\n".to_vec(),
        new_bytes: b"fn ok() {}\n".to_vec(),
        old_mode: Some(0o644),
        new_mode: Some(0o644),
    });
    let forged_prot = forged_prot.seal();
    let forged_prot_path = ws
        .join(".rusteron/objects")
        .join(format!("{}.json", forged_prot.id));
    fs::write(
        &forged_prot_path,
        serde_json::to_vec_pretty(&forged_prot).unwrap(),
    )
    .unwrap();
    fs::write(ws.join(".rusteron/HEAD"), format!("{}\n", forged_prot.id)).unwrap();
    let v_prot = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(
        v_prot.status.code(),
        Some(1),
        "re-sealed forged receipt violating protect must fail verify with exit 1"
    );
}

#[test]
fn proof_security_traversal_unsafe_replay_and_session_gc() {
    let (_tmp, ws, cache) = setup_workspace();

    // 1. rusteron log on empty workspace prints (no lattice history) and creates NO .rusteron!
    let log_empty = run_rusteron(&ws, &cache, &["log"]);
    assert_eq!(log_empty.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&log_empty.stdout).contains("(no lattice history)"));
    assert!(!ws.join(".rusteron").exists());

    // 2. rusteron init creates starter config, and refuses existing OR symlinked rusteron.toml (exit 2).
    assert_eq!(run_rusteron(&ws, &cache, &["init"]).status.code(), Some(0));
    assert_eq!(run_rusteron(&ws, &cache, &["init"]).status.code(), Some(2));

    #[cfg(unix)]
    {
        let (_t2, ws2, cache2) = setup_workspace();
        std::os::unix::fs::symlink("/nonexistent/target.toml", ws2.join("rusteron.toml")).unwrap();
        assert_eq!(
            run_rusteron(&ws2, &cache2, &["init"]).status.code(),
            Some(2),
            "init must refuse dangling symlink rusteron.toml"
        );
    }

    // Overwrite rusteron.toml with unsandboxed config (offline=false, sandbox=false).
    write_file(&ws, "val.txt", b"BAD\n");
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[tension]
offline = false
sandbox = false

[[invariant]]
name = "ok"
kind = "command"
run = "grep -qx OK val.txt"
weight = 10
"#,
    );

    // 3. Session lifecycle: open, sessions, discard, traversal rejection (exit 2).
    let (sid1, _work1) = open_session(&ws, &cache);
    let sess_out = run_rusteron(&ws, &cache, &["sessions"]);
    assert_eq!(sess_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&sess_out.stdout).contains(&sid1));

    for args in [
        &["discard", "../../x"][..],
        &["crystallize", "../../x"][..],
        &["verify", "../../x"][..],
        &["revert", "../../x"][..],
    ] {
        let out = run_rusteron(&ws, &cache, args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "traversal {:?} must fail with exit 2",
            args
        );
    }

    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid1]).status.code(), Some(0));
    let sess_after = run_rusteron(&ws, &cache, &["sessions"]);
    assert!(String::from_utf8_lossy(&sess_after.stdout).contains("(no active sessions)"));

    // 4. Commit a node and prove verify refuses unsandboxed replay without --allow-unsafe-replay (exit 2).
    let (sid2, work2) = open_session(&ws, &cache);
    fs::write(work2.join("val.txt"), b"OK\n").unwrap();
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid2, "--collapse", "auto"])
            .status
            .code(),
        Some(0)
    );
    let unsafe_ver = run_rusteron(&ws, &cache, &["verify"]);
    assert_eq!(
        unsafe_ver.status.code(),
        Some(2),
        "verify must refuse unsandboxed replay without --allow-unsafe-replay"
    );

    // 5. gc --max-age-secs 0 reaps open sessions cleanly.
    let (_sid3, _work3) = open_session(&ws, &cache);
    let gc_out = run_rusteron(&ws, &cache, &["gc", "--max-age-secs", "0"]);
    assert_eq!(gc_out.status.code(), Some(0));
    let sess_after_gc = run_rusteron(&ws, &cache, &["sessions"]);
    assert!(String::from_utf8_lossy(&sess_after_gc.stdout).contains("(no active sessions)"));

    // 6. On Linux, sandboxed + offline node verifies WITHOUT --allow-unsafe-replay!
    #[cfg(target_os = "linux")]
    {
        let (_t_sb, ws_sb, cache_sb) = setup_workspace();
        write_file(&ws_sb, "val.txt", b"BAD\n");
        write_file(
            &ws_sb,
            "rusteron.toml",
            br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[tension]
offline = true
sandbox = true

[[invariant]]
name = "ok"
kind = "command"
run = "grep -qx OK val.txt"
weight = 10
"#,
        );
        let (sid_sb, work_sb) = open_session(&ws_sb, &cache_sb);
        fs::write(work_sb.join("val.txt"), b"OK\n").unwrap();
        assert_eq!(
            run_rusteron(&ws_sb, &cache_sb, &["crystallize", &sid_sb, "--collapse", "auto"])
                .status
                .code(),
            Some(0)
        );
        let ver_sb = run_rusteron(&ws_sb, &cache_sb, &["verify"]);
        assert_eq!(
            ver_sb.status.code(),
            Some(0),
            "sandboxed+offline verify failed without --allow-unsafe-replay: stdout={}, stderr={}",
            String::from_utf8_lossy(&ver_sb.stdout),
            String::from_utf8_lossy(&ver_sb.stderr)
        );
    }

    // 7. Crafted WorkspaceDiff with /abs, .., .git/hooks, setuid 0o4755, or existing symlink rejected!
    for bad_path in ["/abs", "../escape", ".git/hooks"] {
        let diff = WorkspaceDiff {
            changes: vec![FileChange::Added {
                path: PathBuf::from(bad_path),
                bytes: b"x".to_vec(),
                mode: Some(0o644),
            }],
            changed_lines: 1,
        };
        assert!(validate_diff(&diff, true, &[]).is_err());
    }
    let setuid_diff = WorkspaceDiff {
        changes: vec![FileChange::Added {
            path: PathBuf::from("bin"),
            bytes: b"x".to_vec(),
            mode: Some(0o4755),
        }],
        changed_lines: 1,
    };
    assert!(validate_diff(&setuid_diff, true, &[]).is_err());

    #[cfg(unix)]
    {
        let (_t_sym, ws_sym, _c) = setup_workspace();
        let outside = _t_sym.path().join("outside.txt");
        fs::write(&outside, b"SAFE\n").unwrap();
        std::os::unix::fs::symlink(&outside, ws_sym.join("link.txt")).unwrap();
        let base_h = merkle_hash(&ws_sym).unwrap();
        let sym_diff = WorkspaceDiff {
            changes: vec![FileChange::Modified {
                path: PathBuf::from("link.txt"),
                old_bytes: b"SAFE\n".to_vec(),
                new_bytes: b"PWN\n".to_vec(),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            }],
            changed_lines: 1,
        };
        assert!(
            apply_diff_atomic_checked(&ws_sym, &sym_diff, &base_h, true, &[], merkle_hash)
                .is_err()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"SAFE\n");
    }
}

#[test]
fn proof_mixed_case_law_seam_crystallize_log_verify_and_revert() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "val.txt", b"BROKEN\n");
    write_file(&ws, "tests/keep.rs", b"fn keep() {}\n");
    write_file(&ws, ".GIT/hooks", b"ignored-git-hook\n");
    write_file(&ws, ".Rusteron/HEAD", b"ignored-rusteron-head\n");
    write_file(
        &ws,
        "rusteron.toml",
        br#"
[oracle]
kind = "cmd"
command = "true"
timeout_secs = 15

[field]
collapse = "ask"
protect = ["tests/"]

[[invariant]]
name = "check-val"
kind = "command"
run = "grep -qx OK val.txt"
weight = 10
"#,
    );

    // Mixed-case .GIT and .Rusteron entries must be ignored by list_tracked_files and compute_diff.
    let tracked = rusteron::world::list_tracked_files(&ws).unwrap();
    assert!(!tracked.contains(Path::new(".GIT/hooks")));
    assert!(!tracked.contains(Path::new(".Rusteron/HEAD")));

    // 1. Without --amend-law, crystallize rejects editing "Tests/foo.rs", "Rusteron.toml", or "sub/.GitIgnore" (exit 1).
    for (rel, content) in [
        ("Tests/foo.rs", b"fn mixed() {}\n".as_slice()),
        ("Rusteron.toml", b"[field]\n".as_slice()),
        ("sub/.GitIgnore", b"*.tmp\n".as_slice()),
    ] {
        let (sid, work_dir) = open_session(&ws, &cache);
        let diff_check =
            rusteron::collapse::compute_diff(&ws, &work_dir, rusteron::world::list_tracked_files)
                .unwrap();
        assert!(diff_check.is_empty(), "mixed-case internal dirs must not break compute_diff");

        write_file(&work_dir, rel, content);
        write_file(&work_dir, "val.txt", b"OK\n");
        let rej = run_rusteron_stdin(&ws, &cache, &["crystallize", &sid, "--collapse", "ask"], "y\ny\n");
        assert_eq!(
            rej.status.code(),
            Some(1),
            "crystallize without --amend-law must reject {rel}: stdout={}, stderr={}",
            String::from_utf8_lossy(&rej.stdout),
            String::from_utf8_lossy(&rej.stderr)
        );
        assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid]).status.code(), Some(0));
    }

    // 2. With --amend-law --collapse ask ("y\ny\n"), editing "Tests/foo.rs", "Rusteron.toml", and
    //    "sub/.GitIgnore" commits a StateNode with law_before != law_after accepted by log, verify, and revert!
    let h_before = merkle_hash(&ws).unwrap();
    let (sid, work_dir) = open_session(&ws, &cache);
    write_file(&work_dir, "Tests/foo.rs", b"fn mixed() {}\n");
    write_file(&work_dir, "Rusteron.toml", b"[field]\n");
    write_file(&work_dir, "sub/.GitIgnore", b"*.tmp\n");
    write_file(&work_dir, "val.txt", b"OK\n");

    let cryst = run_rusteron_stdin(
        &ws,
        &cache,
        &["crystallize", &sid, "--amend-law", "--collapse", "ask"],
        "y\ny\n",
    );
    assert_eq!(
        cryst.status.code(),
        Some(0),
        "crystallize --amend-law failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&cryst.stdout),
        String::from_utf8_lossy(&cryst.stderr)
    );

    let head_id = read_head_id(&ws);
    let obj_bytes = fs::read(ws.join(".rusteron/objects").join(format!("{head_id}.json"))).unwrap();
    let node: StateNode = serde_json::from_slice(&obj_bytes).unwrap();
    assert_ne!(node.law_before, node.law_after, "mixed-case law amendment must update law_after");

    let log_out = run_rusteron(&ws, &cache, &["log"]);
    assert_eq!(
        log_out.status.code(),
        Some(0),
        "rusteron log failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&log_out.stdout),
        String::from_utf8_lossy(&log_out.stderr)
    );
    let log_txt = String::from_utf8_lossy(&log_out.stdout);
    assert!(log_txt.contains("law:amended"), "expected law:amended in log: {log_txt}");
    assert!(!log_txt.contains("TAMPERED"), "unexpected TAMPERED in log: {log_txt}");

    let ver_out = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(
        ver_out.status.code(),
        Some(0),
        "rusteron verify failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&ver_out.stdout),
        String::from_utf8_lossy(&ver_out.stderr)
    );

    let rev_out = run_rusteron_stdin(
        &ws,
        &cache,
        &["revert", "--amend-law", "--collapse", "ask"],
        "y\n",
    );
    assert_eq!(
        rev_out.status.code(),
        Some(0),
        "rusteron revert failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&rev_out.stdout),
        String::from_utf8_lossy(&rev_out.stderr)
    );
    assert_eq!(merkle_hash(&ws).unwrap(), h_before);
}
