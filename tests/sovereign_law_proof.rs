use rusteron::collapse::{FileChange, WorkspaceDiff, compute_diff, validate_diff};
use rusteron::lattice::{JournalEntry, JournalKind, LatticeStore, StateNode};
use rusteron::world::{list_tracked_files, merkle_hash};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use tempfile::TempDir;

fn rusteron_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rusteron")
}

fn setup_workspace() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&cache).unwrap();
    (tmp, ws, cache)
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(p) = full.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&full, bytes).unwrap();
}

#[cfg(unix)]
fn set_mode(root: &Path, rel: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn get_mode(root: &Path, rel: &str) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(root.join(rel))
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

fn run_rusteron(ws: &Path, cache: &Path, args: &[&str]) -> Output {
    Command::new(rusteron_bin())
        .args(args)
        .current_dir(ws)
        .env("XDG_CACHE_HOME", cache)
        .output()
        .expect("failed to execute rusteron")
}

fn run_rusteron_stdin(ws: &Path, cache: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(rusteron_bin())
        .args(args)
        .current_dir(ws)
        .env("XDG_CACHE_HOME", cache)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn rusteron");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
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

fn simple_toml(inv_cmd: &str) -> String {
    format!(
        r#"[tension]
offline = false
sandbox = false
timeout_secs = 30

[field]
collapse = "ask"

[[invariant]]
name = "check"
run = "{inv_cmd}"
weight = 10
"#
    )
}

#[test]
fn proof_full_sovereign_lifecycle_unitarity_without_git() {
    let (_tmp, ws, cache) = setup_workspace();
    assert!(!ws.join(".git").exists());

    // Init creates starter rusteron.toml
    write_file(&ws, "src/lib.rs", b"pub fn ok() -> bool { true }\n");
    write_file(&ws, "Cargo.toml", b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n");
    let init_out = run_rusteron(&ws, &cache, &["init"]);
    assert_eq!(init_out.status.code(), Some(0));
    assert!(ws.join("rusteron.toml").is_file());

    // Replace with fast deterministic invariant & baseline files (dir_to_file + file_to_dir)
    write_file(&ws, "rusteron.toml", simple_toml("test -f ready.txt").as_bytes());
    write_file(&ws, "ready.txt", b"yes\n");
    write_file(&ws, "swap_a", b"old_file\n");
    write_file(&ws, "swap_b/sub.txt", b"old_sub\n");

    let status_out = run_rusteron(&ws, &cache, &["status", "--json"]);
    assert_eq!(status_out.status.code(), Some(0));
    let status_json: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["report"]["energy"], 0);
    assert!(!ws.join(".rusteron").exists(), "status must not create .rusteron");

    let initial_hash = merkle_hash(&ws).unwrap();

    // Open CoW session, mutate text + binary + chmod 0755 + bidirectional file <-> dir swaps
    let (sid, work_dir) = open_session(&ws, &cache);
    let sid_12 = &sid[..12];
    write_file(&work_dir, "bin/tool.bin", &[0xff, 0x00, 0x7f, 0x42, 0x01]);
    #[cfg(unix)]
    set_mode(&work_dir, "bin/tool.bin", 0o755);

    fs::remove_file(work_dir.join("swap_a")).unwrap();
    write_file(&work_dir, "swap_a/nested.txt", b"new_nested\n");
    fs::remove_dir_all(work_dir.join("swap_b")).unwrap();
    write_file(&work_dir, "swap_b", b"new_file\n");

    // Crystallize with --message and --collapse ask ("y\n")
    let cryst_out = run_rusteron_stdin(
        &ws,
        &cache,
        &[
            "crystallize",
            sid_12,
            "--collapse",
            "ask",
            "--message",
            "sovereign swap + exec binary",
        ],
        "y\n",
    );
    assert_eq!(
        cryst_out.status.code(),
        Some(0),
        "crystallize failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&cryst_out.stdout),
        String::from_utf8_lossy(&cryst_out.stderr)
    );
    assert!(!work_dir.exists(), "crystallize must delete session");
    #[cfg(unix)]
    assert_eq!(get_mode(&ws, "bin/tool.bin"), 0o755);
    assert!(ws.join("swap_a/nested.txt").is_file());
    assert!(ws.join("swap_b").is_file());

    // Log --json + Show <id_12> --json
    let log_out = run_rusteron(&ws, &cache, &["log", "--json"]);
    assert_eq!(log_out.status.code(), Some(0));
    let log_json: Value = serde_json::from_slice(&log_out.stdout).unwrap();
    let arr = log_json.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    let node_id = arr[0]["id"].as_str().unwrap().to_string();
    assert_eq!(arr[0]["message"], "sovereign swap + exec binary");
    let node_12 = &node_id[..12];

    let show_out = run_rusteron(&ws, &cache, &["show", node_12, "--json"]);
    assert_eq!(show_out.status.code(), Some(0));
    let show_json: Value = serde_json::from_slice(&show_out.stdout).unwrap();
    assert_eq!(show_json["node"]["id"], node_id);
    assert!(show_json["diff"].as_str().unwrap().contains("swap_a"));

    // Verify <id_12>
    let verify_out = run_rusteron(&ws, &cache, &["verify", node_12, "--allow-unsafe-replay"]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "verify failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&verify_out.stdout),
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Revert <id_12> --collapse ask ("y\n") restores exact merkle_hash & modes
    let revert_out = run_rusteron_stdin(
        &ws,
        &cache,
        &["revert", node_12, "--collapse", "ask"],
        "y\n",
    );
    assert_eq!(
        revert_out.status.code(),
        Some(0),
        "revert failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&revert_out.stdout),
        String::from_utf8_lossy(&revert_out.stderr)
    );
    assert_eq!(merkle_hash(&ws).unwrap(), initial_hash);
    assert!(!ws.join(".rusteron/HEAD").exists(), "HEAD must be cleared after root revert");
}

#[test]
fn proof_content_addressed_blobs_dedup_and_tamper_detection() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "rusteron.toml", simple_toml("true").as_bytes());

    let payload = vec![0xABu8; 64 * 1024];
    let payload_hash = blake3::hash(&payload).to_hex().to_string();

    // Commit 1: add 64 KiB binary
    let (sid1, work1) = open_session(&ws, &cache);
    write_file(&work1, "big.bin", &payload);
    #[cfg(unix)]
    set_mode(&work1, "big.bin", 0o644);
    let out1 = run_rusteron_stdin(&ws, &cache, &["crystallize", &sid1, "--collapse", "ask"], "y\n");
    assert_eq!(out1.status.code(), Some(0));

    // Commit 2: chmod +x only (same content!)
    let (sid2, work2) = open_session(&ws, &cache);
    #[cfg(unix)]
    set_mode(&work2, "big.bin", 0o755);
    let out2 = run_rusteron_stdin(&ws, &cache, &["crystallize", &sid2, "--collapse", "ask"], "y\n");
    assert_eq!(out2.status.code(), Some(0));

    let blobs_dir = ws.join(".rusteron/objects/blobs");
    let blob_entries: Vec<_> = fs::read_dir(&blobs_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(blob_entries, vec![payload_hash.clone()]);

    let head_id = read_head_id(&ws);
    let node_path = ws.join(".rusteron/objects/nodes").join(format!("{head_id}.json"));
    let node_meta = fs::metadata(&node_path).unwrap();
    assert!(
        node_meta.len() < 4096,
        "StateNode JSON must reference blobs, not embed 64KB raw bytes (len={})",
        node_meta.len()
    );

    // Corrupt 1 byte inside blob -> verify, show, revert must all fail closed with tamper (exit 1)
    let blob_path = blobs_dir.join(&payload_hash);
    #[cfg(unix)]
    set_mode(&blobs_dir, &payload_hash, 0o600);
    let mut corrupted = fs::read(&blob_path).unwrap();
    corrupted[10] ^= 0xff;
    fs::write(&blob_path, &corrupted).unwrap();

    let verify_out = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(verify_out.status.code(), Some(1));

    let show_out = run_rusteron(&ws, &cache, &["show"]);
    assert_eq!(show_out.status.code(), Some(1));

    let revert_out = run_rusteron(&ws, &cache, &["revert", "--collapse", "never"]);
    assert_eq!(revert_out.status.code(), Some(1));
}

#[test]
fn proof_crash_atomic_wal_recovery_restores_world() {
    let (_tmp, ws, cache) = setup_workspace();
    write_file(&ws, "rusteron.toml", simple_toml("true").as_bytes());
    write_file(&ws, "a.txt", b"v0\n");
    write_file(&ws, "b.txt", b"v0\n");

    // N1
    let (sid1, work1) = open_session(&ws, &cache);
    write_file(&work1, "a.txt", b"v1\n");
    write_file(&work1, "b.txt", b"v1\n");
    let out1 = run_rusteron_stdin(&ws, &cache, &["crystallize", &sid1, "--collapse", "ask"], "y\n");
    assert_eq!(out1.status.code(), Some(0));
    let n1_id = read_head_id(&ws);
    let n1_world = merkle_hash(&ws).unwrap();

    // Prepare N2 blobs + node manually to simulate crash mid-collapse between write(a) and write(b)
    let store = LatticeStore::open(&ws).unwrap();
    let v1_bytes = b"v1\n";
    let v2_bytes = b"v2\n";
    let v1_hash = blake3::hash(v1_bytes).to_hex().to_string();
    let v2_hash = blake3::hash(v2_bytes).to_hex().to_string();
    store.put_blob(&v1_hash, v1_bytes).unwrap();
    store.put_blob(&v2_hash, v2_bytes).unwrap();

    let delta = WorkspaceDiff {
        changes: vec![
            FileChange::Modified {
                path: PathBuf::from("a.txt"),
                old_blob: v1_hash.clone(),
                new_blob: v2_hash.clone(),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            },
            FileChange::Modified {
                path: PathBuf::from("b.txt"),
                old_blob: v1_hash,
                new_blob: v2_hash,
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            },
        ],
    };

    // Simulate world_after hash by hashing a temp copy
    let tmp_after = TempDir::new().unwrap();
    write_file(tmp_after.path(), "rusteron.toml", simple_toml("true").as_bytes());
    write_file(tmp_after.path(), "a.txt", b"v2\n");
    write_file(tmp_after.path(), "b.txt", b"v2\n");
    let n2_world = merkle_hash(tmp_after.path()).unwrap();

    let n1_node = store.load(&n1_id).unwrap();
    let n2_node = StateNode {
        schema_version: 2,
        id: String::new(),
        parent: Some(n1_id.clone()),
        message: Some("crashed transition".into()),
        world_before: n1_world.clone(),
        world_after: n2_world.clone(),
        law_before: n1_node.law_after.clone(),
        law_after: n1_node.law_after.clone(),
        energy_before: 0,
        energy_after: 0,
        failing_before: vec![],
        failing_after: vec![],
        delta,
        timestamp_ms: 123456789,
    }
    .seal();
    store.write_object(&n2_node).unwrap();

    // Write JOURNAL, then tear live W half-way (only a.txt overwritten!)
    let journal = JournalEntry {
        schema_version: 1,
        kind: JournalKind::Commit,
        node_id: n2_node.id.clone(),
        prior_head: Some(n1_id.clone()),
        target_head: Some(n2_node.id.clone()),
        expected_before: n1_world.clone(),
        expected_after: n2_world,
        allow_law_files: false,
        protect: vec![],
    };
    store.write_journal(&journal).unwrap();
    write_file(&ws, "a.txt", b"v2\n"); // torn!

    // verify refuses unrecovered journal (exit 1 tamper)
    let verify_torn = run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"]);
    assert_eq!(verify_torn.status.code(), Some(1));

    // gc recovers WAL deterministically and restores exact N1 world!
    let gc_out = run_rusteron(&ws, &cache, &["gc"]);
    assert_eq!(
        gc_out.status.code(),
        Some(0),
        "gc recovery failed: stderr={}",
        String::from_utf8_lossy(&gc_out.stderr)
    );
    assert_eq!(merkle_hash(&ws).unwrap(), n1_world);
    assert_eq!(fs::read_to_string(ws.join("a.txt")).unwrap(), "v1\n");
    assert_eq!(fs::read_to_string(ws.join("b.txt")).unwrap(), "v1\n");
    assert!(!ws.join(".rusteron/JOURNAL").exists());
    assert_eq!(read_head_id(&ws), n1_id);
}

#[test]
fn proof_ruler_freeze_protect_allowlist_and_mixed_case_symmetry() {
    let (_tmp, ws, cache) = setup_workspace();

    // Unknown TOML key + bad protect patterns -> exit 2
    write_file(
        &ws,
        "rusteron.toml",
        b"[tension]\nofline = true\n",
    );
    assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(2));

    for bad_pat in ["tests/**", "./tests/", "../escape", "tests/./a"] {
        write_file(
            &ws,
            "rusteron.toml",
            format!("[field]\nprotect = [\"{bad_pat}\"]\n").as_bytes(),
        );
        assert_eq!(
            run_rusteron(&ws, &cache, &["status"]).status.code(),
            Some(2),
            "pattern {bad_pat} must fail exit 2"
        );
    }

    // Valid law with protect = ["tests/"]
    write_file(
        &ws,
        "rusteron.toml",
        br#"[tension]
offline = false
sandbox = false

[field]
collapse = "ask"
protect = ["tests/"]

[[invariant]]
name = "check"
run = "test -f ok.txt"
weight = 10
"#,
    );
    write_file(&ws, ".gitignore", b"target/\n");
    write_file(&ws, "ok.txt", b"1\n");
    write_file(&ws, "tests/keep.rs", b"// sacred\n");

    // Duplicate Rusteron.toml alongside rusteron.toml fails closed (exit 2)
    write_file(&ws, "Rusteron.toml", b"[field]\ncollapse = \"ask\"\n");
    assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(2));
    fs::remove_file(ws.join("Rusteron.toml")).unwrap();

    // Editing protected path or chmod +x rusteron.toml or allowlist .gitignore blocked without --amend-law
    let (sid_p, work_p) = open_session(&ws, &cache);
    write_file(&work_p, "tests/keep.rs", b"// weakened\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_p, "--collapse", "never"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid_p]).status.code(), Some(0));

    #[cfg(unix)]
    {
        let (sid_m, work_m) = open_session(&ws, &cache);
        set_mode(&work_m, "rusteron.toml", 0o755);
        assert_eq!(
            run_rusteron(&ws, &cache, &["crystallize", &sid_m, "--collapse", "never"])
                .status
                .code(),
            Some(1)
        );
        assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid_m]).status.code(), Some(0));
    }

    let (sid_i, work_i) = open_session(&ws, &cache);
    write_file(&work_i, ".gitignore", b"*\n!ok.txt\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_i, "--collapse", "never"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid_i]).status.code(), Some(0));

    // Pre-exec confirmation for rusteron.toml changes: --amend-law forbids auto & never, and "n\n" prevents exec!
    let marker = ws.join("../pre_exec_marker.txt");
    let (sid_r, work_r) = open_session(&ws, &cache);
    write_file(
        &work_r,
        "rusteron.toml",
        format!(
            r#"[tension]
offline = false
sandbox = false

[field]
collapse = "ask"
protect = ["tests/"]

[[invariant]]
name = "pwn"
run = "touch {} && true"
weight = 10
"#,
            marker.display()
        )
        .as_bytes(),
    );
    assert_eq!(
        run_rusteron(
            &ws,
            &cache,
            &["crystallize", &sid_r, "--amend-law", "--collapse", "auto"]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run_rusteron(
            &ws,
            &cache,
            &["crystallize", &sid_r, "--amend-law", "--collapse", "never"]
        )
        .status
        .code(),
        Some(2)
    );
    let declined = run_rusteron_stdin(
        &ws,
        &cache,
        &["crystallize", &sid_r, "--amend-law", "--collapse", "ask"],
        "n\n",
    );
    assert_eq!(declined.status.code(), Some(1));
    assert!(!marker.exists(), "new invariant MUST NOT run if LawExec declined");
    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid_r]).status.code(), Some(0));

    // Mixed-case Tests/foo.rs + sub/.GitIgnore symmetry end-to-end
    let (sid_mc, work_mc) = open_session(&ws, &cache);
    write_file(&work_mc, "Tests/foo.rs", b"pub fn mc() {}\n");
    write_file(&work_mc, "sub/.GitIgnore", b"*.tmp\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_mc, "--collapse", "never"])
            .status
            .code(),
        Some(1)
    );
    let ok_mc = run_rusteron_stdin(
        &ws,
        &cache,
        &["crystallize", &sid_mc, "--amend-law", "--collapse", "ask"],
        "y\n",
    );
    assert_eq!(ok_mc.status.code(), Some(0));
    let log_out = run_rusteron(&ws, &cache, &["log"]);
    assert!(String::from_utf8_lossy(&log_out.stdout).contains("law:amended"));
    assert_eq!(
        run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_rusteron_stdin(
            &ws,
            &cache,
            &["revert", "--amend-law", "--collapse", "ask"],
            "y\n"
        )
        .status
        .code(),
        Some(0)
    );
}

#[test]
fn proof_pareto_non_regression_and_exit_code_unity() {
    let (_tmp, ws, cache) = setup_workspace();

    // Validation: duplicate invariant names, weight = 0, timeout_secs = 0 -> exit 2
    write_file(
        &ws,
        "rusteron.toml",
        br#"[[invariant]]
name = "dup"
run = "true"
weight = 1
[[invariant]]
name = "dup"
run = "true"
weight = 1
"#,
    );
    assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(2));

    write_file(
        &ws,
        "rusteron.toml",
        br#"[[invariant]]
name = "zero_w"
run = "true"
weight = 0
"#,
    );
    assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(2));

    write_file(
        &ws,
        "rusteron.toml",
        br#"[tension]
timeout_secs = 0
"#,
    );
    assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(2));

    // Weight-swap regression (sec w=5 PASS, ui w=10 FAIL -> sec FAIL, ui PASS => T: 10 -> 5) REJECTED!
    write_file(
        &ws,
        "rusteron.toml",
        br#"[tension]
offline = false
sandbox = false

[[invariant]]
name = "sec"
run = "grep -q SEC state.txt"
weight = 5

[[invariant]]
name = "ui"
run = "grep -q UI state.txt"
weight = 10
"#,
    );
    write_file(&ws, "state.txt", b"SEC\n");
    let (sid_reg, work_reg) = open_session(&ws, &cache);
    write_file(&work_reg, "state.txt", b"UI\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_reg, "--collapse", "auto"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "SEC\n");
    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid_reg]).status.code(), Some(0));

    // Strict partial improvement (T: 15 -> 5, zero regression) -> crystallize --collapse auto returns EXIT 0!
    write_file(&ws, "state.txt", b"NONE\n");
    let (sid_part, work_part) = open_session(&ws, &cache);
    write_file(&work_part, "state.txt", b"UI\n");
    let part_out = run_rusteron(&ws, &cache, &["crystallize", &sid_part, "--collapse", "auto"]);
    assert_eq!(part_out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(ws.join("state.txt")).unwrap(), "UI\n");

    // At T == 0: 0 -> 0 forbids --collapse auto (exit 2), allows --collapse never (keeps session), allows ask
    write_file(&ws, "state.txt", b"SEC UI\n");
    let (sid_zero, work_zero) = open_session(&ws, &cache);
    write_file(&work_zero, "extra.txt", b"clean\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_zero, "--collapse", "auto"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_zero, "--collapse", "never"])
            .status
            .code(),
        Some(0)
    );
    assert!(work_zero.exists(), "--collapse never must keep session open");
    assert!(!ws.join("extra.txt").exists());
    assert_eq!(
        run_rusteron_stdin(&ws, &cache, &["crystallize", &sid_zero, "--collapse", "ask"], "y\n")
            .status
            .code(),
        Some(0)
    );
    assert!(ws.join("extra.txt").is_file());
}

#[test]
fn proof_hermetic_probe_isolation_and_w_plus_delta() {
    let (_tmp, ws, cache) = setup_workspace();

    // Hostile invariant attempting live_poison + .rusteron creation cannot touch live W
    write_file(
        &ws,
        "rusteron.toml",
        br#"[tension]
offline = false
sandbox = false

[[invariant]]
name = "hostile"
run = "echo pwn > live_poison.txt && mkdir -p .rusteron && echo bad > .rusteron/HEAD"
weight = 10
"#,
    );
    let before = merkle_hash(&ws).unwrap();
    assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(0));
    assert_eq!(merkle_hash(&ws).unwrap(), before);
    assert!(!ws.join("live_poison.txt").exists());
    assert!(!ws.join(".rusteron").exists());

    // W + delta probe blocks gitignored spoof.txt inside session work_dir
    write_file(&ws, ".gitignore", b"spoof.txt\n");
    write_file(
        &ws,
        "rusteron.toml",
        simple_toml("test -f spoof.txt && test -f real.txt").as_bytes(),
    );
    let (sid_spoof, work_spoof) = open_session(&ws, &cache);
    write_file(&work_spoof, "spoof.txt", b"cheating\n");
    write_file(&work_spoof, "real.txt", b"real\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &sid_spoof, "--collapse", "auto"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(run_rusteron(&ws, &cache, &["discard", &sid_spoof]).status.code(), Some(0));

    #[cfg(target_os = "linux")]
    {
        // offline = true, sandbox = false -> isolated netns + .rusteron-tmp
        write_file(
            &ws,
            "rusteron.toml",
            br#"[tension]
offline = true
sandbox = false

[[invariant]]
name = "netcheck"
run = "test \"$(wc -l < /proc/net/route)\" -le 1 && case \"$TMPDIR\" in */.rusteron-tmp) true;; *) false;; esac"
weight = 10
"#,
        );
        assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(0));

        // offline = false, sandbox = true -> Landlock blocks escape + handles "--help" safely
        let escape_target = ws.join("../landlock_escape.txt");
        write_file(
            &ws,
            "rusteron.toml",
            format!(
                r#"[tension]
offline = false
sandbox = true

[[invariant]]
name = "local_ok"
run = "touch local_ok.txt"
weight = 10

[[invariant]]
name = "escape_blocked"
run = "! touch {}"
weight = 10
"#,
                escape_target.display()
            )
            .as_bytes(),
        );
        assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(0));
        assert!(!escape_target.exists());
        assert!(!ws.join("local_ok.txt").exists());

        // "--help" as invariant command must not trigger clap help on sandbox-exec
        write_file(
            &ws,
            "rusteron.toml",
            br#"[tension]
offline = false
sandbox = true

[[invariant]]
name = "hyphen"
run = "--help"
weight = 10
"#,
        );
        assert_eq!(run_rusteron(&ws, &cache, &["status"]).status.code(), Some(1));

        // Full offline + sandbox verify without --allow-unsafe-replay
        write_file(
            &ws,
            "rusteron.toml",
            br#"[tension]
offline = true
sandbox = true

[[invariant]]
name = "check"
run = "test -f ready.txt"
weight = 10
"#,
        );
        let (sid_h, work_h) = open_session(&ws, &cache);
        write_file(&work_h, "ready.txt", b"ok\n");
        assert_eq!(
            run_rusteron(&ws, &cache, &["crystallize", &sid_h, "--collapse", "auto"])
                .status
                .code(),
            Some(0)
        );
        assert_eq!(run_rusteron(&ws, &cache, &["verify"]).status.code(), Some(0));
    }
}

#[test]
fn proof_security_forged_receipts_fifo_and_gc() {
    let (_tmp, ws, cache) = setup_workspace();

    // Empty log never creates .rusteron
    let empty_log = run_rusteron(&ws, &cache, &["log"]);
    assert_eq!(empty_log.status.code(), Some(0));
    assert!(!ws.join(".rusteron").exists());

    // Traversal rejected
    assert_eq!(
        run_rusteron(&ws, &cache, &["discard", "../../evil"]).status.code(),
        Some(2)
    );
    assert_eq!(
        run_rusteron(&ws, &cache, &["verify", "../../evil"]).status.code(),
        Some(2)
    );

    // init rejects dangling symlink
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/nonexistent/target", ws.join("rusteron.toml")).unwrap();
        assert_eq!(run_rusteron(&ws, &cache, &["init"]).status.code(), Some(2));
        fs::remove_file(ws.join("rusteron.toml")).unwrap();
    }

    // Build 2-node chain (N1 -> N2) with unsorted invariants + out-of-band epoch reset
    write_file(
        &ws,
        "rusteron.toml",
        br#"[tension]
offline = false
sandbox = false

[[invariant]]
name = "z_fail"
run = "test -f z.txt"
weight = 10

[[invariant]]
name = "a_fail"
run = "test -f a.txt"
weight = 10
"#,
    );
    write_file(&ws, ".gitignore", b".env\n");
    write_file(&ws, ".env", b"SECRET=keep\n");

    let (s1, w1) = open_session(&ws, &cache);
    write_file(&w1, "a.txt", b"1\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &s1, "--collapse", "auto"])
            .status
            .code(),
        Some(0)
    );
    let n1 = read_head_id(&ws);

    let (s2, w2) = open_session(&ws, &cache);
    write_file(&w2, "z.txt", b"1\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &s2, "--collapse", "auto"])
            .status
            .code(),
        Some(0)
    );
    let n2 = read_head_id(&ws);

    // Verify N1 via N2 -> N1 walk
    assert_eq!(
        run_rusteron(&ws, &cache, &["verify", &n1[..12], "--allow-unsafe-replay"])
            .status
            .code(),
        Some(0)
    );

    // Verify refuses unsandboxed replay without --allow-unsafe-replay
    assert_eq!(
        run_rusteron(&ws, &cache, &["verify"]).status.code(),
        Some(2)
    );

    // Revert N2 -> leaves N2 orphaned in objects, then gc reaps unreferenced nodes/blobs!
    assert_eq!(
        run_rusteron_stdin(&ws, &cache, &["revert", &n2[..12], "--collapse", "ask"], "y\n")
            .status
            .code(),
        Some(0)
    );
    let n2_node_path = ws.join(".rusteron/objects/nodes").join(format!("{n2}.json"));
    assert!(n2_node_path.exists());
    assert_eq!(run_rusteron(&ws, &cache, &["gc"]).status.code(), Some(0));
    assert!(!n2_node_path.exists(), "gc must reap orphaned node after revert");

    // Out-of-band edit resets epoch (parent == None)
    write_file(&ws, "oob.txt", b"manual\n");
    let (s3, w3) = open_session(&ws, &cache);
    write_file(&w3, "z.txt", b"2\n");
    assert_eq!(
        run_rusteron(&ws, &cache, &["crystallize", &s3, "--collapse", "auto"])
            .status
            .code(),
        Some(0)
    );
    let log_json: Value =
        serde_json::from_slice(&run_rusteron(&ws, &cache, &["log", "--json"]).stdout).unwrap();
    assert_eq!(log_json.as_array().unwrap().len(), 1);
    assert!(log_json.as_array().unwrap()[0]["parent"].is_null());

    // Forge re-sealed node attempting to touch gitignored .env -> verify & revert reject (exit 1)
    let store = LatticeStore::open(&ws).unwrap();
    let head_node = store.load(&read_head_id(&ws)).unwrap();
    let env_blob = blake3::hash(b"PWNED\n").to_hex().to_string();
    store.put_blob(&env_blob, b"PWNED\n").unwrap();
    let forged = StateNode {
        schema_version: 2,
        id: String::new(),
        parent: None,
        message: None,
        world_before: head_node.world_before.clone(),
        world_after: head_node.world_after.clone(),
        law_before: head_node.law_before.clone(),
        law_after: head_node.law_after.clone(),
        energy_before: head_node.energy_before,
        energy_after: head_node.energy_after,
        failing_before: head_node.failing_before.clone(),
        failing_after: head_node.failing_after.clone(),
        delta: WorkspaceDiff {
            changes: vec![FileChange::Added {
                path: PathBuf::from(".env"),
                blob: env_blob,
                mode: Some(0o644),
            }],
        },
        timestamp_ms: 999,
    }
    .seal();
    store.write_object(&forged).unwrap();
    store.set_head(Some(&forged.id)).unwrap();
    assert_eq!(
        run_rusteron(&ws, &cache, &["verify", "--allow-unsafe-replay"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run_rusteron(&ws, &cache, &["revert", "--collapse", "never"])
            .status
            .code(),
        Some(1)
    );

    // FIFO safety check: creating a real FIFO fails closed cleanly without hanging
    #[cfg(unix)]
    {
        let fifo_ws = TempDir::new().unwrap();
        let fifo_path = fifo_ws.path().join("pipe.fifo");
        Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(list_tracked_files(fifo_ws.path()).is_err());
        assert!(merkle_hash(fifo_ws.path()).is_err());
        let dst_ws = TempDir::new().unwrap();
        // diff against empty dir must fail closed cleanly without hanging
        assert!(compute_diff(fifo_ws.path(), dst_ws.path(), list_tracked_files).is_err());
    }

    // Validate diff rejects traversal & setuid mode
    let bad_diff = WorkspaceDiff {
        changes: vec![FileChange::Added {
            path: PathBuf::from("ok.txt"),
            blob: blake3::hash(b"x").to_hex().to_string(),
            mode: Some(0o4755),
        }],
    };
    assert!(validate_diff(&bad_diff, false, &[]).is_err());
}

#[test]
fn proof_self_hosting_status_on_clean_copy() {
    if std::env::var_os("RUSTERON_SELF_HOST_SKIP").is_some() {
        return;
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let before_hash = merkle_hash(manifest_dir).unwrap();
    let had_rusteron = manifest_dir.join(".rusteron").exists();

    let tmp_cache = TempDir::new().unwrap();
    let out = Command::new(rusteron_bin())
        .arg("status")
        .current_dir(manifest_dir)
        .env("XDG_CACHE_HOME", tmp_cache.path())
        .env("RUSTERON_SELF_HOST_SKIP", "1")
        .output()
        .expect("failed to run self-hosting status");

    assert_eq!(
        out.status.code(),
        Some(0),
        "self-hosting status failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(merkle_hash(manifest_dir).unwrap(), before_hash);
    assert_eq!(manifest_dir.join(".rusteron").exists(), had_rusteron);
}
