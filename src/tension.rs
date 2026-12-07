use crate::sys::wait_with_timeout;
use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_TAIL_BYTES: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensionIsolation {
    /// Run invariants inside an isolated offline network namespace (`unshare -rn`) on Linux.
    #[serde(default)]
    pub offline: bool,
    /// Enforce kernel Landlock write-boundary (`Read = /`, `Write = ONLY W'`) on Linux.
    #[serde(default)]
    pub sandbox: bool,
}

impl TensionIsolation {
    pub fn join(&self, other: &Self) -> Self {
        Self {
            offline: self.offline || other.offline,
            sandbox: self.sandbox || other.sandbox,
        }
    }
}

fn is_secret_env_name(upper: &str) -> bool {
    upper.ends_with("_KEY")
        || upper.ends_with("_PASS")
        || upper.contains("_SECRET")
        || upper.contains("_TOKEN")
        || upper.contains("_PASSWORD")
        || upper.contains("_CREDENTIAL")
        || upper.contains("_AUTH")
        || upper == "DATABASE_URL"
        || upper.starts_with("AWS_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("GH_")
}

pub(crate) fn scrub_invariant_env(cmd: &mut Command) {
    let ambient_keys: Vec<_> = std::env::vars_os()
        .filter_map(|(k, _)| {
            let upper = k.to_string_lossy().to_ascii_uppercase();
            is_secret_env_name(&upper).then_some(k)
        })
        .collect();
    for key in ambient_keys {
        cmd.env_remove(key);
    }

    let explicit_keys: Vec<_> = cmd
        .get_envs()
        .filter_map(|(k, v)| {
            v?;
            let upper = k.to_string_lossy().to_ascii_uppercase();
            is_secret_env_name(&upper).then(|| k.to_os_string())
        })
        .collect();
    for key in explicit_keys {
        cmd.env_remove(key);
    }
}

struct TmpDirGuard {
    path: PathBuf,
    remove_on_drop: bool,
}

fn is_real_dir(meta: &fs::Metadata) -> bool {
    !meta.file_type().is_symlink() && meta.is_dir()
}

fn ensure_real_dir(meta: &fs::Metadata) -> Result<()> {
    if !is_real_dir(meta) {
        anyhow::bail!(".rusteron-tmp must be a directory, not a symlink or file");
    }
    Ok(())
}

impl Drop for TmpDirGuard {
    fn drop(&mut self) {
        if self.remove_on_drop
            && let Ok(meta) = fs::symlink_metadata(&self.path)
            && is_real_dir(&meta)
        {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantSpec {
    pub name: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    pub run: String,
    #[serde(default = "default_weight")]
    pub weight: u64,
}

fn default_kind() -> String {
    "command".to_string()
}

fn default_weight() -> u64 {
    10
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InvariantResult {
    pub name: String,
    pub run: String,
    pub weight: u64,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub duration_ms: u128,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TensionReport {
    pub energy: u64,
    pub results: Vec<InvariantResult>,
}

pub(crate) fn truncate_tail(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut start = s.len() - max_bytes;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_string()
}

fn read_bounded_tail(mut reader: impl Read, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let mut ring: VecDeque<u8> = VecDeque::with_capacity(max_bytes);
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for &b in &buf[..n] {
                    if ring.len() == max_bytes {
                        ring.pop_front();
                    }
                    ring.push_back(b);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let bytes: Vec<u8> = ring.into_iter().collect();
    let mut start = 0usize;
    while start < bytes.len() && start < 3 && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

#[cfg(target_os = "linux")]
pub fn apply_landlock_write_gate(writable_dir: &Path) -> std::io::Result<()> {
    // Hard-require ABI V3 (WriteFile + Make/Remove + Refer + Truncate) so truncate(2) outside W'
    // can never be silently dropped via BestEffort on older kernels.
    let abi = ABI::V3;
    let ro = AccessFs::from_read(abi);
    let rw = AccessFs::from_all(abi);

    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(rw)
        .map_err(std::io::Error::other)?
        .create()
        .map_err(std::io::Error::other)?;

    let root_fd = PathFd::new("/").map_err(std::io::Error::other)?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(root_fd, ro))
        .map_err(std::io::Error::other)?;

    let dev_null_meta = fs::symlink_metadata("/dev/null")?;
    if dev_null_meta.file_type().is_symlink() {
        return Err(std::io::Error::other(
            "/dev/null is unexpectedly a symlink; refusing sandbox setup",
        ));
    }
    let dev_null = PathFd::new("/dev/null").map_err(std::io::Error::other)?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(
            dev_null,
            AccessFs::WriteFile | AccessFs::ReadFile,
        ))
        .map_err(std::io::Error::other)?;

    let w_fd = PathFd::new(writable_dir).map_err(std::io::Error::other)?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(w_fd, rw))
        .map_err(std::io::Error::other)?;

    let status = ruleset.restrict_self().map_err(std::io::Error::other)?;
    if !matches!(status.ruleset, RulesetStatus::FullyEnforced) {
        return Err(std::io::Error::other(format!(
            "Landlock sandbox requested (`sandbox = true`), but kernel returned {:?}",
            status.ruleset
        )));
    }
    Ok(())
}

fn prepare_tmp_dir(canonical_dir: &Path, enabled: bool) -> Result<Option<TmpDirGuard>> {
    if !enabled {
        return Ok(None);
    }
    let path = canonical_dir.join(".rusteron-tmp");
    let remove_on_drop = match fs::symlink_metadata(&path) {
        Ok(meta) => {
            ensure_real_dir(&meta)?;
            false
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir(&path).with_context(|| format!("creating {}", path.display()))?;
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("inspecting {}", path.display()))?;
            ensure_real_dir(&meta)?;
            true
        }
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting {}", path.display()));
        }
    };
    Ok(Some(TmpDirGuard {
        path,
        remove_on_drop,
    }))
}

fn build_isolated_cmd(
    canonical_dir: &Path,
    run_arg: &str,
    isolation: &TensionIsolation,
) -> Result<Command> {
    if isolation.sandbox {
        let exe = std::env::current_exe().context("resolving current rusteron executable")?;
        if isolation.offline {
            let mut cmd = Command::new("unshare");
            cmd.arg("-rn")
                .arg(exe)
                .arg("sandbox-exec")
                .arg("--")
                .arg(canonical_dir)
                .arg(run_arg);
            Ok(cmd)
        } else {
            let mut cmd = Command::new(exe);
            cmd.arg("sandbox-exec")
                .arg("--")
                .arg(canonical_dir)
                .arg(run_arg);
            Ok(cmd)
        }
    } else if isolation.offline {
        let mut cmd = Command::new("unshare");
        cmd.args(["-rn", "sh", "-c", run_arg]);
        Ok(cmd)
    } else {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", run_arg]);
        Ok(cmd)
    }
}

pub fn evaluate_tension(
    dir: &Path,
    invariants: &[InvariantSpec],
    timeout: Duration,
) -> Result<TensionReport> {
    evaluate_tension_isolated(dir, invariants, timeout, &TensionIsolation::default())
}

pub fn evaluate_tension_isolated(
    dir: &Path,
    invariants: &[InvariantSpec],
    timeout: Duration,
    isolation: &TensionIsolation,
) -> Result<TensionReport> {
    #[cfg(not(target_os = "linux"))]
    if isolation.offline || isolation.sandbox {
        anyhow::bail!(
            "tension isolation (`offline`/`sandbox`) requires Linux; refusing to fail open on this OS"
        );
    }

    let canonical_dir = fs::canonicalize(dir)
        .with_context(|| format!("canonicalizing evaluation directory {}", dir.display()))?;

    // Ephemeral TMPDIR inside `dir` so offline/sandboxed tools never need `/tmp` writes.
    let tmp_guard = prepare_tmp_dir(&canonical_dir, isolation.offline || isolation.sandbox)?;

    // Unified fail-closed preflight whenever `offline` or `sandbox` is requested on Linux:
    // isolation failure must be a hard Err (exit 2), never misclassified as an invariant failure.
    #[cfg(target_os = "linux")]
    if isolation.offline || isolation.sandbox {
        let mut preflight_cmd = build_isolated_cmd(&canonical_dir, "true", isolation)?;
        preflight_cmd.current_dir(&canonical_dir).stdin(Stdio::null());
        scrub_invariant_env(&mut preflight_cmd);
        if let Some(ref td) = tmp_guard {
            preflight_cmd.env("TMPDIR", &td.path);
        }
        let preflight = preflight_cmd
            .output()
            .context("running tension isolation preflight probe")?;
        if !preflight.status.success() {
            anyhow::bail!(
                "tension isolation preflight failed (offline={}, sandbox={}, exit {:?}): {}",
                isolation.offline,
                isolation.sandbox,
                preflight.status.code(),
                String::from_utf8_lossy(&preflight.stderr).trim()
            );
        }
    }

    let mut energy = 0u64;
    let mut results = Vec::with_capacity(invariants.len());

    for inv in invariants {
        let start = Instant::now();
        let mut cmd = build_isolated_cmd(&canonical_dir, &inv.run, isolation)?;

        cmd.current_dir(&canonical_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        scrub_invariant_env(&mut cmd);
        if let Some(ref td) = tmp_guard {
            cmd.env("TMPDIR", &td.path);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning invariant `{}` (`{}`)", inv.name, inv.run))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_thread = std::thread::spawn(move || {
            stdout_pipe
                .map(|p| read_bounded_tail(p, MAX_TAIL_BYTES))
                .unwrap_or_default()
        });
        let stderr_thread = std::thread::spawn(move || {
            stderr_pipe
                .map(|p| read_bounded_tail(p, MAX_TAIL_BYTES))
                .unwrap_or_default()
        });

        let wait_res = wait_with_timeout(&mut child, timeout);
        let duration_ms = start.elapsed().as_millis();

        let stdout_tail = stdout_thread.join().unwrap_or_default();
        let mut stderr_tail = stderr_thread.join().unwrap_or_default();

        let (passed, exit_code) = match wait_res {
            Ok(status) => (status.success(), status.code()),
            Err(e) => {
                if !stderr_tail.is_empty() && !stderr_tail.ends_with('\n') {
                    stderr_tail.push('\n');
                }
                stderr_tail.push_str(&e.to_string());
                stderr_tail = truncate_tail(&stderr_tail, MAX_TAIL_BYTES);
                (false, None)
            }
        };

        if !passed {
            energy = energy.saturating_add(inv.weight);
        }

        results.push(InvariantResult {
            name: inv.name.clone(),
            run: inv.run.clone(),
            weight: inv.weight,
            passed,
            exit_code,
            duration_ms,
            stdout_tail,
            stderr_tail,
        });
    }

    Ok(TensionReport { energy, results })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_evaluates_passing_and_failing_weights() {
        let dir = TempDir::new().unwrap();
        let invs = vec![
            InvariantSpec {
                name: "ok".into(),
                kind: "command".into(),
                run: "true".into(),
                weight: 10,
            },
            InvariantSpec {
                name: "fail".into(),
                kind: "command".into(),
                run: "echo oops >&2; exit 3".into(),
                weight: 7,
            },
        ];

        let report = evaluate_tension(dir.path(), &invs, Duration::from_secs(5)).unwrap();
        assert_eq!(report.energy, 7);
        assert_eq!(report.results.len(), 2);
        assert!(report.results[0].passed);
        assert!(!report.results[1].passed);
        assert_eq!(report.results[1].exit_code, Some(3));
        assert!(report.results[1].stderr_tail.contains("oops"));
    }

    #[test]
    fn test_timeout_counts_as_failure() {
        let dir = TempDir::new().unwrap();
        let invs = vec![InvariantSpec {
            name: "hang".into(),
            kind: "command".into(),
            run: "sleep 10".into(),
            weight: 15,
        }];

        let start = Instant::now();
        let report = evaluate_tension(dir.path(), &invs, Duration::from_millis(200)).unwrap();
        assert_eq!(report.energy, 15);
        assert!(!report.results[0].passed);
        assert!(report.results[0].stderr_tail.contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn test_bounded_tail_truncates_utf8_safely() {
        let data = format!("{}✅tail", "a".repeat(5000));
        let tail = read_bounded_tail(data.as_bytes(), 10);
        assert!(tail.len() <= 10);
        assert!(tail.ends_with("tail"));
    }

    #[test]
    fn test_tension_isolation_join_is_logical_or() {
        let ff = TensionIsolation {
            offline: false,
            sandbox: false,
        };
        let tf = TensionIsolation {
            offline: true,
            sandbox: false,
        };
        let ft = TensionIsolation {
            offline: false,
            sandbox: true,
        };
        let tt = TensionIsolation {
            offline: true,
            sandbox: true,
        };

        assert_eq!(ff.join(&ff), ff);
        assert_eq!(tf.join(&ft), tt);
        assert_eq!(ft.join(&ff), ft);
        assert_eq!(tf.join(&tt), tt);
    }

    #[test]
    fn test_scrub_invariant_env_removes_secrets_but_preserves_runtime_vars() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("env");

        let secret_vars = [
            ("API_KEY", "s1"),
            ("custom_secret_val", "s2"),
            ("CI_TOKEN", "s3"),
            ("DB_PASSWORD", "s4"),
            ("SMTP_PASS", "s5"),
            ("GOOGLE_CREDENTIAL_FILE", "s6"),
            ("PROXY_AUTH_HEADER", "s7"),
            ("DATABASE_URL", "postgres://u:p@h/db"),
            ("AWS_SECRET_ACCESS_KEY", "s8"),
            ("GITHUB_TOKEN", "s9"),
            ("GH_TOKEN", "s10"),
        ];
        let preserved_vars = [
            ("LC_ALL", "C"),
            ("LD_LIBRARY_PATH", "/tmp/lib"),
            ("VIRTUAL_ENV", "/tmp/venv"),
            ("NODE_PATH", "/tmp/node"),
            ("GOPATH", "/tmp/go"),
            ("NIX_PATH", "nixpkgs=/tmp/nix"),
            ("KEYBOARD_LAYOUT", "us"),
            ("PASSTHROUGH_FLAG", "1"),
        ];

        for (k, v) in secret_vars.iter().chain(preserved_vars.iter()) {
            cmd.env(k, v);
        }

        scrub_invariant_env(&mut cmd);

        let out = cmd.output().expect("spawning env check command");
        assert!(out.status.success());
        let env_text = String::from_utf8_lossy(&out.stdout);

        for (k, _) in &secret_vars {
            let prefix = format!("{k}=");
            assert!(
                !env_text.lines().any(|l| l.starts_with(&prefix)),
                "secret env var {k} must be scrubbed"
            );
        }
        for (k, v) in &preserved_vars {
            let expected = format!("{k}={v}");
            assert!(
                env_text.lines().any(|l| l == expected),
                "runtime env var {k} must be preserved"
            );
        }
    }

    #[test]
    fn test_ambient_env_scrub_child() {
        if std::env::var_os("RUSTERON_TEST_AMBIENT_SCRUB").is_none() {
            return;
        }
        let dir = TempDir::new().unwrap();
        let invs = vec![InvariantSpec {
            name: "env-check".into(),
            kind: "command".into(),
            run: "printf 'API=%s\\nAWS=%s\\nVENV=%s\\nLC=%s\\nTMP=%s\\n' \"$MY_API_KEY\" \"$AWS_SECRET_ACCESS_KEY\" \"$VIRTUAL_ENV\" \"$LC_ALL\" \"$TMPDIR\"".into(),
            weight: 10,
        }];
        let report = evaluate_tension_isolated(
            dir.path(),
            &invs,
            Duration::from_secs(5),
            &TensionIsolation {
                offline: true,
                sandbox: false,
            },
        )
        .unwrap();
        assert!(report.results[0].passed);
        let out = &report.results[0].stdout_tail;
        assert!(!out.contains("AMB_SECRET"));
        assert!(out.contains("API=\n"));
        assert!(out.contains("AWS=\n"));
        assert!(out.contains("VENV=/tmp/rusteron-venv\n"));
        assert!(out.contains("LC=C\n"));
        assert!(
            out.lines()
                .any(|l| l.starts_with("TMP=") && l.ends_with("/.rusteron-tmp"))
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_evaluate_tension_isolated_scrubs_ambient_env_before_setting_tmpdir() {
        let exe = std::env::current_exe().unwrap();
        let out = Command::new(exe)
            .args([
                "--exact",
                "tension::tests::test_ambient_env_scrub_child",
                "--nocapture",
            ])
            .env("RUSTERON_TEST_AMBIENT_SCRUB", "1")
            .env("MY_API_KEY", "AMB_SECRET_KEY")
            .env("AWS_SECRET_ACCESS_KEY", "AMB_SECRET_AWS")
            .env("VIRTUAL_ENV", "/tmp/rusteron-venv")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_rusteron_tmp_rejects_symlink_and_file_and_preserves_preexisting_dir() {
        let base = TempDir::new().unwrap();
        let ws_sym = base.path().join("ws_sym");
        let outside_dir = base.path().join("outside");
        fs::create_dir_all(&ws_sym).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, ws_sym.join(".rusteron-tmp")).unwrap();

        let invs = vec![InvariantSpec {
            name: "ok".into(),
            kind: "command".into(),
            run: "true".into(),
            weight: 10,
        }];
        let err = evaluate_tension_isolated(
            &ws_sym,
            &invs,
            Duration::from_secs(5),
            &TensionIsolation {
                offline: true,
                sandbox: false,
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains(".rusteron-tmp"));

        let ws_file = base.path().join("ws_file");
        fs::create_dir_all(&ws_file).unwrap();
        fs::write(ws_file.join(".rusteron-tmp"), "not a dir").unwrap();
        let err_file = evaluate_tension_isolated(
            &ws_file,
            &invs,
            Duration::from_secs(5),
            &TensionIsolation {
                offline: true,
                sandbox: false,
            },
        )
        .unwrap_err();
        assert!(err_file.to_string().contains(".rusteron-tmp"));

        let ws_pre = base.path().join("ws_pre");
        fs::create_dir_all(ws_pre.join(".rusteron-tmp")).unwrap();
        fs::write(ws_pre.join(".rusteron-tmp").join("keep.txt"), "stay").unwrap();
        let report = evaluate_tension_isolated(
            &ws_pre,
            &invs,
            Duration::from_secs(5),
            &TensionIsolation {
                offline: true,
                sandbox: false,
            },
        )
        .unwrap();
        assert_eq!(report.energy, 0);
        assert_eq!(
            fs::read_to_string(ws_pre.join(".rusteron-tmp").join("keep.txt")).unwrap(),
            "stay"
        );

        let ws_fresh = base.path().join("ws_fresh");
        fs::create_dir_all(&ws_fresh).unwrap();
        let report_fresh = evaluate_tension_isolated(
            &ws_fresh,
            &invs,
            Duration::from_secs(5),
            &TensionIsolation {
                offline: true,
                sandbox: false,
            },
        )
        .unwrap();
        assert_eq!(report_fresh.energy, 0);
        assert!(!ws_fresh.join(".rusteron-tmp").exists());
    }
}
