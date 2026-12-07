use crate::field::{FailingInvariant, TensionEvaluator, TensionSnapshot};
use crate::oracle::{
    MAX_TAIL_BYTES, is_generic_secret_env, is_llm_provider_env, redact_secrets,
    scrub_matching_env, truncate_tail, wait_with_timeout,
};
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
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TensionIsolation {
    /// Run invariants inside an isolated offline network namespace (`unshare -rn`) when supported.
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

fn scrub_invariant_env(cmd: &mut Command) {
    scrub_matching_env(cmd, |upper| {
        is_generic_secret_env(upper) || is_llm_provider_env(upper)
    });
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone)]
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

#[derive(Debug, Clone)]
pub struct TensionReport {
    pub energy: u64,
    pub results: Vec<InvariantResult>,
}

impl TensionReport {
    pub fn into_snapshot(self) -> TensionSnapshot {
        let failing = self
            .results
            .into_iter()
            .filter(|r| !r.passed)
            .map(|r| FailingInvariant {
                name: r.name,
                run: r.run,
                weight: r.weight,
                exit_code: r.exit_code,
                stdout_tail: r.stdout_tail,
                stderr_tail: r.stderr_tail,
            })
            .collect();
        TensionSnapshot {
            energy: self.energy,
            failing,
        }
    }
}

fn read_bounded_tail<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut ring = VecDeque::with_capacity(max_bytes.min(8192));
    let mut buf = [0u8; 4096];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            if ring.len() == max_bytes {
                ring.pop_front();
            }
            ring.push_back(b);
        }
    }
    ring.into_iter().collect()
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

fn build_sandbox_exec_cmd(canonical_dir: &Path, run_arg: &str) -> Result<Command> {
    let exe = std::env::current_exe().context("resolving current rusteron executable")?;
    let mut cmd = Command::new("unshare");
    cmd.arg("-rn")
        .arg(exe)
        .arg("sandbox-exec")
        .arg("--")
        .arg(canonical_dir)
        .arg(run_arg);
    Ok(cmd)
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

    let mut energy = 0u64;
    let mut results = Vec::with_capacity(invariants.len());

    let canonical_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());

    // Ephemeral TMPDIR inside `dir` so offline/sandboxed tools never need `/tmp` writes.
    let tmp_guard = prepare_tmp_dir(&canonical_dir, isolation.offline || isolation.sandbox)?;

    // Empirical preflight proof when both `offline` and `sandbox` are requested:
    // verify `unshare -rn` + Landlock `FullyEnforced` actually succeed BEFORE running invariants,
    // so sandbox setup failure is a hard Err (exit 2) rather than a test failure (`energy += w`).
    #[cfg(target_os = "linux")]
    if isolation.offline && isolation.sandbox {
        let mut preflight_cmd = build_sandbox_exec_cmd(&canonical_dir, "true")?;
        preflight_cmd.stdin(Stdio::null());
        scrub_invariant_env(&mut preflight_cmd);
        let preflight = preflight_cmd
            .output()
            .context("running offline+Landlock preflight probe")?;
        if !preflight.status.success() {
            anyhow::bail!(
                "offline+Landlock sandbox preflight failed (exit {:?}): {}",
                preflight.status.code(),
                String::from_utf8_lossy(&preflight.stderr).trim()
            );
        }
    }

    for inv in invariants {
        let start = Instant::now();
        let mut cmd = if isolation.offline && isolation.sandbox && cfg!(target_os = "linux") {
            build_sandbox_exec_cmd(&canonical_dir, &inv.run)?
        } else if isolation.offline && cfg!(target_os = "linux") {
            let mut c = Command::new("unshare");
            c.args(["-rn", "sh", "-c", &inv.run]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", &inv.run]);
            c
        };

        cmd.current_dir(&canonical_dir)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        scrub_invariant_env(&mut cmd);
        if let Some(ref td) = tmp_guard {
            cmd.env("TMPDIR", &td.path);
        }

        #[cfg(target_os = "linux")]
        if isolation.sandbox && !isolation.offline {
            let writable = canonical_dir.clone();
            // SAFETY: pre_exec runs in the forked child before exec; apply_landlock_write_gate
            // performs only Linux Landlock syscalls on owned paths.
            unsafe {
                cmd.pre_exec(move || apply_landlock_write_gate(&writable));
            }
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawning invariant `{}` (`{}`)", inv.name, inv.run))?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_thread = std::thread::spawn(move || {
            stdout_pipe
                .map(|p| read_bounded_tail(p, MAX_TAIL_BYTES * 2))
                .unwrap_or_default()
        });
        let stderr_thread = std::thread::spawn(move || {
            stderr_pipe
                .map(|p| read_bounded_tail(p, MAX_TAIL_BYTES * 2))
                .unwrap_or_default()
        });

        let wait_res = wait_with_timeout(&mut child, timeout);
        let duration_ms = start.elapsed().as_millis();

        let stdout_raw = stdout_thread.join().unwrap_or_default();
        let stderr_raw = stderr_thread.join().unwrap_or_default();
        let stdout_raw_str = String::from_utf8_lossy(&stdout_raw);
        let mut stderr_raw_str = String::from_utf8_lossy(&stderr_raw).into_owned();

        let (passed, exit_code) = match wait_res {
            Ok(status) => (status.success(), status.code()),
            Err(e) => {
                if !stderr_raw_str.is_empty() {
                    stderr_raw_str.push('\n');
                }
                stderr_raw_str.push_str(&e.to_string());
                (false, None)
            }
        };

        if !passed {
            energy = energy.saturating_add(inv.weight);
        }

        let stdout_tail = truncate_tail(&redact_secrets(&stdout_raw_str), MAX_TAIL_BYTES);
        let stderr_tail = truncate_tail(&redact_secrets(&stderr_raw_str), MAX_TAIL_BYTES);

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

pub struct CommandTensionEvaluator {
    pub invariants: Vec<InvariantSpec>,
    pub timeout: Duration,
    pub isolation: TensionIsolation,
}

impl TensionEvaluator for CommandTensionEvaluator {
    fn evaluate(&self, dir: &Path) -> Result<TensionSnapshot> {
        Ok(
            evaluate_tension_isolated(dir, &self.invariants, self.timeout, &self.isolation)?
                .into_snapshot(),
        )
    }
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
    fn test_tension_isolation_join_is_logical_or() {
        let ff = TensionIsolation { offline: false, sandbox: false };
        let tf = TensionIsolation { offline: true, sandbox: false };
        let ft = TensionIsolation { offline: false, sandbox: true };
        let tt = TensionIsolation { offline: true, sandbox: true };

        let joined_ff = ff.join(&ff);
        assert!(!joined_ff.offline && !joined_ff.sandbox);

        let joined_tf_ft = tf.join(&ft);
        assert!(joined_tf_ft.offline && joined_tf_ft.sandbox);

        let joined_ft_ff = ft.join(&ff);
        assert!(!joined_ft_ff.offline && joined_ft_ff.sandbox);

        let joined_tt = tf.join(&tt);
        assert!(joined_tt.offline && joined_tt.sandbox);
    }

    #[test]
    fn test_scrub_invariant_env_removes_secrets_and_llm_keys_but_preserves_runtime_vars() {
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
            ("OPENAI_API_KEY", "s11"),
            ("ANTHROPIC_API_KEY", "s12"),
            ("CLAUDE_CODE_OAUTH_TOKEN", "s13"),
            ("GEMINI_API_KEY", "s14"),
            ("GOOGLE_API_KEY", "s15"),
            ("GOOGLE_GENAI_API_KEY", "s16"),
            ("OPENROUTER_API_KEY", "s17"),
            ("VERTEX_PROJECT", "s18"),
            ("AZURE_OPENAI_ENDPOINT", "s19"),
            ("AGY_TOKEN", "s20"),
            ("ANTIGRAVITY_KEY", "s21"),
            ("MISTRAL_API_KEY", "s22"),
            ("GROQ_API_KEY", "s23"),
            ("DEEPSEEK_API_KEY", "s24"),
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
                "secret env var {k} must be scrubbed from invariant command"
            );
        }
        for (k, v) in &preserved_vars {
            let expected = format!("{k}={v}");
            assert!(
                env_text.lines().any(|l| l == expected),
                "runtime env var {k} must be preserved in invariant command"
            );
        }
        assert!(
            env_text.lines().any(|l| l.starts_with("PATH=")),
            "PATH must be preserved"
        );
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
            run: "printf 'OPENAI=%s\\nAWS=%s\\nVENV=%s\\nLC=%s\\nTMP=%s\\n' \"$OPENAI_API_KEY\" \"$AWS_SECRET_ACCESS_KEY\" \"$VIRTUAL_ENV\" \"$LC_ALL\" \"$TMPDIR\"".into(),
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
        assert!(!out.contains("AMB_SECRET_OPENAI"));
        assert!(!out.contains("AMB_SECRET_AWS"));
        assert!(out.contains("OPENAI=\n"), "expected empty OPENAI_API_KEY: {out}");
        assert!(out.contains("AWS=\n"), "expected empty AWS_SECRET_ACCESS_KEY: {out}");
        assert!(
            out.contains("VENV=/tmp/rusteron-venv\n"),
            "expected preserved VIRTUAL_ENV: {out}"
        );
        assert!(out.contains("LC=C\n"), "expected preserved LC_ALL: {out}");
        assert!(
            out.lines()
                .any(|l| l.starts_with("TMP=") && l.ends_with("/.rusteron-tmp")),
            "expected TMPDIR ending in /.rusteron-tmp: {out}"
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
            .env("OPENAI_API_KEY", "AMB_SECRET_OPENAI")
            .env("AWS_SECRET_ACCESS_KEY", "AMB_SECRET_AWS")
            .env("VIRTUAL_ENV", "/tmp/rusteron-venv")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ambient env scrub child failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_rusteron_tmp_rejects_symlink_and_file_and_preserves_preexisting_dir() {
        // 1. Symlink at .rusteron-tmp must be rejected with clear error.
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
        assert!(
            err.to_string().contains(".rusteron-tmp"),
            "unexpected symlink error: {err}"
        );

        // 2. Regular file at .rusteron-tmp must be rejected.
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
        assert!(
            err_file.to_string().contains(".rusteron-tmp"),
            "unexpected regular-file error: {err_file}"
        );

        // 3. Pre-existing real directory at .rusteron-tmp must be preserved after evaluation.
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

        // 4. Freshly created .rusteron-tmp must be cleaned up after evaluation.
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

    #[test]
    fn test_evaluate_tension_isolated_redacts_stdout_and_stderr_tails() {
        let dir = TempDir::new().unwrap();
        let invs = vec![InvariantSpec {
            name: "leak".into(),
            kind: "command".into(),
            run: "printf 'API_KEY=STDOUT_LEAK_999\\n'; printf 'Authorization: Bearer STDERR_LEAK_888\\n' >&2; exit 1".into(),
            weight: 10,
        }];

        let report = evaluate_tension_isolated(
            dir.path(),
            &invs,
            Duration::from_secs(5),
            &TensionIsolation::default(),
        )
        .unwrap();
        assert_eq!(report.energy, 10);
        let res = &report.results[0];
        assert!(
            !res.stdout_tail.contains("STDOUT_LEAK_999"),
            "stdout_tail leaked secret: {}",
            res.stdout_tail
        );
        assert!(res.stdout_tail.contains("[REDACTED]"));
        assert!(
            !res.stderr_tail.contains("STDERR_LEAK_888"),
            "stderr_tail leaked secret: {}",
            res.stderr_tail
        );
        assert!(res.stderr_tail.contains("[REDACTED]"));
    }

    #[test]
    fn test_evaluate_tension_isolated_redacts_pem_before_truncation() {
        let dir = TempDir::new().unwrap();
        // ~3500B PEM private key + ~2500B trailing error exceeds MAX_TAIL_BYTES (4096)
        // so truncating before redaction would chop the BEGIN header and leak body bytes.
        let pem_body_line = "PEMBODYSECRETCHUNK0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        let pem_lines: String = (0..55).map(|_| format!("{pem_body_line}\n")).collect();
        let err_trailer = "ERR_TRAILER_LINE_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ\n".repeat(45);
        let script = format!(
            "printf '%s' '-----BEGIN RSA PRIVATE KEY-----\n{pem_lines}-----END RSA PRIVATE KEY-----\n{err_trailer}ERR_TRAILER_END\n' >&2; exit 1"
        );
        let invs = vec![InvariantSpec {
            name: "pem-tail".into(),
            kind: "command".into(),
            run: script,
            weight: 10,
        }];

        let report = evaluate_tension_isolated(
            dir.path(),
            &invs,
            Duration::from_secs(5),
            &TensionIsolation::default(),
        )
        .unwrap();
        assert_eq!(report.energy, 10);
        let res = &report.results[0];
        assert!(
            !res.stderr_tail.contains("PEMBODYSECRETCHUNK"),
            "PEM body leaked into stderr_tail after truncation:\n{}",
            res.stderr_tail
        );
        assert!(
            res.stderr_tail.contains("[REDACTED_PRIVATE_KEY]"),
            "expected [REDACTED_PRIVATE_KEY] marker in stderr_tail:\n{}",
            res.stderr_tail
        );
        assert!(
            res.stderr_tail.contains("ERR_TRAILER_END"),
            "expected trailing error marker in stderr_tail:\n{}",
            res.stderr_tail
        );
        assert!(
            res.stderr_tail.len() <= MAX_TAIL_BYTES,
            "stderr_tail len {} exceeded MAX_TAIL_BYTES {}",
            res.stderr_tail.len(),
            MAX_TAIL_BYTES
        );
    }
}
