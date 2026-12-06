use crate::field::{FailingInvariant, TensionEvaluator, TensionSnapshot};
use crate::oracle::{MAX_TAIL_BYTES, truncate_tail, wait_with_timeout};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TensionIsolation {
    /// Run invariants inside an isolated offline network namespace (`unshare -rn`) when supported.
    #[serde(default)]
    pub offline: bool,
    /// Enforce kernel Landlock write-boundary (`Read = /`, `Write = ONLY W'`) on Linux.
    #[serde(default)]
    pub sandbox: bool,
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
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus,
    };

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

    // Ephemeral TMPDIR inside `dir` so offline/sandboxed tools never need `/tmp` writes.
    let tmp_dir: Option<PathBuf> = if isolation.offline || isolation.sandbox {
        let p = dir.join(".rusteron-tmp");
        let _ = fs::create_dir_all(&p);
        Some(p)
    } else {
        None
    };

    let canonical_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());

    // Empirical preflight proof when both `offline` and `sandbox` are requested:
    // verify `unshare -rn` + Landlock `FullyEnforced` actually succeed BEFORE running invariants,
    // so sandbox setup failure is a hard Err (exit 2) rather than a test failure (`energy += w`).
    #[cfg(target_os = "linux")]
    if isolation.offline && isolation.sandbox {
        let exe = std::env::current_exe().context("resolving current rusteron executable")?;
        let preflight = Command::new("unshare")
            .arg("-rn")
            .arg(&exe)
            .arg("sandbox-exec")
            .arg("--")
            .arg(&canonical_dir)
            .arg("true")
            .stdin(Stdio::null())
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
            let exe = std::env::current_exe().context("resolving current rusteron executable")?;
            let mut c = Command::new("unshare");
            c.arg("-rn")
                .arg(exe)
                .arg("sandbox-exec")
                .arg("--")
                .arg(&canonical_dir)
                .arg(&inv.run);
            c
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

        if let Some(ref td) = tmp_dir {
            cmd.env("TMPDIR", td);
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
        let stdout_tail = truncate_tail(&String::from_utf8_lossy(&stdout_raw), MAX_TAIL_BYTES);
        let mut stderr_tail = truncate_tail(&String::from_utf8_lossy(&stderr_raw), MAX_TAIL_BYTES);

        let (passed, exit_code) = match wait_res {
            Ok(status) => (status.success(), status.code()),
            Err(e) => {
                if !stderr_tail.is_empty() {
                    stderr_tail.push('\n');
                }
                stderr_tail.push_str(&e.to_string());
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

    if let Some(ref td) = tmp_dir {
        let _ = fs::remove_dir_all(td);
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
}
