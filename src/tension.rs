use crate::field::{FailingInvariant, TensionEvaluator, TensionSnapshot};
use crate::oracle::{MAX_TAIL_BYTES, truncate_tail, wait_with_timeout};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

pub fn evaluate_tension(
    dir: &Path,
    invariants: &[InvariantSpec],
    timeout: Duration,
) -> Result<TensionReport> {
    let mut energy = 0u64;
    let mut results = Vec::with_capacity(invariants.len());

    for inv in invariants {
        let start = Instant::now();
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&inv.run)
            .current_dir(dir)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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

    Ok(TensionReport { energy, results })
}

pub struct CommandTensionEvaluator {
    pub invariants: Vec<InvariantSpec>,
    pub timeout: Duration,
}

impl TensionEvaluator for CommandTensionEvaluator {
    fn evaluate(&self, dir: &Path) -> Result<TensionSnapshot> {
        Ok(evaluate_tension(dir, &self.invariants, self.timeout)?.into_snapshot())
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
