use crate::field::{FailingInvariant, OracleOutcome, OracleRunner, TensionSnapshot};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_PROJECTION_FILES: usize = 200;
pub const MAX_TAIL_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Projection {
    pub workspace_files: Vec<String>,
    pub intents: Vec<String>,
    pub failing_invariants: Vec<FailingInvariant>,
    pub energy: u64,
}

pub fn truncate_tail(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut start = s.len() - max_bytes;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_string()
}

pub fn build_projection(
    files: &[PathBuf],
    intents: &[String],
    tension: &TensionSnapshot,
) -> Projection {
    let workspace_files = files
        .iter()
        .take(MAX_PROJECTION_FILES)
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    let failing_invariants = tension
        .failing
        .iter()
        .map(|f| FailingInvariant {
            name: f.name.clone(),
            run: f.run.clone(),
            weight: f.weight,
            exit_code: f.exit_code,
            stdout_tail: truncate_tail(&f.stdout_tail, MAX_TAIL_BYTES),
            stderr_tail: truncate_tail(&f.stderr_tail, MAX_TAIL_BYTES),
        })
        .collect();

    Projection {
        workspace_files,
        intents: intents.to_vec(),
        failing_invariants,
        energy: tension.energy,
    }
}

pub fn render_prompt(proj: &Projection) -> String {
    let mut out = String::new();
    out.push_str(
        "You are a stateless relaxation oracle operating inside an isolated Copy-on-Write workspace.\n\
         Modify files in the current directory to reduce Tension to 0. Do NOT edit rusteron.toml or .gitignore.\n\n",
    );
    out.push_str(&format!("Current Tension Energy: {}\n\n", proj.energy));

    if !proj.intents.is_empty() {
        out.push_str("## Active Intents\n");
        for intent in &proj.intents {
            out.push_str(&format!("- {intent}\n"));
        }
        out.push('\n');
    }

    if !proj.failing_invariants.is_empty() {
        out.push_str("## Failing Invariants\n");
        for inv in &proj.failing_invariants {
            out.push_str(&format!(
                "### {} (weight={}, exit={:?})\nCommand: `{}`\n",
                inv.name, inv.weight, inv.exit_code, inv.run
            ));
            if !inv.stderr_tail.is_empty() {
                out.push_str(&format!("stderr:\n```\n{}\n```\n", inv.stderr_tail));
            }
            if !inv.stdout_tail.is_empty() {
                out.push_str(&format!("stdout:\n```\n{}\n```\n", inv.stdout_tail));
            }
            out.push('\n');
        }
    }

    if !proj.workspace_files.is_empty() {
        out.push_str("## Workspace Files\n");
        for f in &proj.workspace_files {
            out.push_str(&format!("- {f}\n"));
        }
    }

    out
}

pub fn kill_process_group(child: &mut Child) {
    let pid = child.id();
    // Kill entire process group (children + grandchildren) spawned with process_group(0).
    let _ = Command::new("kill")
        .args(["-9", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

pub fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            kill_process_group(child);
            bail!("process timed out after {:?}", timeout);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[derive(Debug, Clone)]
pub struct CmdOracle {
    pub command: String,
    pub timeout: Duration,
}

impl OracleRunner for CmdOracle {
    fn relax(
        &self,
        branch_dir: &Path,
        tracked_files: &[PathBuf],
        intents: &[String],
        tension: &TensionSnapshot,
    ) -> Result<OracleOutcome> {
        let proj = build_projection(tracked_files, intents, tension);
        let payload = serde_json::to_vec(&proj)?;

        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&self.command)
            .current_dir(branch_dir)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning cmd oracle `{}`", self.command))?;

        // Write payload on a background thread so >64KB payloads never deadlock the parent.
        let stdin_writer = child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            })
        });

        let wait_res = wait_with_timeout(&mut child, self.timeout);
        if let Some(handle) = stdin_writer {
            let _ = handle.join();
        }

        match wait_res {
            Ok(status) if status.success() => Ok(OracleOutcome::Succeeded),
            Ok(status) => Ok(OracleOutcome::Failed(format!(
                "cmd oracle exited with status {status}"
            ))),
            Err(e) => Ok(OracleOutcome::Failed(e.to_string())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AgyOracle {
    pub binary: String,
    pub args: Vec<String>,
    pub timeout: Duration,
}

impl AgyOracle {
    pub fn build_command_args(&self, prompt: &str) -> Vec<String> {
        let mut argv = vec![
            "-p".to_string(),
            prompt.to_string(),
            "--print-timeout".to_string(),
            format!("{}s", self.timeout.as_secs().max(1)),
        ];
        argv.extend(self.args.iter().cloned());
        argv
    }
}

impl OracleRunner for AgyOracle {
    fn relax(
        &self,
        branch_dir: &Path,
        tracked_files: &[PathBuf],
        intents: &[String],
        tension: &TensionSnapshot,
    ) -> Result<OracleOutcome> {
        let proj = build_projection(tracked_files, intents, tension);
        let prompt = render_prompt(&proj);
        let argv = self.build_command_args(&prompt);

        let mut child = Command::new(&self.binary)
            .args(&argv)
            .current_dir(branch_dir)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning agy oracle `{}`", self.binary))?;

        let grace = self.timeout + Duration::from_secs(10);
        match wait_with_timeout(&mut child, grace) {
            Ok(status) if status.success() => Ok(OracleOutcome::Succeeded),
            Ok(status) => Ok(OracleOutcome::Failed(format!(
                "agy oracle exited with status {status}"
            ))),
            Err(e) => Ok(OracleOutcome::Failed(e.to_string())),
        }
    }
}

pub enum AnyOracle {
    Cmd(CmdOracle),
    Agy(AgyOracle),
}

impl OracleRunner for AnyOracle {
    fn relax(
        &self,
        branch_dir: &Path,
        tracked_files: &[PathBuf],
        intents: &[String],
        tension: &TensionSnapshot,
    ) -> Result<OracleOutcome> {
        match self {
            AnyOracle::Cmd(c) => c.relax(branch_dir, tracked_files, intents, tension),
            AnyOracle::Agy(a) => a.relax(branch_dir, tracked_files, intents, tension),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_cmd_oracle_receives_projection_json_on_stdin_and_mutates_branch() {
        let dir = TempDir::new().unwrap();
        let oracle = CmdOracle {
            command: "cat > received.json && printf 'DONE\n' > out.txt".into(),
            timeout: Duration::from_secs(5),
        };
        let snap = TensionSnapshot {
            energy: 10,
            failing: vec![FailingInvariant {
                name: "test".into(),
                run: "false".into(),
                weight: 10,
                exit_code: Some(1),
                stdout_tail: String::new(),
                stderr_tail: "boom".into(),
            }],
        };

        let res = oracle
            .relax(dir.path(), &[PathBuf::from("src/main.rs")], &["fix it".into()], &snap)
            .unwrap();
        assert!(matches!(res, OracleOutcome::Succeeded));

        let received = fs::read_to_string(dir.path().join("received.json")).unwrap();
        let parsed: Projection = serde_json::from_str(&received).unwrap();
        assert_eq!(parsed.energy, 10);
        assert_eq!(parsed.intents, vec!["fix it"]);
        assert_eq!(fs::read_to_string(dir.path().join("out.txt")).unwrap(), "DONE\n");
    }

    #[test]
    fn test_cmd_oracle_kills_timed_out_process() {
        let dir = TempDir::new().unwrap();
        let oracle = CmdOracle {
            command: "sleep 10".into(),
            timeout: Duration::from_millis(200),
        };
        let snap = TensionSnapshot { energy: 10, failing: vec![] };
        let start = Instant::now();
        let res = oracle.relax(dir.path(), &[], &[], &snap).unwrap();
        match res {
            OracleOutcome::Failed(msg) => assert!(msg.contains("timed out"), "got: {msg}"),
            OracleOutcome::Succeeded => panic!("expected timeout failure"),
        }
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn test_agy_oracle_builds_expected_args_with_print_timeout() {
        let agy = AgyOracle {
            binary: "agy".into(),
            args: vec![
                "--mode".into(),
                "accept-edits".into(),
                "--disable-slash-commands".into(),
            ],
            timeout: Duration::from_secs(90),
        };
        let argv = agy.build_command_args("hello");
        assert_eq!(
            argv,
            vec![
                "-p",
                "hello",
                "--print-timeout",
                "90s",
                "--mode",
                "accept-edits",
                "--disable-slash-commands"
            ]
        );
    }

    #[test]
    fn test_projection_bounds_files_and_tails() {
        let files: Vec<PathBuf> = (0..500).map(|i| PathBuf::from(format!("f{i}.rs"))).collect();
        let big_err = "x".repeat(10_000);
        let snap = TensionSnapshot {
            energy: 5,
            failing: vec![FailingInvariant {
                name: "inv".into(),
                run: "false".into(),
                weight: 5,
                exit_code: Some(1),
                stdout_tail: String::new(),
                stderr_tail: big_err,
            }],
        };

        let proj = build_projection(&files, &[], &snap);
        assert_eq!(proj.workspace_files.len(), MAX_PROJECTION_FILES);
        assert_eq!(proj.failing_invariants[0].stderr_tail.len(), MAX_TAIL_BYTES);
    }
}
