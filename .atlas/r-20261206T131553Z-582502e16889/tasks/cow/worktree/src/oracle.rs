use crate::collapse::{PatchPayload, apply_patch_to_dir};
use crate::field::{FailingInvariant, OracleOutcome, OracleRunner, TensionSnapshot};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_PROJECTION_FILES: usize = 200;
pub const MAX_TAIL_BYTES: usize = 4096;
/// Kept at 64 KiB so the full serialized JSON + prompt stays strictly under Linux's
/// 128 KiB `MAX_ARG_STRLEN` (`E2BIG`) limit even with failing tails and instructions.
pub const MAX_PATCH_CONTEXT_BYTES: usize = 64 * 1024;
pub const MAX_PATCH_STDOUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSnapshot {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Projection {
    pub workspace_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_snapshots: Vec<FileSnapshot>,
    pub intents: Vec<String>,
    pub failing_invariants: Vec<FailingInvariant>,
    pub energy: u64,
}

/// Redacts common secret/token/key patterns (ENV `=`, JSON/YAML `:`, PEM blocks, token prefixes)
/// across both file snapshots and invariant stdout/stderr tails.
pub fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem_block = false;

    for line in input.split_inclusive('\n') {
        let nl = if line.ends_with('\n') { "\n" } else { "" };

        // Handle multi-line and inline PEM private key blocks.
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            out.push_str("[REDACTED_PEM_KEY]");
            out.push_str(nl);
            if !line.contains("-----END ") {
                in_pem_block = true;
            }
            continue;
        }
        if in_pem_block {
            if line.contains("-----END ") {
                in_pem_block = false;
            }
            continue;
        }

        let upper = line.to_ascii_uppercase();
        let secret_keys = [
            "API_KEY",
            "SECRET",
            "TOKEN",
            "PASSWORD",
            "PRIVATE_KEY",
            "ACCESS_KEY",
        ];

        let has_eq_secret = secret_keys
            .iter()
            .any(|k| upper.contains(&format!("{k}=")));
        if has_eq_secret
            && let Some(eq_idx) = line.find('=')
        {
            out.push_str(&line[..=eq_idx]);
            out.push_str("[REDACTED]");
            out.push_str(nl);
            continue;
        }

        // JSON / YAML style `"api_key": "..."` or `api_key: ...`
        let has_colon_secret = secret_keys
            .iter()
            .any(|k| upper.contains(&format!("{k}\"")) || upper.contains(&format!("{k}:")));
        if has_colon_secret
            && let Some(colon_idx) = line.find(':')
        {
            out.push_str(&line[..=colon_idx]);
            out.push_str(" \"[REDACTED]\"");
            out.push_str(nl);
            continue;
        }

        let has_token_prefix = ["sk-", "gho_", "ghp_", "ghs_", "AKIA", "AIza", "Bearer "]
            .iter()
            .any(|p| line.contains(p));
        if has_token_prefix {
            out.push_str("[REDACTED_SECRET_LINE]");
            out.push_str(nl);
            continue;
        }

        out.push_str(line);
    }
    out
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
            stdout_tail: redact_secrets(&truncate_tail(&f.stdout_tail, MAX_TAIL_BYTES)),
            stderr_tail: redact_secrets(&truncate_tail(&f.stderr_tail, MAX_TAIL_BYTES)),
        })
        .collect();

    Projection {
        workspace_files,
        file_snapshots: Vec::new(),
        intents: intents.to_vec(),
        failing_invariants,
        energy: tension.energy,
    }
}

pub fn build_patch_projection(
    branch_dir: &Path,
    files: &[PathBuf],
    intents: &[String],
    tension: &TensionSnapshot,
) -> Projection {
    let mut proj = build_projection(files, intents, tension);
    let mut used = 0usize;
    for rel in files.iter().take(MAX_PROJECTION_FILES) {
        let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "rusteron.toml"
            || name == ".gitignore"
            || name.starts_with(".env")
            || name.ends_with(".pem")
            || name.ends_with(".key")
            || name.starts_with("id_rsa")
            || name.starts_with("id_ed25519")
        {
            continue;
        }
        let Ok(bytes) = fs::read(branch_dir.join(rel)) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        let redacted = redact_secrets(text);
        if used + redacted.len() > MAX_PATCH_CONTEXT_BYTES {
            break;
        }
        used += redacted.len();
        proj.file_snapshots.push(FileSnapshot {
            path: rel.to_string_lossy().into_owned(),
            content: redacted,
        });
    }
    proj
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

#[derive(Debug, Clone)]
pub struct PatchCmdOracle {
    pub command: String,
    pub timeout: Duration,
}

impl OracleRunner for PatchCmdOracle {
    fn relax(
        &self,
        branch_dir: &Path,
        tracked_files: &[PathBuf],
        intents: &[String],
        tension: &TensionSnapshot,
    ) -> Result<OracleOutcome> {
        let proj = build_patch_projection(branch_dir, tracked_files, intents, tension);
        let payload = serde_json::to_vec(&proj)?;

        // Zero-disk-access isolation: run Patch Oracle inside a completely empty temporary directory.
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let empty_dir = std::env::temp_dir().join(format!(
            "rusteron-patch-oracle-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&empty_dir)?;
        struct EmptyDirGuard(PathBuf);
        impl Drop for EmptyDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = EmptyDirGuard(empty_dir.clone());

        let mut child = Command::new("sh")
            .arg("-c")
            .arg(&self.command)
            .current_dir(&empty_dir)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning patch oracle `{}`", self.command))?;

        let stdin_writer = child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&payload);
            })
        });

        let stdout_reader = child.stdout.take().map(|stdout| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut limited = stdout.take(MAX_PATCH_STDOUT_BYTES as u64);
                let _ = limited.read_to_end(&mut buf);
                buf
            })
        });

        let wait_res = wait_with_timeout(&mut child, self.timeout);
        if let Some(h) = stdin_writer {
            let _ = h.join();
        }
        let stdout_bytes = stdout_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        match wait_res {
            Ok(status) if status.success() => {
                let patch: PatchPayload = match serde_json::from_slice(&stdout_bytes) {
                    Ok(p) => p,
                    Err(e) => {
                        return Ok(OracleOutcome::Failed(format!(
                            "invalid patch JSON from oracle: {e}"
                        )));
                    }
                };
                match apply_patch_to_dir(branch_dir, &patch) {
                    Ok(()) => Ok(OracleOutcome::Succeeded),
                    Err(e) => Ok(OracleOutcome::Failed(format!("rejected patch: {e}"))),
                }
            }
            Ok(status) => Ok(OracleOutcome::Failed(format!(
                "patch oracle exited with status {status}"
            ))),
            Err(e) => Ok(OracleOutcome::Failed(e.to_string())),
        }
    }
}

pub const PATCH_JSON_SCHEMA: &str = r#"{"type":"object","required":["ops"],"properties":{"ops":{"type":"array","items":{"type":"object","required":["op","path"],"properties":{"op":{"enum":["write","delete"]},"path":{"type":"string"},"content":{"type":"string"}}}}}}"#;

#[derive(Debug, Clone)]
pub struct AgyPatchOracle {
    pub binary: String,
    pub args: Vec<String>,
    pub timeout: Duration,
}

impl AgyPatchOracle {
    pub fn render_patch_prompt(&self, proj: &Projection) -> Result<String> {
        Ok(format!(
            "You are a zero-disk-access relaxation oracle. Return ONLY a JSON object matching the schema with `ops` to reduce Tension to 0.\n\n{}",
            serde_json::to_string(proj)?
        ))
    }

    pub fn build_command_args(&self, prompt: &str) -> Vec<String> {
        let mut argv = vec![
            "-p".to_string(),
            prompt.to_string(),
            "--output-format".to_string(),
            "json".to_string(),
            "--json-schema".to_string(),
            PATCH_JSON_SCHEMA.to_string(),
            "--print-timeout".to_string(),
            format!("{}s", self.timeout.as_secs().max(1)),
            "--disable-slash-commands".to_string(),
        ];
        for arg in &self.args {
            if arg != "--disable-slash-commands" && arg != "--mode" && arg != "accept-edits" {
                argv.push(arg.clone());
            }
        }
        argv
    }
}

impl OracleRunner for AgyPatchOracle {
    fn relax(
        &self,
        branch_dir: &Path,
        tracked_files: &[PathBuf],
        intents: &[String],
        tension: &TensionSnapshot,
    ) -> Result<OracleOutcome> {
        let proj = build_patch_projection(branch_dir, tracked_files, intents, tension);
        let prompt = self.render_patch_prompt(&proj)?;
        let argv = self.build_command_args(&prompt);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let empty_dir = std::env::temp_dir().join(format!(
            "rusteron-agy-patch-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&empty_dir)?;
        struct EmptyDirGuard(PathBuf);
        impl Drop for EmptyDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = EmptyDirGuard(empty_dir.clone());

        let mut child = Command::new(&self.binary)
            .args(&argv)
            .current_dir(&empty_dir)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning agy patch oracle `{}`", self.binary))?;

        let stdout_reader = child.stdout.take().map(|stdout| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut limited = stdout.take(MAX_PATCH_STDOUT_BYTES as u64);
                let _ = limited.read_to_end(&mut buf);
                buf
            })
        });

        let grace = self.timeout + Duration::from_secs(10);
        let wait_res = wait_with_timeout(&mut child, grace);
        let stdout_bytes = stdout_reader
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        match wait_res {
            Ok(status) if status.success() => {
                // `agy --output-format json` may wrap structured output under `.structured_output` or `.result`.
                let patch: PatchPayload = serde_json::from_slice(&stdout_bytes)
                    .or_else(|_| {
                        let v: serde_json::Value = serde_json::from_slice(&stdout_bytes)?;
                        if let Some(so) = v.get("structured_output") {
                            serde_json::from_value(so.clone())
                        } else if let Some(res) = v.get("result").and_then(|r| r.as_str()) {
                            serde_json::from_str(res)
                        } else {
                            serde_json::from_value(v)
                        }
                    })
                    .map_err(|e| anyhow::anyhow!("invalid patch JSON from agy: {e}"))?;

                match apply_patch_to_dir(branch_dir, &patch) {
                    Ok(()) => Ok(OracleOutcome::Succeeded),
                    Err(e) => Ok(OracleOutcome::Failed(format!("rejected patch: {e}"))),
                }
            }
            Ok(status) => Ok(OracleOutcome::Failed(format!(
                "agy patch oracle exited with status {status}"
            ))),
            Err(e) => Ok(OracleOutcome::Failed(e.to_string())),
        }
    }
}

pub enum AnyOracle {
    Cmd(CmdOracle),
    PatchCmd(PatchCmdOracle),
    Agy(AgyOracle),
    AgyPatch(AgyPatchOracle),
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
            AnyOracle::PatchCmd(p) => p.relax(branch_dir, tracked_files, intents, tension),
            AnyOracle::Agy(a) => a.relax(branch_dir, tracked_files, intents, tension),
            AnyOracle::AgyPatch(ap) => ap.relax(branch_dir, tracked_files, intents, tension),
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
