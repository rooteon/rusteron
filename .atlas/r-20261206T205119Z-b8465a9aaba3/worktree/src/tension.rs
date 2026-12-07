use crate::field::{FailingInvariant, TensionEvaluator, TensionSnapshot};
use crate::oracle::{
    MARKER_CARRY_RESERVE, MAX_TAIL_BYTES, SecretRedactor, StreamContinuation, find_safe_chunk_split,
    find_unclosed_url_userinfo_start, is_generic_secret_env, is_llm_provider_env, redact_secrets,
    safe_common_suffix_carry, scrub_matching_env, truncate_tail, wait_with_timeout,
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
use std::io::{BufRead, BufReader, ErrorKind, Read};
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

const MAX_STREAM_LINE_BYTES: usize = 64 * 1024;
const CARRY_RESERVE: usize = 4096;

fn push_ring_bytes(ring: &mut VecDeque<u8>, bytes: &[u8], max_bytes: usize) {
    if max_bytes == 0 {
        return;
    }
    for &b in bytes {
        if ring.len() == max_bytes {
            ring.pop_front();
        }
        ring.push_back(b);
    }
}

fn utf8_safe_split_point(buf: &[u8], target: usize) -> usize {
    let mut split_at = target.min(buf.len());
    while split_at > 0 && split_at < buf.len() && (buf[split_at] & 0b1100_0000) == 0b1000_0000 {
        split_at -= 1;
    }
    if split_at == 0 {
        target.min(buf.len())
    } else {
        split_at
    }
}

fn read_with_fill_buf<R: BufRead>(
    reader: &mut R,
    mut on_chunk: impl FnMut(&[u8]) -> (usize, bool),
) -> bool {
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        };
        if avail.is_empty() {
            return true;
        }
        let (consumed, keep_reading) = on_chunk(avail);
        reader.consume(consumed);
        if !keep_reading {
            return false;
        }
    }
}

fn emit_redacted_prefix(
    redactor: &mut SecretRedactor,
    ring: &mut VecDeque<u8>,
    line_buf: &mut Vec<u8>,
    end: usize,
    has_more_same_line: bool,
    max_bytes: usize,
) -> (StreamContinuation, bool) {
    let raw = String::from_utf8_lossy(&line_buf[..end]);
    let (redacted, cont) = redactor.redact_stream_chunk(&raw, has_more_same_line);
    let ended_with_redacted = redacted.ends_with("[REDACTED]");
    push_ring_bytes(ring, redacted.as_bytes(), max_bytes);
    line_buf.drain(..end);
    (cont, ended_with_redacted)
}

fn read_redacted_bounded_tail<R: Read>(reader: R, max_bytes: usize) -> String {
    let mut buf_reader = BufReader::new(reader);
    let mut ring = VecDeque::with_capacity(max_bytes.min(8192));
    let mut redactor = SecretRedactor::new();
    let mut line_buf = Vec::new();
    let mut active_cont = StreamContinuation::None;

    loop {
        let mut hit_eof = false;

        if active_cont != StreamContinuation::None {
            if !line_buf.is_empty() {
                let n = active_cont.suppress_in_slice(&line_buf);
                line_buf.drain(..n);
            }
            if active_cont != StreamContinuation::None {
                hit_eof = read_with_fill_buf(&mut buf_reader, |avail| {
                    let n = active_cont.suppress_in_slice(avail);
                    (n, active_cont != StreamContinuation::None)
                });
                if hit_eof && line_buf.is_empty() {
                    break;
                }
            }
        }

        if line_buf.len() < MAX_STREAM_LINE_BYTES && !line_buf.ends_with(b"\n") {
            hit_eof = read_with_fill_buf(&mut buf_reader, |avail| {
                let room = MAX_STREAM_LINE_BYTES - line_buf.len();
                let window = &avail[..avail.len().min(room)];
                if let Some(nl_pos) = window.iter().position(|&b| b == b'\n') {
                    line_buf.extend_from_slice(&window[..=nl_pos]);
                    (nl_pos + 1, false)
                } else {
                    line_buf.extend_from_slice(window);
                    (window.len(), line_buf.len() < MAX_STREAM_LINE_BYTES)
                }
            });
        }

        if line_buf.is_empty() && hit_eof {
            break;
        }

        if hit_eof || line_buf.ends_with(b"\n") {
            let end = line_buf.len();
            emit_redacted_prefix(&mut redactor, &mut ring, &mut line_buf, end, false, max_bytes);
            if hit_eof {
                break;
            }
            continue;
        }

        // Giant no-newline line hit MAX_STREAM_LINE_BYTES: preserve a carry tail at a safe token
        // boundary so keys/values/PEM headers/URLs straddling byte 65536 are redacted intact.
        let valid_end = match std::str::from_utf8(&line_buf) {
            Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => e.valid_up_to(),
            _ => line_buf.len(),
        };

        if redactor.has_multiline_block() {
            let split_at = utf8_safe_split_point(
                &line_buf[..valid_end],
                valid_end.saturating_sub(MARKER_CARRY_RESERVE),
            );
            if split_at > 0 {
                (active_cont, _) = emit_redacted_prefix(
                    &mut redactor,
                    &mut ring,
                    &mut line_buf,
                    split_at,
                    true,
                    max_bytes,
                );
                continue;
            }
        }

        if let Some(split_at) = find_safe_chunk_split(&line_buf, valid_end, CARRY_RESERVE)
            && split_at > 0
        {
            (active_cont, _) = emit_redacted_prefix(
                &mut redactor,
                &mut ring,
                &mut line_buf,
                split_at,
                true,
                max_bytes,
            );
            continue;
        }

        if let Some((url_start, pass_start)) =
            find_unclosed_url_userinfo_start(&line_buf[..valid_end])
        {
            if url_start > 0 && valid_end - url_start <= MAX_STREAM_LINE_BYTES - CARRY_RESERVE {
                (active_cont, _) = emit_redacted_prefix(
                    &mut redactor,
                    &mut ring,
                    &mut line_buf,
                    url_start,
                    true,
                    max_bytes,
                );
            } else {
                let (next_cont, ended_with_redacted) = emit_redacted_prefix(
                    &mut redactor,
                    &mut ring,
                    &mut line_buf,
                    pass_start,
                    true,
                    max_bytes,
                );
                line_buf.drain(..valid_end - pass_start);
                if next_cont != StreamContinuation::None {
                    active_cont = next_cont;
                } else {
                    if !ended_with_redacted {
                        push_ring_bytes(&mut ring, b"[REDACTED]", max_bytes);
                    }
                    active_cont = StreamContinuation::UrlUserinfo;
                }
            }
            continue;
        }

        // No safe delimiter in the last CARRY_RESERVE bytes: probe raw_full and commit probe's
        // redaction output directly so straddling secrets with >256 trailing bytes never leak.
        let prev_open_dquote = redactor.is_open_dquote();
        let mut probe = redactor.clone();
        let raw_full = String::from_utf8_lossy(&line_buf[..valid_end]);
        let (redacted_full, cont_full) = probe.redact_stream_chunk(&raw_full, true);
        if cont_full != StreamContinuation::None
            || probe.has_multiline_block()
            || redacted_full.ends_with("[REDACTED]")
        {
            redactor = probe;
            active_cont = cont_full;
            push_ring_bytes(&mut ring, redacted_full.as_bytes(), max_bytes);
            line_buf.drain(..valid_end);
        } else if redacted_full != raw_full {
            let k = safe_common_suffix_carry(
                &line_buf[..valid_end],
                &redacted_full,
                MARKER_CARRY_RESERVE,
            );
            let emit_str = &redacted_full[..redacted_full.len() - k];
            push_ring_bytes(&mut ring, emit_str.as_bytes(), max_bytes);
            redactor = probe;
            redactor.sync_continuation_dquote_for_emitted(emit_str, prev_open_dquote);
            line_buf.drain(..valid_end - k);
        } else {
            let split_at = utf8_safe_split_point(
                &line_buf[..valid_end],
                valid_end.saturating_sub(MARKER_CARRY_RESERVE),
            );
            (active_cont, _) = emit_redacted_prefix(
                &mut redactor,
                &mut ring,
                &mut line_buf,
                split_at,
                true,
                max_bytes,
            );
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
                .map(|p| read_redacted_bounded_tail(p, MAX_TAIL_BYTES))
                .unwrap_or_default()
        });
        let stderr_thread = std::thread::spawn(move || {
            stderr_pipe
                .map(|p| read_redacted_bounded_tail(p, MAX_TAIL_BYTES))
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
                stderr_tail.push_str(&redact_secrets(&e.to_string()));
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

    #[test]
    fn test_evaluate_tension_isolated_redacts_oversized_pem_and_yaml_blocks() {
        let dir = TempDir::new().unwrap();
        // ~14 KB PEM block (> MAX_TAIL_BYTES * 3) + ~14 KB YAML block (> MAX_TAIL_BYTES * 3)
        let pem_line = "OVERSIZED_PEM_SECRET_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456";
        let pem_body = format!("{pem_line}\n").repeat(220);
        let yaml_line = "  OVERSIZED_YAML_SECRET_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ012345";
        let yaml_body = format!("{yaml_line}\n").repeat(220);

        let script = format!(
            "printf '%s' '-----BEGIN RSA PRIVATE KEY-----\n{pem_body}-----END RSA PRIVATE KEY-----\nPEM_TAIL_DONE\n' >&2; \
             printf '%s' 'api_key: |-\n{yaml_body}safe_after_yaml: OK_DONE\n'; exit 1"
        );
        let invs = vec![InvariantSpec {
            name: "oversized-blocks".into(),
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
        let res = &report.results[0];
        assert!(
            !res.stderr_tail.contains("OVERSIZED_PEM_SECRET"),
            "oversized PEM body leaked in stderr_tail:\n{}",
            res.stderr_tail
        );
        assert!(res.stderr_tail.contains("PEM_TAIL_DONE"));
        assert!(res.stderr_tail.len() <= MAX_TAIL_BYTES);

        assert!(
            !res.stdout_tail.contains("OVERSIZED_YAML_SECRET"),
            "oversized YAML secret leaked in stdout_tail:\n{}",
            res.stdout_tail
        );
        assert!(res.stdout_tail.contains("safe_after_yaml: OK_DONE"));
        assert!(res.stdout_tail.len() <= MAX_TAIL_BYTES);
    }

    #[test]
    fn test_s3_c4_boundary_straddling_keys_values_pem_and_adversarial_unbroken_tokens() {
        use std::io::Cursor;

        // 1a. Key split `api_k|ey=` straddling byte 65536 (with space before key)
        let prefix_with_space = format!("{} ", "A".repeat(65536 - 6));
        let key_split_spaced = format!("{prefix_with_space}api_key=\"SECRET_AT_BOUNDARY\"");
        let out_key_spaced = read_redacted_bounded_tail(Cursor::new(key_split_spaced), MAX_TAIL_BYTES);
        assert!(
            !out_key_spaced.contains("SECRET_AT_BOUNDARY"),
            "spaced key straddling 65536 leaked:\n{out_key_spaced}"
        );
        assert!(out_key_spaced.contains("api_key=\"[REDACTED]\""));

        // 1b. Key split `api_k|ey=` straddling byte 65536 (with no spaces at all)
        let prefix_no_space = format!("{}_", "A".repeat(65536 - 6));
        let key_split_unspaced = format!("{prefix_no_space}api_key=\"SECRET_AT_BOUNDARY\"");
        let out_key_unspaced =
            read_redacted_bounded_tail(Cursor::new(key_split_unspaced), MAX_TAIL_BYTES);
        assert!(
            !out_key_unspaced.contains("SECRET_AT_BOUNDARY"),
            "unspaced key straddling 65536 leaked:\n{out_key_unspaced}"
        );
        assert!(out_key_unspaced.contains("api_key=\"[REDACTED]\""));

        // 1c. Value split `api_key=MY_|SECRET` and `api_key = MY_|SECRET` straddling byte 65536
        let val_split = format!("{} api_key=MY_SECRET_BOUNDARY", "A".repeat(65536 - 12));
        let out_val_split = read_redacted_bounded_tail(Cursor::new(val_split), MAX_TAIL_BYTES);
        assert!(
            !out_val_split.contains("MY_SECRET_BOUNDARY"),
            "value straddling 65536 leaked:\n{out_val_split}"
        );
        assert!(out_val_split.ends_with("api_key=[REDACTED]"));

        let spaced_val_split = format!("{} api_key = MY_SECRET_BOUNDARY", "A".repeat(65536 - 14));
        let out_spaced_val =
            read_redacted_bounded_tail(Cursor::new(spaced_val_split), MAX_TAIL_BYTES);
        assert!(
            !out_spaced_val.contains("MY_SECRET_BOUNDARY"),
            "spaced value straddling 65536 leaked:\n{out_spaced_val}"
        );
        assert!(out_spaced_val.ends_with("api_key = [REDACTED]"));

        // 2. PEM header straddling byte 65536 with no preceding newline (both spaced and unspaced)
        for prefix in [
            format!("{} ", "A".repeat(65536 - 15)),
            "A".repeat(65536 - 14),
        ] {
            let pem_straddle = format!(
                "{prefix}-----BEGIN PRIVATE KEY-----\nPEM_STRADDLE_BODY_SECRET\n-----END PRIVATE KEY-----\nSAFE_PEM_END\n"
            );
            let out_pem = read_redacted_bounded_tail(Cursor::new(pem_straddle), MAX_TAIL_BYTES);
            assert!(
                !out_pem.contains("PEM_STRADDLE_BODY_SECRET"),
                "PEM straddling 65536 leaked:\n{out_pem}"
            );
            assert!(out_pem.contains("[REDACTED_PRIVATE_KEY]"));
            assert!(out_pem.contains("SAFE_PEM_END"));
        }

        // 3. Adversarial 70 KiB+ unbroken single tokens with zero spaces/newlines
        let huge_unbroken = format!("api_key={}TAIL_SECRET", "A".repeat(70 * 1024));
        let out_huge = read_redacted_bounded_tail(Cursor::new(huge_unbroken), MAX_TAIL_BYTES);
        assert!(
            !out_huge.contains("TAIL_SECRET"),
            "70 KiB unbroken token leaked TAIL_SECRET:\n{out_huge}"
        );
        assert_eq!(out_huge, "api_key=[REDACTED]");

        let huge_then_safe = format!("api_key={}TAIL_SECRET, safe=OK\n", "A".repeat(70 * 1024));
        let out_huge_safe =
            read_redacted_bounded_tail(Cursor::new(huge_then_safe), MAX_TAIL_BYTES);
        assert!(
            !out_huge_safe.contains("TAIL_SECRET"),
            "70 KiB unbroken token before comma leaked:\n{out_huge_safe}"
        );
        assert_eq!(out_huge_safe, "api_key=[REDACTED], safe=OK\n");

        let huge_quoted = format!("api_key=\"{}TAIL_SECRET\" ok=1\n", "A".repeat(70 * 1024));
        let out_huge_quoted =
            read_redacted_bounded_tail(Cursor::new(huge_quoted), MAX_TAIL_BYTES);
        assert!(
            !out_huge_quoted.contains("TAIL_SECRET"),
            "70 KiB quoted unbroken token leaked:\n{out_huge_quoted}"
        );
        assert_eq!(out_huge_quoted, "api_key=[REDACTED] ok=1\n");

        let bearer_straddle = format!("{} Bearer JWT_STRADDLE_SECRET", "A".repeat(65536 - 10));
        let out_bearer_straddle =
            read_redacted_bounded_tail(Cursor::new(bearer_straddle), MAX_TAIL_BYTES);
        assert!(
            !out_bearer_straddle.contains("JWT_STRADDLE_SECRET"),
            "Bearer straddling 65536 leaked:\n{out_bearer_straddle}"
        );
        assert!(out_bearer_straddle.ends_with("Bearer [REDACTED]"));

        let huge_bearer = format!("Bearer {}TAIL_SECRET", "A".repeat(70 * 1024));
        let out_huge_bearer =
            read_redacted_bounded_tail(Cursor::new(huge_bearer), MAX_TAIL_BYTES);
        assert!(
            !out_huge_bearer.contains("TAIL_SECRET"),
            "70 KiB unbroken Bearer leaked:\n{out_huge_bearer}"
        );
        assert_eq!(out_huge_bearer, "Bearer [REDACTED]");
    }

    #[test]
    fn test_s1_s3_c4_c5_stream_probe_url_userinfo_and_json_dquote_continuations() {
        use std::io::Cursor;

        // 1. Secret at byte 65274 followed by >256 non-delimiter trailing bytes
        let slash_kv = format!(
            "{}/password=\"MY_SECRET\"/tail{}\n",
            "A".repeat(65274),
            "X".repeat(300)
        );
        let out_slash_kv = read_redacted_bounded_tail(Cursor::new(slash_kv), MAX_TAIL_BYTES);
        assert!(
            !out_slash_kv.contains("MY_SECRET"),
            "straddling password with >256 trailing bytes leaked:\n{out_slash_kv}"
        );
        assert!(out_slash_kv.contains("/password=\"[REDACTED]\"/tail"));

        // 2. Inline AKIA token at byte 65270 followed by >256 non-delimiter trailing bytes
        let slash_akia = format!(
            "{}/AKIAIOSFODNN7EXAMPLE/safe{}\n",
            "A".repeat(65270),
            "X".repeat(300)
        );
        let out_slash_akia = read_redacted_bounded_tail(Cursor::new(slash_akia), MAX_TAIL_BYTES);
        assert!(
            !out_slash_akia.contains("AKIAIOSFODNN7EXAMPLE"),
            "straddling AKIA token with >256 trailing bytes leaked:\n{out_slash_akia}"
        );
        assert!(out_slash_akia.contains("/[REDACTED]/safe"));

        // 3. Unclosed URL userinfo straddling 65536 and giant >60 KiB URL password
        let url_straddle = format!(
            "{}https://admin:{}@db.example.com\n",
            "A".repeat(65250),
            "S".repeat(300)
        );
        let out_url_straddle =
            read_redacted_bounded_tail(Cursor::new(url_straddle), MAX_TAIL_BYTES);
        assert!(
            !out_url_straddle.contains("SSSS"),
            "straddling URL password leaked:\n{out_url_straddle}"
        );
        assert!(out_url_straddle.ends_with("https://admin:[REDACTED]@db.example.com\n"));

        let url_mid = format!(
            "{} https://u:{}@h\n",
            "A".repeat(61000),
            "B".repeat(5000)
        );
        let out_url_mid = read_redacted_bounded_tail(Cursor::new(url_mid), MAX_TAIL_BYTES);
        assert!(
            !out_url_mid.contains("BBBB"),
            "5 KiB URL password leaked:\n{out_url_mid}"
        );
        assert!(out_url_mid.ends_with(" https://[REDACTED]@h\n"));

        let url_giant = format!("https://u:{}@giant.example.com\n", "G".repeat(70 * 1024));
        let out_url_giant = read_redacted_bounded_tail(Cursor::new(url_giant), MAX_TAIL_BYTES);
        assert!(
            !out_url_giant.contains("GGGG"),
            "70 KiB URL password leaked:\n{out_url_giant}"
        );
        assert_eq!(out_url_giant, "https://u:[REDACTED]@giant.example.com\n");

        // UnquotedToken stops at `)` using oracle::is_inline_token_delim
        let paren_unquoted = format!("(api_key={}) safe=ok\n", "A".repeat(70 * 1024));
        let out_paren = read_redacted_bounded_tail(Cursor::new(paren_unquoted), MAX_TAIL_BYTES);
        assert_eq!(out_paren, "(api_key=[REDACTED]) safe=ok\n");

        // 4. C4/S3: 66 KiB embedded KV inside JSON string preserves closing quote for next line
        let json_kv_giant = format!(
            "{{\"msg\": \"api_key={}\", \"tokens\": [\n  \"LEAK_SECRET\"\n]}}\n",
            "A".repeat(66000)
        );
        let out_json_kv = read_redacted_bounded_tail(Cursor::new(json_kv_giant), MAX_TAIL_BYTES);
        assert!(
            !out_json_kv.contains("AAAA"),
            "66 KiB JSON KV value leaked:\n{out_json_kv}"
        );
        assert!(
            !out_json_kv.contains("LEAK_SECRET"),
            "LEAK_SECRET on subsequent line leaked:\n{out_json_kv}"
        );

        // 5. S3: 66 KiB Bearer token inside JSON string preserves closing quote for next line
        let json_bearer_giant = format!(
            "{{\"msg\": \"Bearer {}\", \"api_key2\": [\n  \"SEC3\"\n]}}\n",
            "A".repeat(66000)
        );
        let out_json_bearer =
            read_redacted_bounded_tail(Cursor::new(json_bearer_giant), MAX_TAIL_BYTES);
        assert!(
            !out_json_bearer.contains("AAAA"),
            "66 KiB JSON Bearer token leaked:\n{out_json_bearer}"
        );
        assert!(
            !out_json_bearer.contains("SEC3"),
            "SEC3 on subsequent line leaked:\n{out_json_bearer}"
        );
    }
}
