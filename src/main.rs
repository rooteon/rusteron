use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rusteron::collapse::{
    CollapseMode, WorkspaceDiff, render_unified_diff, validate_collapse_mode,
};
use rusteron::config::{CONFIG_FILE_NAME, RusteronConfig, generate_starter_config};
use rusteron::cow::{CowSuperpositionFactory, next_run_id};
use rusteron::field::{
    FieldParams, RelaxOutcome, run_relaxation_with_initial, sorted_failing_from_snapshot,
};
use rusteron::gate::{
    TransitionProposal, commit_transition, confirm_prompt, crystallize_session, evaluate_in_probe,
    invariant_pairs, revert_head, verify_node,
};
use rusteron::lattice::{LatticeError, LatticeStore};
use rusteron::session;
use rusteron::tension::CommandTensionEvaluator;
use rusteron::watch::watch_workspace;
use rusteron::world::{law_hash, list_tracked_files, merkle_hash};
use serde::Deserialize;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(
    name = "rusteron",
    version,
    about = "Equilibrium Field Kernel for workspaces (W, I, T(W,I), CoW relax -> collapse)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliCollapse {
    Ask,
    Auto,
    Never,
}

impl From<CliCollapse> for CollapseMode {
    fn from(c: CliCollapse) -> Self {
        match c {
            CliCollapse::Ask => CollapseMode::Ask,
            CliCollapse::Auto => CollapseMode::Auto,
            CliCollapse::Never => CollapseMode::Never,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliRevertCollapse {
    Ask,
    Never,
}

impl From<CliRevertCollapse> for CollapseMode {
    fn from(c: CliRevertCollapse) -> Self {
        match c {
            CliRevertCollapse::Ask => CollapseMode::Ask,
            CliRevertCollapse::Never => CollapseMode::Never,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Creates a starter rusteron.toml auto-detecting cargo/npm/pytest
    Init,
    /// Computes Merkle hash of W and evaluates T(W, I) inside a CoW probe; exits 0 iff T == 0
    Status,
    /// Runs one equilibrium convergence cycle inside isolated CoW superpositions
    Relax {
        #[arg(long)]
        intent: Option<String>,
        #[arg(long, value_enum)]
        collapse: Option<CliCollapse>,
        #[arg(long)]
        parallel: Option<usize>,
        #[arg(long)]
        oracle: Option<String>,
    },
    /// Watches W and rusteron.toml; triggers relax whenever T(W, I) > 0
    Watch {
        #[arg(long, value_enum)]
        collapse: Option<CliCollapse>,
    },
    /// Opens an isolated CoW session worktree for external agents or shell edits
    Open {
        #[arg(long)]
        json: bool,
    },
    /// Lists active CoW sessions for the current workspace
    Sessions,
    /// Evaluates W + delta from a session inside a CoW probe and commits if accepted
    Crystallize {
        id: String,
        #[arg(long, value_enum)]
        collapse: Option<CliCollapse>,
        #[arg(long)]
        amend_law: bool,
    },
    /// Discards an active CoW session without modifying W
    Discard { id: String },
    /// Reaps stale CoW sessions and abandoned run branches across cache roots
    Gc {
        #[arg(long, default_value_t = 86400)]
        max_age_secs: u64,
    },
    /// Shows sealed lattice state transitions recorded in .rusteron
    Log {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Unitarity rollback of HEAD transition (with post-image and protect verification)
    Revert {
        id: Option<String>,
        #[arg(long)]
        amend_law: bool,
        #[arg(long, value_enum, default_value_t = CliRevertCollapse::Ask)]
        collapse: CliRevertCollapse,
    },
    /// Reconstructs state transitions from HEAD and replays T(W_before) -> T(W_after)
    Verify {
        id: Option<String>,
        #[arg(long)]
        allow_unsafe_replay: bool,
    },
    /// Antigravity Stop-hook receptor: silent when T==0 or no rusteron.toml, blocks stop when T>0
    HookStop,
    /// Internal helper: applies Linux Landlock write-gate inside an unshare netns and execs `sh -c`.
    #[command(hide = true)]
    SandboxExec {
        dir: PathBuf,
        #[arg(allow_hyphen_values = true)]
        cmd: String,
    },
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct StopHookInput {
    #[serde(default)]
    cwd: Option<PathBuf>,
    #[serde(default)]
    workspace_paths: Vec<PathBuf>,
    #[serde(default)]
    termination_reason: String,
    #[serde(default)]
    continuation_active: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cwd = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    match run(cli, &cwd) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli, ws: &Path) -> Result<ExitCode> {
    match cli.command {
        Commands::Init => {
            let target = ws.join(CONFIG_FILE_NAME);
            match fs::symlink_metadata(&target) {
                Ok(_) => bail!("{} already exists", target.display()),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let content = generate_starter_config(ws);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)?;
            file.write_all(content.as_bytes())?;
            println!("Created {}", target.display());
            Ok(ExitCode::from(0))
        }
        Commands::Status => {
            let cfg = RusteronConfig::load(ws)?;
            let hash = merkle_hash(ws)?;
            let timeout = Duration::from_secs(cfg.oracle.timeout_secs.max(1));
            let report = evaluate_in_probe(ws, &cfg.invariant, timeout, &cfg.tension)?;
            println!("W={}", &hash[..hash.len().min(12)]);
            for r in &report.results {
                let mark = if r.passed { "PASS" } else { "FAIL" };
                println!(
                    "  [{mark}] {} (weight={}, {}ms)",
                    r.name, r.weight, r.duration_ms
                );
            }
            if report.energy == 0 {
                println!("EQUILIBRIUM (T=0)");
                Ok(ExitCode::from(0))
            } else {
                println!("TENSION (T={})", report.energy);
                Ok(ExitCode::from(1))
            }
        }
        Commands::Relax {
            intent,
            collapse,
            parallel,
            oracle,
        } => run_relax_cmd(
            ws,
            intent,
            collapse.map(Into::into),
            parallel,
            oracle.as_deref(),
        ),
        Commands::Watch { collapse } => {
            let mode = collapse.map(Into::into);
            watch_workspace(ws, Duration::from_millis(750), || {
                let cfg = RusteronConfig::load(ws)?;
                let timeout = Duration::from_secs(cfg.oracle.timeout_secs.max(1));
                let report = evaluate_in_probe(ws, &cfg.invariant, timeout, &cfg.tension)?;
                if report.energy > 0 {
                    let _ = run_relax_cmd(ws, None, mode, None, None)?;
                }
                Ok(())
            })?;
            Ok(ExitCode::from(0))
        }
        Commands::Open { json } => {
            let (manifest, work_dir) = session::open(ws)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "id": manifest.id,
                        "workspace": manifest.workspace,
                        "work_dir": work_dir,
                        "base_hash": manifest.base_hash,
                    })
                );
            } else {
                println!("id: {}", manifest.id);
                println!("work_dir: {}", work_dir.display());
            }
            Ok(ExitCode::from(0))
        }
        Commands::Sessions => {
            let sessions = session::list(ws)?;
            if sessions.is_empty() {
                println!("(no active sessions)");
            } else {
                for (m, work_dir) in sessions {
                    println!(
                        "{}\t{}\t{}\t{}",
                        m.id,
                        &m.base_hash[..m.base_hash.len().min(12)],
                        work_dir.display(),
                        m.created_ms
                    );
                }
            }
            Ok(ExitCode::from(0))
        }
        Commands::Crystallize {
            id,
            collapse,
            amend_law,
        } => crystallize_session(ws, &id, collapse.map(Into::into), amend_law),
        Commands::Discard { id } => {
            session::discard(ws, &id)?;
            println!("Discarded session {id}");
            Ok(ExitCode::from(0))
        }
        Commands::Gc { max_age_secs } => {
            let reaped = session::gc(max_age_secs)?;
            println!("Reaped {reaped} stale cache entry(ies)");
            Ok(ExitCode::from(0))
        }
        Commands::Log { limit } => run_log_cmd(ws, limit),
        Commands::Revert {
            id,
            amend_law,
            collapse,
        } => revert_head(ws, id.as_deref(), amend_law, collapse.into()),
        Commands::Verify {
            id,
            allow_unsafe_replay,
        } => verify_node(ws, id.as_deref(), allow_unsafe_replay),
        Commands::HookStop => run_hook_stop(),
        Commands::SandboxExec { dir, cmd } => run_sandbox_exec(&dir, &cmd),
    }
}

fn run_log_cmd(ws: &Path, limit: usize) -> Result<ExitCode> {
    let store = match LatticeStore::open_existing(ws) {
        Ok(Some(s)) => s,
        Ok(None) => {
            println!("(no lattice history)");
            return Ok(ExitCode::from(0));
        }
        Err(LatticeError::Tampered(msg)) => {
            println!("TAMPERED: {msg}");
            return Ok(ExitCode::from(1));
        }
        Err(e) => return Err(anyhow::anyhow!(e)),
    };

    let nodes = match store.log(limit) {
        Ok(n) => n,
        Err(LatticeError::Tampered(msg)) => {
            println!("TAMPERED: {msg}");
            return Ok(ExitCode::from(1));
        }
        Err(e) => return Err(anyhow::anyhow!(e)),
    };

    if nodes.is_empty() {
        println!("(no lattice history)");
    } else {
        for node in nodes {
            let law = if node.law_before == node.law_after {
                "same"
            } else {
                "amended"
            };
            println!(
                "{}\tE:{}->{}\tlaw:{}\t{}",
                &node.id[..node.id.len().min(12)],
                node.energy_before,
                node.energy_after,
                law,
                node.timestamp_ms
            );
        }
    }
    Ok(ExitCode::from(0))
}

fn run_sandbox_exec(dir: &Path, cmd: &str) -> Result<ExitCode> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dir, cmd);
        bail!("sandbox-exec requires Linux Landlock; refusing to run unsandboxed");
    }

    #[cfg(target_os = "linux")]
    {
        rusteron::tension::apply_landlock_write_gate(dir)?;

        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new("sh")
            .args(["-c", cmd])
            .current_dir(dir)
            .exec();
        Err(anyhow::anyhow!("exec sh failed: {err}"))
    }
}

fn run_hook_stop() -> Result<ExitCode> {
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    let input: StopHookInput = serde_json::from_str(&raw).unwrap_or_default();

    // Never loop on forced continuations or override user cancel / errors.
    if input.continuation_active || input.termination_reason != "NO_TOOL_CALL" {
        println!("{{}}");
        return Ok(ExitCode::from(0));
    }

    let candidate_ws = input
        .cwd
        .filter(|p| p.join(CONFIG_FILE_NAME).exists())
        .or_else(|| {
            input
                .workspace_paths
                .into_iter()
                .find(|p| p.join(CONFIG_FILE_NAME).exists())
        });

    let Some(ws) = candidate_ws else {
        println!("{{}}");
        return Ok(ExitCode::from(0));
    };

    let Ok(cfg) = RusteronConfig::load(&ws) else {
        println!("{{}}");
        return Ok(ExitCode::from(0));
    };

    let timeout = Duration::from_secs(cfg.oracle.timeout_secs.clamp(1, 25));
    let report = match evaluate_in_probe(&ws, &cfg.invariant, timeout, &cfg.tension) {
        Ok(r) => r,
        Err(e) => {
            let out = serde_json::json!({
                "decision": "continue",
                "reason": format!("Equilibrium gate (rusteron): failed to evaluate invariants ({e:#}).")
            });
            println!("{out}");
            return Ok(ExitCode::from(0));
        }
    };

    if report.energy == 0 {
        println!("{{}}");
    } else {
        let failed_names: Vec<String> = report
            .results
            .iter()
            .filter(|r| !r.passed)
            .map(|r| format!("{} (weight={})", r.name, r.weight))
            .collect();
        let reason = format!(
            "Equilibrium gate (rusteron): T={} — failing invariants: {}. Fix these before stopping.",
            report.energy,
            failed_names.join(", ")
        );
        let out = serde_json::json!({
            "decision": "continue",
            "reason": reason
        });
        println!("{out}");
    }

    Ok(ExitCode::from(0))
}

struct RelaxCollapseCtx<'a> {
    ws: &'a Path,
    cfg: &'a RusteronConfig,
    base_hash: &'a str,
    invariants_before: &'a [(String, String)],
    energy_before: u64,
    failing_before: &'a [(String, String)],
    mode: CollapseMode,
}

fn commit_relax_proposal(
    ctx: &RelaxCollapseCtx<'_>,
    energy_after: u64,
    failing_after: &[(String, String)],
    diff: &WorkspaceDiff,
) -> Result<()> {
    let law_before = law_hash(ctx.ws, &ctx.cfg.field.protect)?;
    let proposal = TransitionProposal {
        workspace: ctx.ws,
        base_hash: ctx.base_hash,
        law_before: &law_before,
        law_after: &law_before,
        allow_amend_law: false,
        protect_before: &ctx.cfg.field.protect,
        invariants_before: ctx.invariants_before,
        energy_before: ctx.energy_before,
        energy_after,
        failing_before: ctx.failing_before,
        failing_after,
        delta: diff,
        mode: ctx.mode,
    };
    commit_transition(&proposal)?;
    Ok(())
}

fn run_relax_cmd(
    ws: &Path,
    cli_intent: Option<String>,
    collapse_override: Option<CollapseMode>,
    parallel_override: Option<usize>,
    oracle_override: Option<&str>,
) -> Result<ExitCode> {
    let cfg = RusteronConfig::load(ws)?;
    let mode = collapse_override.unwrap_or(cfg.field.collapse);
    let parallel = parallel_override.unwrap_or(cfg.field.parallel);
    if parallel == 0 || parallel > 4 {
        bail!("--parallel must be in 1..=4 (got {parallel})");
    }
    let base_hash = merkle_hash(ws)?;
    let timeout = Duration::from_secs(cfg.oracle.timeout_secs.max(1));

    let tension_eval = CommandTensionEvaluator {
        invariants: cfg.invariant.clone(),
        timeout,
        isolation: cfg.tension.clone(),
    };

    let oracle = cfg.build_oracle(oracle_override)?;
    let cow = CowSuperpositionFactory {
        ws_hash: base_hash.clone(),
        run_id: next_run_id(),
    };

    // Hermetic T_0: initial tension measurement runs inside a disposable CoW clone.
    let initial = evaluate_in_probe(ws, &cfg.invariant, timeout, &cfg.tension)?.into_snapshot();
    if initial.energy == 0 && cli_intent.is_some() {
        validate_collapse_mode(mode, false)?;
    }

    let initial_energy = initial.energy;
    let initial_failing = sorted_failing_from_snapshot(&initial);
    let inv_before = invariant_pairs(&cfg.invariant);
    let collapse_ctx = RelaxCollapseCtx {
        ws,
        cfg: &cfg,
        base_hash: &base_hash,
        invariants_before: &inv_before,
        energy_before: initial_energy,
        failing_before: &initial_failing,
        mode,
    };

    let params = FieldParams {
        max_steps: cfg.field.max_steps,
        parallel,
        intents: cfg.intent.iter().map(|i| i.description.clone()).collect(),
        cli_intent,
        tunneling: cfg.field.tunneling,
        protect: cfg.field.protect.clone(),
    };

    let outcome = run_relaxation_with_initial(
        ws,
        &params,
        initial,
        &cow,
        &tension_eval,
        &oracle,
        &list_tracked_files,
    )?;

    match outcome {
        RelaxOutcome::AlreadyEquilibrium { .. } => {
            println!("EQUILIBRIUM (T=0)");
            Ok(ExitCode::from(0))
        }
        RelaxOutcome::Converged {
            initial_energy,
            final_energy,
            steps,
            diff,
            strict_decrease,
        } => {
            validate_collapse_mode(mode, strict_decrease)?;
            println!(
                "CONVERGED: T: {initial_energy} -> {final_energy} ({steps} step(s), {} file(s), {} changed line(s))",
                diff.changes.len(),
                diff.changed_lines
            );
            print!("{}", render_unified_diff(&diff));

            let should_commit = match mode {
                CollapseMode::Auto => true,
                CollapseMode::Ask => {
                    if confirm_prompt("Collapse delta into workspace? [y/N]")? {
                        true
                    } else {
                        println!("DECLINED (workspace untouched)");
                        return Ok(ExitCode::from(1));
                    }
                }
                CollapseMode::Never => false,
            };
            if should_commit {
                commit_relax_proposal(&collapse_ctx, final_energy, &[], &diff)?;
                println!("COLLAPSED into {}", ws.display());
            }
            Ok(ExitCode::from(0))
        }
        RelaxOutcome::Stalled {
            initial_energy,
            best_energy,
            steps,
            diff,
            best_failing,
        } => {
            println!("STALLED: T: {initial_energy} -> {best_energy} after {steps} step(s)");
            if let Some(d) = diff
                && best_energy < initial_energy
            {
                print!("{}", render_unified_diff(&d));
                let should_commit = match mode {
                    CollapseMode::Auto => true,
                    CollapseMode::Ask => confirm_prompt("Collapse delta into workspace? [y/N]")?,
                    CollapseMode::Never => false,
                };
                if should_commit {
                    commit_relax_proposal(&collapse_ctx, best_energy, &best_failing, &d)?;
                    println!("PARTIAL COLLAPSE applied (tension still {best_energy})");
                }
            }
            Ok(ExitCode::from(1))
        }
    }
}
