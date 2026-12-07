use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rusteron::collapse::{
    CollapseMode, apply_diff_atomic, render_unified_diff, validate_collapse_mode,
};
use rusteron::config::{CONFIG_FILE_NAME, RusteronConfig, generate_starter_config};
use rusteron::cow::CowSuperpositionFactory;
use rusteron::field::{FieldParams, RelaxOutcome, run_relaxation_with_initial};
use rusteron::tension::{CommandTensionEvaluator, evaluate_tension_isolated};
use rusteron::watch::watch_workspace;
use rusteron::world::{list_tracked_files, merkle_hash};
use serde::Deserialize;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

#[derive(Subcommand)]
enum Commands {
    /// Creates a starter rusteron.toml auto-detecting cargo/npm/pytest
    Init,
    /// Computes Merkle hash of W and evaluates T(W, I); exits 0 iff T == 0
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
            if target.exists() {
                bail!("{} already exists", target.display());
            }
            let content = generate_starter_config(ws);
            fs::write(&target, content)?;
            println!("Created {}", target.display());
            Ok(ExitCode::from(0))
        }
        Commands::Status => {
            let cfg = RusteronConfig::load(ws)?;
            let hash = merkle_hash(ws)?;
            let timeout = Duration::from_secs(cfg.oracle.timeout_secs.max(1));
            let report = evaluate_tension_isolated(ws, &cfg.invariant, timeout, &cfg.tension)?;
            println!("W={}", &hash[..hash.len().min(12)]);
            for r in &report.results {
                let mark = if r.passed { "PASS" } else { "FAIL" };
                println!("  [{mark}] {} (weight={}, {}ms)", r.name, r.weight, r.duration_ms);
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
        } => run_relax_cmd(ws, intent, collapse.map(Into::into), parallel, oracle.as_deref()),
        Commands::Watch { collapse } => {
            let mode = collapse.map(Into::into);
            watch_workspace(ws, Duration::from_millis(750), || {
                let cfg = RusteronConfig::load(ws)?;
                let timeout = Duration::from_secs(cfg.oracle.timeout_secs.max(1));
                let report = evaluate_tension_isolated(ws, &cfg.invariant, timeout, &cfg.tension)?;
                if report.energy > 0 {
                    let _ = run_relax_cmd(ws, None, mode, None, None)?;
                }
                Ok(())
            })?;
            Ok(ExitCode::from(0))
        }
        Commands::HookStop => run_hook_stop(),
        Commands::SandboxExec { dir, cmd } => run_sandbox_exec(&dir, &cmd),
    }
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
    let report = match evaluate_tension_isolated(&ws, &cfg.invariant, timeout, &cfg.tension) {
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
    let run_id = format!(
        "run-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    );
    let cow = CowSuperpositionFactory {
        ws_hash: base_hash.clone(),
        run_id,
    };

    // Hermetic T_0: even initial tension measurement runs inside a CoW snapshot with full isolation
    // so `W` is NEVER mutated by test/build side-effects before Collapse.
    let initial = {
        use rusteron::field::SuperpositionFactory;
        let t0_branch = cow.spawn(ws, "step-0-initial")?;
        evaluate_tension_isolated(t0_branch.path(), &cfg.invariant, timeout, &cfg.tension)?
            .into_snapshot()
    };
    if initial.energy == 0 && cli_intent.is_some() {
        validate_collapse_mode(mode, false)?;
    }

    let params = FieldParams {
        max_steps: cfg.field.max_steps,
        parallel,
        intents: cfg.intent.iter().map(|i| i.description.clone()).collect(),
        cli_intent,
        tunneling: cfg.field.tunneling,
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

            match mode {
                CollapseMode::Never => Ok(ExitCode::from(0)),
                CollapseMode::Auto => {
                    apply_diff_atomic(ws, &diff, &base_hash, merkle_hash)?;
                    println!("COLLAPSED into {}", ws.display());
                    Ok(ExitCode::from(0))
                }
                CollapseMode::Ask => {
                    if confirm_collapse()? {
                        apply_diff_atomic(ws, &diff, &base_hash, merkle_hash)?;
                        println!("COLLAPSED into {}", ws.display());
                        Ok(ExitCode::from(0))
                    } else {
                        println!("DECLINED (workspace untouched)");
                        Ok(ExitCode::from(1))
                    }
                }
            }
        }
        RelaxOutcome::Stalled {
            initial_energy,
            best_energy,
            steps,
            diff,
        } => {
            println!("STALLED: T: {initial_energy} -> {best_energy} after {steps} step(s)");
            if let Some(d) = diff
                && best_energy < initial_energy
            {
                print!("{}", render_unified_diff(&d));
                match mode {
                    CollapseMode::Auto => {
                        apply_diff_atomic(ws, &d, &base_hash, merkle_hash)?;
                        println!("PARTIAL COLLAPSE applied (tension still {best_energy})");
                    }
                    CollapseMode::Ask => {
                        if confirm_collapse()? {
                            apply_diff_atomic(ws, &d, &base_hash, merkle_hash)?;
                            println!("PARTIAL COLLAPSE applied (tension still {best_energy})");
                        }
                    }
                    CollapseMode::Never => {}
                }
            }
            Ok(ExitCode::from(1))
        }
    }
}

fn confirm_collapse() -> Result<bool> {
    print!("Collapse delta into workspace? [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}
