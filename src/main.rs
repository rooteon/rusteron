use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rusteron::collapse::{
    CollapseMode, apply_diff_atomic, render_unified_diff, validate_collapse_mode,
};
use rusteron::config::{CONFIG_FILE_NAME, RusteronConfig, generate_starter_config};
use rusteron::cow::CowSuperpositionFactory;
use rusteron::field::{FieldParams, RelaxOutcome, run_relaxation_with_initial};
use rusteron::tension::{CommandTensionEvaluator, evaluate_tension};
use rusteron::watch::watch_workspace;
use rusteron::world::{list_tracked_files, merkle_hash};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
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
            let report = evaluate_tension(ws, &cfg.invariant, timeout)?;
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
                let report = evaluate_tension(ws, &cfg.invariant, timeout)?;
                if report.energy > 0 {
                    let _ = run_relax_cmd(ws, None, mode, None, None)?;
                }
                Ok(())
            })?;
            Ok(ExitCode::from(0))
        }
    }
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
    };

    // Single T_0 evaluation reused directly by run_relaxation_with_initial.
    let initial = evaluate_tension(ws, &cfg.invariant, timeout)?.into_snapshot();
    if initial.energy == 0 && cli_intent.is_some() {
        validate_collapse_mode(mode, false)?;
    }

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

    let params = FieldParams {
        max_steps: cfg.field.max_steps,
        parallel,
        intents: cfg.intent.iter().map(|i| i.description.clone()).collect(),
        cli_intent,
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
