use anyhow::{Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use rusteron::collapse::CollapseMode;
use rusteron::config::{CONFIG_FILE_NAME, generate_starter_config};
use rusteron::gate::{
    ConfirmationPrompt, CrystallizeOutcome, RevertOutcome, VerifyOutcome, crystallize_session,
    evaluate_status, revert_head, show_node, verify_node,
};
use rusteron::lattice::{LatticeError, LatticeStore};
use rusteron::session;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "rusteron",
    version,
    about = "Sovereign proof-carrying reality kernel for workspaces (W, L, T, CoW -> Crystallize -> Verify)"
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
    /// Evaluates W, L, and T(W, L) inside a hermetic CoW probe; exits 0 iff T == 0
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Opens an isolated CoW session worktree
    Open {
        #[arg(long)]
        json: bool,
    },
    /// Lists active CoW sessions for the current workspace
    Sessions {
        #[arg(long)]
        json: bool,
    },
    /// Evaluates W + delta from a session inside a CoW probe and commits a sealed StateNode
    Crystallize {
        id: String,
        #[arg(long, value_enum)]
        collapse: Option<CliCollapse>,
        #[arg(long)]
        amend_law: bool,
        #[arg(short = 'm', long)]
        message: Option<String>,
    },
    /// Discards an active CoW session without modifying W
    Discard { id: String },
    /// Shows sealed lattice state transitions recorded in .rusteron
    Log {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Shows a sealed StateNode receipt and its unified diff
    Show {
        id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Reconstructs state transitions from HEAD and replays T(W_before) -> T(W_after)
    Verify {
        id: Option<String>,
        #[arg(long)]
        allow_unsafe_replay: bool,
    },
    /// Unitarity rollback of HEAD transition (with post-image and protect verification)
    Revert {
        id: Option<String>,
        #[arg(long)]
        amend_law: bool,
        #[arg(long, value_enum, default_value_t = CliRevertCollapse::Ask)]
        collapse: CliRevertCollapse,
    },
    /// Recovers pending WAL, reaps stale CoW sessions/runs, and prunes orphaned objects
    Gc {
        #[arg(long, default_value_t = 86400)]
        max_age_secs: u64,
    },
    /// Internal helper: applies Linux Landlock write-gate and execs `sh -c`
    #[command(hide = true)]
    SandboxExec {
        dir: PathBuf,
        #[arg(allow_hyphen_values = true)]
        cmd: String,
    },
}

fn confirm_stdin(prompt: &ConfirmationPrompt) -> Result<bool> {
    match prompt {
        ConfirmationPrompt::LawExec { toml_diff } => {
            println!("Modified {CONFIG_FILE_NAME} detected:\n{toml_diff}");
            ask_yn("Execute invariants from modified rusteron.toml? [y/N]")
        }
        ConfirmationPrompt::Commit {
            diff,
            energy_before,
            energy_after,
            law_changed,
        } => {
            print!("{diff}");
            println!(
                "Transition ready (T: {energy_before} -> {energy_after}, law: {})",
                if *law_changed { "amended" } else { "same" }
            );
            ask_yn("Collapse changes into workspace? [y/N]")
        }
        ConfirmationPrompt::Revert {
            node_id,
            inverse_diff,
            law_changed,
        } => {
            print!("{inverse_diff}");
            println!(
                "Ready to revert {} (law: {})",
                &node_id[..12],
                if *law_changed { "amended" } else { "same" }
            );
            ask_yn("Revert HEAD transition in workspace? [y/N]")
        }
    }
}

fn ask_yn(prompt: &str) -> Result<bool> {
    print!("{prompt} ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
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
        Commands::Status { json } => {
            let outcome = evaluate_status(ws)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!(
                    "W={} L={}",
                    &outcome.world_hash[..outcome.world_hash.len().min(12)],
                    &outcome.law_hash[..outcome.law_hash.len().min(12)],
                );
                for r in &outcome.report.results {
                    let mark = if r.passed { "PASS" } else { "FAIL" };
                    println!("  [{mark}] {} (weight={}, {}ms)", r.name, r.weight, r.duration_ms);
                }
                if outcome.report.energy == 0 {
                    println!("EQUILIBRIUM (T=0)");
                } else {
                    println!("TENSION (T={})", outcome.report.energy);
                }
            }
            Ok(ExitCode::from(u8::from(outcome.report.energy != 0)))
        }
        Commands::Open { json } => {
            let (manifest, work_dir) = session::open(ws)?;
            if json {
                #[derive(Serialize)]
                struct OpenJson<'a> {
                    id: &'a str,
                    workspace: &'a Path,
                    work_dir: &'a Path,
                    base_hash: &'a str,
                }
                println!(
                    "{}",
                    serde_json::to_string(&OpenJson {
                        id: &manifest.id,
                        workspace: &manifest.workspace,
                        work_dir: &work_dir,
                        base_hash: &manifest.base_hash,
                    })?
                );
            } else {
                println!("Session: {}", manifest.id);
                println!("Workdir: {}", work_dir.display());
            }
            Ok(ExitCode::from(0))
        }
        Commands::Sessions { json } => {
            let entries = session::list(ws)?;
            if json {
                #[derive(Serialize)]
                struct SessItem<'a> {
                    id: &'a str,
                    base_hash: &'a str,
                    work_dir: &'a Path,
                    created_ms: u128,
                }
                let items: Vec<_> = entries
                    .iter()
                    .map(|(m, w)| SessItem {
                        id: &m.id,
                        base_hash: &m.base_hash,
                        work_dir: w,
                        created_ms: m.created_ms,
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if entries.is_empty() {
                println!("(no active sessions)");
            } else {
                for (manifest, work_dir) in entries {
                    println!(
                        "{}\t{}\t{}\t{}",
                        manifest.id,
                        &manifest.base_hash[..manifest.base_hash.len().min(12)],
                        work_dir.display(),
                        manifest.created_ms
                    );
                }
            }
            Ok(ExitCode::from(0))
        }
        Commands::Crystallize {
            id,
            collapse,
            amend_law,
            message,
        } => {
            match crystallize_session(
                ws,
                &id,
                collapse.map(Into::into),
                amend_law,
                message.as_deref(),
                confirm_stdin,
            )? {
                CrystallizeOutcome::Committed { node, .. } => {
                    println!(
                        "CRYSTALLIZED {} (T: {} -> {}, law: {})",
                        &node.id[..12],
                        node.energy_before,
                        node.energy_after,
                        if node.law_before != node.law_after {
                            "amended"
                        } else {
                            "same"
                        }
                    );
                    Ok(ExitCode::from(0))
                }
                CrystallizeOutcome::DryRunAccepted {
                    diff_text,
                    energy_before,
                    energy_after,
                    law_changed,
                } => {
                    print!("{diff_text}");
                    println!(
                        "DRY-RUN ACCEPTED (T: {energy_before} -> {energy_after}, law: {}; session kept open)",
                        if law_changed { "amended" } else { "same" }
                    );
                    Ok(ExitCode::from(0))
                }
                CrystallizeOutcome::Rejected { reason } => {
                    println!("GATE REJECTED: {reason}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        Commands::Discard { id } => {
            session::discard(ws, &id)?;
            println!("Discarded session {id}");
            Ok(ExitCode::from(0))
        }
        Commands::Log { limit, json } => run_log_cmd(ws, limit, json),
        Commands::Show { id, json } => match show_node(ws, id.as_deref()) {
            Ok(out) => {
                if json {
                    #[derive(Serialize)]
                    struct ShowJson<'a> {
                        node: &'a rusteron::lattice::StateNode,
                        diff: &'a str,
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&ShowJson {
                            node: &out.node,
                            diff: &out.diff_text,
                        })?
                    );
                } else {
                    println!("Node: {}", out.node.id);
                    if let Some(p) = &out.node.parent {
                        println!("Parent: {p}");
                    }
                    if let Some(m) = &out.node.message {
                        println!("Message: {m}");
                    }
                    println!(
                        "Energy: {} -> {} (law: {})",
                        out.node.energy_before,
                        out.node.energy_after,
                        if out.node.law_before != out.node.law_after {
                            "amended"
                        } else {
                            "same"
                        }
                    );
                    print!("{}", out.diff_text);
                }
                Ok(ExitCode::from(0))
            }
            Err(LatticeError::Tampered(msg)) => {
                println!("TAMPERED: {msg}");
                Ok(ExitCode::from(1))
            }
            Err(e) => Err(anyhow::anyhow!(e)),
        },
        Commands::Verify {
            id,
            allow_unsafe_replay,
        } => match verify_node(ws, id.as_deref(), allow_unsafe_replay)? {
            VerifyOutcome::Verified { node, hops } => {
                println!(
                    "VERIFIED {} (hops: {hops}, T: {} -> {}, law: {})",
                    &node.id[..12],
                    node.energy_before,
                    node.energy_after,
                    if node.law_before != node.law_after {
                        "amended"
                    } else {
                        "same"
                    }
                );
                Ok(ExitCode::from(0))
            }
            VerifyOutcome::Tampered { reason } => {
                println!("TAMPERED: {reason}");
                Ok(ExitCode::from(1))
            }
        },
        Commands::Revert {
            id,
            amend_law,
            collapse,
        } => match revert_head(ws, id.as_deref(), amend_law, collapse.into(), confirm_stdin)? {
            RevertOutcome::Reverted {
                reverted_id,
                new_head,
                ..
            } => {
                println!(
                    "REVERTED {} (HEAD -> {})",
                    &reverted_id[..12],
                    new_head
                        .as_deref()
                        .map(|p| &p[..12])
                        .unwrap_or("(none)")
                );
                Ok(ExitCode::from(0))
            }
            RevertOutcome::DryRun {
                node_id,
                inverse_diff,
            } => {
                print!("{inverse_diff}");
                println!("DRY-RUN (revert of {} not applied; workspace untouched)", &node_id[..12]);
                Ok(ExitCode::from(0))
            }
            RevertOutcome::Rejected { reason } => {
                println!("GATE REJECTED: {reason}");
                Ok(ExitCode::from(1))
            }
            RevertOutcome::Tampered { reason } => {
                println!("TAMPERED: {reason}");
                Ok(ExitCode::from(1))
            }
        },
        Commands::Gc { max_age_secs } => {
            let reaped_cache = session::gc(max_age_secs)?;
            let reaped_objects = match LatticeStore::open_existing(ws) {
                Ok(Some(store)) => store.gc_unreferenced(ws)?,
                Ok(None) => 0,
                Err(LatticeError::Tampered(msg)) => {
                    println!("TAMPERED: {msg}");
                    return Ok(ExitCode::from(1));
                }
                Err(e) => return Err(anyhow::anyhow!(e)),
            };
            println!(
                "Reaped {reaped_cache} cache entry/entries and {reaped_objects} lattice object(s)"
            );
            Ok(ExitCode::from(0))
        }
        Commands::SandboxExec { dir, cmd } => run_sandbox_exec(&dir, &cmd),
    }
}

fn run_log_cmd(ws: &Path, limit: usize, json: bool) -> Result<ExitCode> {
    let store = match LatticeStore::open_existing(ws) {
        Ok(Some(s)) => s,
        Ok(None) => {
            if json {
                println!("[]");
            } else {
                println!("(no lattice history)");
            }
            return Ok(ExitCode::from(0));
        }
        Err(LatticeError::Tampered(msg)) => {
            println!("TAMPERED: {msg}");
            return Ok(ExitCode::from(1));
        }
        Err(e) => return Err(anyhow::anyhow!(e)),
    };

    match store.has_journal() {
        Ok(true) => {
            println!("TAMPERED: unrecovered WAL .rusteron/JOURNAL present (run `rusteron gc`)");
            return Ok(ExitCode::from(1));
        }
        Ok(false) => {}
        Err(LatticeError::Tampered(msg)) => {
            println!("TAMPERED: {msg}");
            return Ok(ExitCode::from(1));
        }
        Err(e) => return Err(anyhow::anyhow!(e)),
    }

    match store.log(limit) {
        Ok(nodes) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&nodes)?);
            } else if nodes.is_empty() {
                println!("(no lattice history)");
            } else {
                for n in nodes {
                    let law_tag = if n.law_before != n.law_after {
                        "amended"
                    } else {
                        "same"
                    };
                    let msg = n.message.as_deref().unwrap_or("");
                    if msg.is_empty() {
                        println!(
                            "{}\tE:{}->{}\tlaw:{law_tag}\t{}",
                            &n.id[..12],
                            n.energy_before,
                            n.energy_after,
                            n.timestamp_ms
                        );
                    } else {
                        println!(
                            "{}\tE:{}->{}\tlaw:{law_tag}\t{}\t{}",
                            &n.id[..12],
                            n.energy_before,
                            n.energy_after,
                            n.timestamp_ms,
                            msg
                        );
                    }
                }
            }
            Ok(ExitCode::from(0))
        }
        Err(LatticeError::Tampered(msg)) => {
            println!("TAMPERED: {msg}");
            Ok(ExitCode::from(1))
        }
        Err(e) => Err(anyhow::anyhow!(e)),
    }
}

fn run_sandbox_exec(dir: &Path, cmd: &str) -> Result<ExitCode> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        rusteron::tension::apply_landlock_write_gate(dir)?;
        let err = std::process::Command::new("sh")
            .args(["-c", cmd])
            .exec();
        Err(err.into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dir, cmd);
        bail!("sandbox-exec requires Linux")
    }
}
