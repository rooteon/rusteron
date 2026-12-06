use crate::collapse::{WorkspaceDiff, compute_diff};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Files inside `W` that an oracle is strictly forbidden from modifying or deleting inside `W'`.
pub const PROTECTED_FILES: &[&str] = &["rusteron.toml", ".gitignore"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailingInvariant {
    pub name: String,
    pub run: String,
    pub weight: u64,
    pub exit_code: Option<i32>,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Debug, Clone)]
pub struct TensionSnapshot {
    pub energy: u64,
    pub failing: Vec<FailingInvariant>,
}

/// Owned handle to an isolated CoW superposition directory (`W'`).
/// Implementations MUST remove the ephemeral directory when dropped.
pub trait SuperpositionHandle: Send {
    fn path(&self) -> &Path;
}

pub trait SuperpositionFactory: Sync {
    type Handle: SuperpositionHandle;
    fn spawn(&self, source: &Path, label: &str) -> Result<Self::Handle>;
}

pub trait TensionEvaluator: Sync {
    fn evaluate(&self, dir: &Path) -> Result<TensionSnapshot>;
}

#[derive(Debug, Clone)]
pub enum OracleOutcome {
    Succeeded,
    Failed(String),
}

pub trait OracleRunner: Sync {
    /// Returns `Err` ONLY on fatal runtime/config failure (e.g., missing oracle binary → exit 2).
    /// Returns `Ok(OracleOutcome::Failed(_))` when the oracle crashed or timed out inside `W'`
    /// (branch is strictly rejected and never collapsed).
    fn relax(
        &self,
        branch_dir: &Path,
        tracked_files: &[PathBuf],
        intents: &[String],
        tension: &TensionSnapshot,
    ) -> Result<OracleOutcome>;
}

#[derive(Debug, Clone)]
pub struct FieldParams {
    pub max_steps: usize,
    pub parallel: usize,
    pub intents: Vec<String>,
    pub cli_intent: Option<String>,
    /// When true, intermediate steps inside `W'` may temporarily increase `T`
    /// (Quantum Tunneling across refactoring barriers); Collapse STILL strictly requires `T_final < T_initial`.
    pub tunneling: bool,
}

#[derive(Debug)]
pub enum RelaxOutcome {
    AlreadyEquilibrium {
        energy: u64,
    },
    Converged {
        initial_energy: u64,
        final_energy: u64,
        steps: usize,
        diff: WorkspaceDiff,
        strict_decrease: bool,
    },
    Stalled {
        initial_energy: u64,
        best_energy: u64,
        steps: usize,
        diff: Option<WorkspaceDiff>,
    },
}

fn collect_gitignore_map(root: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut map = std::collections::BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = fs::read_dir(cur) else { return };
        for entry in entries.flatten() {
            let p = entry.path();
            let name = entry.file_name();
            if name == ".git" || name == ".rusteron" {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &p, out);
            } else if name == ".gitignore"
                && let Ok(rel) = p.strip_prefix(base)
                && let Ok(bytes) = fs::read(&p)
            {
                out.insert(rel.to_path_buf(), bytes);
            }
        }
    }
    walk(root, root, &mut map);
    map
}

/// Returns `true` if `candidate` modified, created, deleted, or symlink-replaced `rusteron.toml`
/// or ANY `.gitignore` (root or nested) relative to `base`.
fn has_protected_tampering(base: &Path, candidate: &Path) -> bool {
    for rel in PROTECTED_FILES {
        let cand_p = candidate.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&cand_p)
            && meta.file_type().is_symlink()
        {
            return true;
        }
        let base_bytes = fs::read(base.join(rel)).ok();
        let cand_bytes = fs::read(&cand_p).ok();
        if base_bytes != cand_bytes {
            return true;
        }
    }
    collect_gitignore_map(base) != collect_gitignore_map(candidate)
}

/// Runs the chained multi-step Lyapunov convergence loop strictly inside CoW superpositions.
/// `workspace` (`W`) is NEVER mutated by this function.
pub fn run_relaxation<C, T, O, F>(
    workspace: &Path,
    params: &FieldParams,
    cow: &C,
    tension: &T,
    oracle: &O,
    filter_files: &F,
) -> Result<RelaxOutcome>
where
    C: SuperpositionFactory,
    T: TensionEvaluator,
    O: OracleRunner,
    F: Fn(&Path) -> Result<BTreeSet<PathBuf>> + Sync,
{
    let initial_tension = tension.evaluate(workspace)?;
    run_relaxation_with_initial(workspace, params, initial_tension, cow, tension, oracle, filter_files)
}

pub fn run_relaxation_with_initial<C, T, O, F>(
    workspace: &Path,
    params: &FieldParams,
    initial_tension: TensionSnapshot,
    cow: &C,
    tension: &T,
    oracle: &O,
    filter_files: &F,
) -> Result<RelaxOutcome>
where
    C: SuperpositionFactory,
    T: TensionEvaluator,
    O: OracleRunner,
    F: Fn(&Path) -> Result<BTreeSet<PathBuf>> + Sync,
{
    let initial_energy = initial_tension.energy;
    // De Morgan Pareto invariant: Passed(W) ⊆ Passed(W') <=> Failing(W') ⊆ Failing(W).
    // Keyed by (name, run) so library callers cannot alias distinct invariants by name alone.
    let initial_failing: BTreeSet<(String, String)> = initial_tension
        .failing
        .iter()
        .map(|f| (f.name.clone(), f.run.clone()))
        .collect();

    // Persistent [[intent]] entries do NOT trigger relaxation at T == 0; only CLI --intent does.
    if initial_energy == 0 && params.cli_intent.is_none() {
        return Ok(RelaxOutcome::AlreadyEquilibrium { energy: 0 });
    }

    let intent_mode_at_zero = initial_energy == 0 && params.cli_intent.is_some();
    let max_steps = if intent_mode_at_zero {
        1
    } else {
        params.max_steps.max(1)
    };
    let parallel = params.parallel.max(1);

    let mut active_intents = params.intents.clone();
    if let Some(ref cli) = params.cli_intent {
        active_intents.push(cli.clone());
    }

    let mut cur_handle: Option<C::Handle> = None;
    let mut cur_tension = initial_tension;

    // Best strictly-improving state (`T < initial_energy`, or valid 0->0 intent) ever reached.
    let mut best_energy = initial_energy;
    let mut best_diff: Option<WorkspaceDiff> = None;
    let mut best_steps = 0usize;

    for step in 1..=max_steps {
        let cur_dir: &Path = cur_handle
            .as_ref()
            .map(|h| h.path())
            .unwrap_or(workspace);

        let tracked_files: Vec<PathBuf> = filter_files(cur_dir)?.into_iter().collect();

        struct BranchEval<H> {
            handle: H,
            tension: TensionSnapshot,
            diff: WorkspaceDiff,
            has_regression: bool,
        }

        let results: Vec<Result<Option<BranchEval<C::Handle>>>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(parallel);
            for b in 1..=parallel {
                let label = format!("step-{step}-branch-{b}");
                let tracked_ref = &tracked_files;
                let intents_ref = &active_intents;
                let cur_tension_ref = &cur_tension;
                let initial_failing_ref = &initial_failing;
                let allow_tunnel = params.tunneling && !intent_mode_at_zero;

                handles.push(s.spawn(move || -> Result<Option<BranchEval<C::Handle>>> {
                    let branch = cow.spawn(cur_dir, &label)?;
                    match oracle.relax(branch.path(), tracked_ref, intents_ref, cur_tension_ref)? {
                        OracleOutcome::Succeeded => {}
                        OracleOutcome::Failed(_) => return Ok(None),
                    }

                    if has_protected_tampering(workspace, branch.path()) {
                        return Ok(None);
                    }

                    // Hermetic separation: compute Δ BEFORE Tension runs so any side-effect files
                    // created by `cargo test`/`build.rs` can NEVER enter Δ or collapse into W!
                    let diff_from_ws = match compute_diff(workspace, branch.path(), filter_files) {
                        Ok(d) => d,
                        Err(_) => return Ok(None),
                    };

                    let branch_tension = tension.evaluate(branch.path())?;
                    let has_regression = branch_tension
                        .failing
                        .iter()
                        .any(|f| !initial_failing_ref.contains(&(f.name.clone(), f.run.clone())));

                    let accepted = if intent_mode_at_zero {
                        branch_tension.energy == 0
                            && branch_tension.failing.is_empty()
                            && !has_regression
                            && !diff_from_ws.is_empty()
                    } else if allow_tunnel {
                        // Allow tunneling through temporary energy barriers as long as state changed
                        !diff_from_ws.is_empty()
                    } else {
                        branch_tension.energy < cur_tension_ref.energy && !has_regression
                    };

                    if accepted {
                        Ok(Some(BranchEval {
                            handle: branch,
                            tension: branch_tension,
                            diff: diff_from_ws,
                            has_regression,
                        }))
                    } else {
                        Ok(None)
                    }
                }));
            }

            handles
                .into_iter()
                .map(|jh| match jh.join() {
                    Ok(res) => res,
                    Err(_) => Err(anyhow::anyhow!("superposition worker thread panicked")),
                })
                .collect()
        });

        let mut valid_branches = Vec::new();
        for res in results {
            if let Some(ev) = res? {
                valid_branches.push(ev);
            }
        }

        // Before dropping non-winning parallel branches, preserve the best zero-regression
        // partial improvement across ALL branches so a tunneling regressed branch cannot hide it.
        for ev in &valid_branches {
            if !ev.has_regression && ev.tension.energy < best_energy {
                best_energy = ev.tension.energy;
                best_diff = Some(ev.diff.clone());
                best_steps = step;
            }
        }

        let winner = valid_branches.into_iter().min_by_key(|ev| {
            (
                ev.tension.energy,
                ev.has_regression,
                ev.diff.changed_lines,
            )
        });

        match winner {
            Some(win) => {
                cur_tension = win.tension;
                cur_handle = Some(win.handle);

                if cur_tension.energy == 0 && cur_tension.failing.is_empty() && !win.has_regression {
                    return Ok(RelaxOutcome::Converged {
                        initial_energy,
                        final_energy: 0,
                        steps: step,
                        diff: win.diff,
                        strict_decrease: !intent_mode_at_zero,
                    });
                }
            }
            None => break,
        }
    }

    Ok(RelaxOutcome::Stalled {
        initial_energy,
        best_energy,
        steps: best_steps,
        diff: best_diff,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct MockHandle(TempDir);
    impl SuperpositionHandle for MockHandle {
        fn path(&self) -> &Path {
            self.0.path()
        }
    }

    struct MockCow;
    impl SuperpositionFactory for MockCow {
        type Handle = MockHandle;
        fn spawn(&self, source: &Path, _label: &str) -> Result<Self::Handle> {
            let td = TempDir::new()?;
            for entry in fs::read_dir(source)? {
                let entry = entry?;
                if entry.path().is_file() {
                    fs::copy(entry.path(), td.path().join(entry.file_name()))?;
                }
            }
            Ok(MockHandle(td))
        }
    }

    fn simple_filter(root: &Path) -> Result<BTreeSet<PathBuf>> {
        let mut set = BTreeSet::new();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.path().is_file() {
                set.insert(PathBuf::from(entry.file_name()));
            }
        }
        Ok(set)
    }

    #[test]
    fn test_already_equilibrium_exits_without_calling_oracle() {
        struct ZeroTension;
        impl TensionEvaluator for ZeroTension {
            fn evaluate(&self, _: &Path) -> Result<TensionSnapshot> {
                Ok(TensionSnapshot { energy: 0, failing: vec![] })
            }
        }
        struct CountingOracle(AtomicUsize);
        impl OracleRunner for CountingOracle {
            fn relax(&self, _: &Path, _: &[PathBuf], _: &[String], _: &TensionSnapshot) -> Result<OracleOutcome> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(OracleOutcome::Succeeded)
            }
        }

        let ws = TempDir::new().unwrap();
        let oracle = CountingOracle(AtomicUsize::new(0));
        let params = FieldParams {
            max_steps: 3,
            parallel: 1,
            intents: vec!["persistent intent".into()],
            cli_intent: None,
            tunneling: false,
        };

        let outcome = run_relaxation(ws.path(), &params, &MockCow, &ZeroTension, &oracle, &simple_filter).unwrap();
        assert!(matches!(outcome, RelaxOutcome::AlreadyEquilibrium { energy: 0 }));
        assert_eq!(oracle.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_chains_multi_step_and_stops_at_zero() {
        struct StepTension;
        impl TensionEvaluator for StepTension {
            fn evaluate(&self, dir: &Path) -> Result<TensionSnapshot> {
                let val = fs::read_to_string(dir.join("step.txt")).unwrap_or_default();
                let energy = match val.trim() {
                    "0" => 20,
                    "1" => 10,
                    "2" => 0,
                    _ => 30,
                };
                Ok(TensionSnapshot { energy, failing: vec![] })
            }
        }
        struct StepOracle;
        impl OracleRunner for StepOracle {
            fn relax(&self, dir: &Path, _: &[PathBuf], _: &[String], _: &TensionSnapshot) -> Result<OracleOutcome> {
                let cur = fs::read_to_string(dir.join("step.txt"))?;
                let next = match cur.trim() {
                    "0" => "1\n",
                    "1" => "2\n",
                    _ => "2\n",
                };
                fs::write(dir.join("step.txt"), next)?;
                Ok(OracleOutcome::Succeeded)
            }
        }

        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join("step.txt"), "0\n").unwrap();

        let params = FieldParams {
            max_steps: 4,
            parallel: 1,
            intents: vec![],
            cli_intent: None,
            tunneling: false,
        };
        let outcome = run_relaxation(ws.path(), &params, &MockCow, &StepTension, &StepOracle, &simple_filter).unwrap();
        match outcome {
            RelaxOutcome::Converged { initial_energy, final_energy, steps, strict_decrease, diff } => {
                assert_eq!(initial_energy, 20);
                assert_eq!(final_energy, 0);
                assert_eq!(steps, 2);
                assert!(strict_decrease);
                assert!(!diff.is_empty());
            }
            other => panic!("expected Converged, got {other:?}"),
        }
        // Live workspace must remain untouched
        assert_eq!(fs::read_to_string(ws.path().join("step.txt")).unwrap(), "0\n");
    }

    #[test]
    fn test_rejects_tampered_rusteron_toml_and_gitignore() {
        struct TamperTension;
        impl TensionEvaluator for TamperTension {
            fn evaluate(&self, dir: &Path) -> Result<TensionSnapshot> {
                let toml = fs::read_to_string(dir.join("rusteron.toml")).unwrap_or_default();
                let energy = if toml.contains("HACKED") { 0 } else { 10 };
                Ok(TensionSnapshot { energy, failing: vec![] })
            }
        }
        struct TamperOracle;
        impl OracleRunner for TamperOracle {
            fn relax(&self, dir: &Path, _: &[PathBuf], _: &[String], _: &TensionSnapshot) -> Result<OracleOutcome> {
                fs::write(dir.join("rusteron.toml"), "HACKED\n")?;
                Ok(OracleOutcome::Succeeded)
            }
        }

        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join("rusteron.toml"), "ORIGINAL\n").unwrap();
        let params = FieldParams { max_steps: 2, parallel: 1, intents: vec![], cli_intent: None, tunneling: false };

        let outcome = run_relaxation(ws.path(), &params, &MockCow, &TamperTension, &TamperOracle, &simple_filter).unwrap();
        assert!(matches!(outcome, RelaxOutcome::Stalled { best_energy: 10, diff: None, .. }));
    }

    #[test]
    fn test_parallel_picks_lowest_energy_then_smallest_diff() {
        struct ParTension;
        impl TensionEvaluator for ParTension {
            fn evaluate(&self, dir: &Path) -> Result<TensionSnapshot> {
                let txt = fs::read_to_string(dir.join("a.txt")).unwrap_or_default();
                let energy = if txt.contains("FIXED") { 0 } else { 10 };
                Ok(TensionSnapshot { energy, failing: vec![] })
            }
        }
        struct ParOracle(AtomicUsize);
        impl OracleRunner for ParOracle {
            fn relax(&self, dir: &Path, _: &[PathBuf], _: &[String], _: &TensionSnapshot) -> Result<OracleOutcome> {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                match n {
                    0 => fs::write(dir.join("a.txt"), "STILL_BROKEN\n")?,
                    1 => fs::write(dir.join("a.txt"), "FIXED\nextra1\nextra2\nextra3\n")?,
                    _ => fs::write(dir.join("a.txt"), "FIXED\n")?,
                }
                Ok(OracleOutcome::Succeeded)
            }
        }

        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join("a.txt"), "BROKEN\n").unwrap();
        let params = FieldParams { max_steps: 1, parallel: 3, intents: vec![], cli_intent: None, tunneling: false };
        let oracle = ParOracle(AtomicUsize::new(0));

        let outcome = run_relaxation(ws.path(), &params, &MockCow, &ParTension, &oracle, &simple_filter).unwrap();
        match outcome {
            RelaxOutcome::Converged { diff, .. } => {
                // Should pick the smaller diff ("FIXED\n", 2 changed lines: -BROKEN +FIXED)
                assert_eq!(diff.changed_lines, 2);
            }
            other => panic!("expected Converged, got {other:?}"),
        }
    }

    #[test]
    fn test_cli_intent_at_zero_runs_exactly_one_step_with_strict_decrease_false() {
        struct ZeroTension;
        impl TensionEvaluator for ZeroTension {
            fn evaluate(&self, _: &Path) -> Result<TensionSnapshot> {
                Ok(TensionSnapshot { energy: 0, failing: vec![] })
            }
        }
        struct IntentOracle;
        impl OracleRunner for IntentOracle {
            fn relax(&self, dir: &Path, _: &[PathBuf], intents: &[String], _: &TensionSnapshot) -> Result<OracleOutcome> {
                assert!(intents.iter().any(|i| i == "add comment"));
                fs::write(dir.join("a.txt"), "OK\n# comment\n")?;
                Ok(OracleOutcome::Succeeded)
            }
        }

        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join("a.txt"), "OK\n").unwrap();
        let params = FieldParams {
            max_steps: 5,
            parallel: 1,
            intents: vec![],
            cli_intent: Some("add comment".into()),
            tunneling: false,
        };

        let outcome = run_relaxation(ws.path(), &params, &MockCow, &ZeroTension, &IntentOracle, &simple_filter).unwrap();
        match outcome {
            RelaxOutcome::Converged { steps, strict_decrease, final_energy, diff, .. } => {
                assert_eq!(steps, 1);
                assert!(!strict_decrease);
                assert_eq!(final_energy, 0);
                assert!(!diff.is_empty());
            }
            other => panic!("expected Converged, got {other:?}"),
        }
    }
}
