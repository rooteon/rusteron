use crate::collapse::{
    CollapseMode, FileChange, WorkspaceDiff, apply_diff_atomic_checked, compute_diff,
    ensure_no_symlink_in_path, render_unified_diff, validate_collapse_mode, validate_diff,
};
use crate::config::{CONFIG_FILE_NAME, RusteronConfig};
use crate::cow::{SuperpositionGuard, create_superposition, next_run_id};
use crate::lattice::{LatticeError, LatticeStore, StateNode, is_valid_hash_64};
use crate::session::{
    load_verified_under_lock, lock_existing_session, remove_locked, resolve_session_dir,
};
use crate::tension::{
    InvariantSpec, TensionIsolation, TensionReport, evaluate_tension_isolated,
};
use crate::world::{law_hash, list_tracked_files, merkle_hash, read_regular_file_strict};
use anyhow::{Result, bail};
use std::collections::HashSet;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct TransitionProposal<'a> {
    pub workspace: &'a Path,
    pub base_hash: &'a str,
    pub law_before: &'a str,
    pub law_after: &'a str,
    pub allow_amend_law: bool,
    pub protect_before: &'a [PathBuf],
    pub invariants_before: &'a [(String, String)],
    pub energy_before: u64,
    pub energy_after: u64,
    pub failing_before: &'a [(String, String)],
    pub failing_after: &'a [(String, String)],
    pub delta: &'a WorkspaceDiff,
    pub mode: CollapseMode,
}

/// Evaluates `invariants` inside a disposable CoW clone of `ws` (which skips .rusteron),
/// guaranteeing zero live-workspace or .rusteron invariant execution.
pub fn evaluate_in_probe(
    ws: &Path,
    invariants: &[InvariantSpec],
    timeout: Duration,
    isolation: &TensionIsolation,
) -> Result<TensionReport> {
    let ws_hash = merkle_hash(ws)?;
    let run_id = next_run_id();
    let probe = create_superposition(ws, &ws_hash, &run_id, "probe")?;
    let report = evaluate_tension_isolated(probe.path(), invariants, timeout, isolation)?;
    drop(probe);
    Ok(report)
}

/// Returns `true` if any invariant shared with the prior state regressed from PASS to FAIL.
pub fn has_shared_regression(
    invariants_before: &[(String, String)],
    failing_before: &[(String, String)],
    failing_after: &[(String, String)],
) -> bool {
    failing_after
        .iter()
        .any(|f| invariants_before.contains(f) && !failing_before.contains(f))
}

pub fn confirm_prompt(prompt: &str) -> Result<bool> {
    print!("{prompt} ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn is_config_path(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(CONFIG_FILE_NAME))
}

pub fn sorted_failing_from_report(report: &TensionReport) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = report
        .results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| (r.name.clone(), r.run.clone()))
        .collect();
    out.sort();
    out
}

pub fn invariant_pairs(invariants: &[InvariantSpec]) -> Vec<(String, String)> {
    invariants
        .iter()
        .map(|i| (i.name.clone(), i.run.clone()))
        .collect()
}

fn validate_transition_acceptance(
    delta: &WorkspaceDiff,
    invariants_before: &[(String, String)],
    failing_before: &[(String, String)],
    failing_after: &[(String, String)],
    energy_before: u64,
    energy_after: u64,
    law_changed: bool,
) -> std::result::Result<(), String> {
    if delta.is_empty() {
        return Err("empty diff".to_string());
    }
    if has_shared_regression(invariants_before, failing_before, failing_after) {
        return Err("shared-invariant regression detected".to_string());
    }
    let energy_ok = energy_after < energy_before
        || (energy_before == 0 && energy_after == 0)
        || law_changed;
    if !energy_ok {
        return Err(format!(
            "tension did not decrease ({energy_before} -> {energy_after})"
        ));
    }
    Ok(())
}

fn rollback_workspace(
    ws: &Path,
    diff: &WorkspaceDiff,
    expected_hash: Option<&str>,
    allow_law_files: bool,
    protect: &[PathBuf],
) -> Result<()> {
    match expected_hash {
        Some(hash) => {
            apply_diff_atomic_checked(ws, diff, hash, allow_law_files, protect, merkle_hash)
        }
        None => apply_diff_atomic_checked(ws, diff, "", allow_law_files, protect, |_| {
            Ok(String::new())
        }),
    }
}

fn rollback_commit_failure(
    store: &LatticeStore,
    proposal: &TransitionProposal<'_>,
    node_id: Option<&str>,
    world_after: Option<&str>,
    stage: &str,
    err: anyhow::Error,
) -> anyhow::Error {
    if let Some(id) = node_id {
        let _ = store.remove_object(id);
    }
    let inv = proposal.delta.invert();
    if let Err(rb_err) = rollback_workspace(
        proposal.workspace,
        &inv,
        world_after,
        proposal.allow_amend_law,
        proposal.protect_before,
    ) {
        return anyhow::anyhow!("{stage} failed: {err:#}; rollback failed: {rb_err:#}");
    }
    err
}

/// Atomically applies `proposal.delta` to `proposal.workspace` and seals + records a `StateNode`.
/// Must be called AFTER any interactive stdin prompt so .rusteron/LOCK is never held on stdin.
pub fn commit_transition(proposal: &TransitionProposal<'_>) -> Result<StateNode> {
    let law_changed = proposal.law_before != proposal.law_after;

    if proposal.mode == CollapseMode::Never {
        bail!("commit_transition called with CollapseMode::Never");
    }
    if law_changed && !proposal.allow_amend_law {
        bail!("invariant law changed without allow_amend_law");
    }
    if proposal.mode == CollapseMode::Auto && (law_changed || proposal.allow_amend_law) {
        bail!("--collapse=auto is forbidden when amending invariant law");
    }
    if !is_valid_hash_64(proposal.base_hash)
        || !is_valid_hash_64(proposal.law_before)
        || !is_valid_hash_64(proposal.law_after)
    {
        bail!("invalid 64-hex hash in transition proposal");
    }
    if let Err(reason) = validate_transition_acceptance(
        proposal.delta,
        proposal.invariants_before,
        proposal.failing_before,
        proposal.failing_after,
        proposal.energy_before,
        proposal.energy_after,
        law_changed,
    ) {
        bail!("refusing transition: {reason}");
    }
    validate_collapse_mode(
        proposal.mode,
        proposal.energy_after < proposal.energy_before && !law_changed,
    )?;
    validate_diff(
        proposal.delta,
        proposal.allow_amend_law,
        proposal.protect_before,
    )?;

    let mut failing_before = proposal.failing_before.to_vec();
    failing_before.sort();
    let mut failing_after = proposal.failing_after.to_vec();
    failing_after.sort();

    let store = LatticeStore::open(proposal.workspace)?;
    let _lock = store.lock_exclusive()?;

    let live_hash = merkle_hash(proposal.workspace)?;
    if live_hash != proposal.base_hash {
        bail!(
            "workspace changed concurrently (expected {}, found {live_hash})",
            proposal.base_hash
        );
    }

    let parent = match store.head()? {
        Some(hid) => {
            let head_node = store.load(&hid).map_err(|e| anyhow::anyhow!(e))?;
            if head_node.world_after == proposal.base_hash {
                Some(hid)
            } else {
                None
            }
        }
        None => None,
    };

    apply_diff_atomic_checked(
        proposal.workspace,
        proposal.delta,
        proposal.base_hash,
        proposal.allow_amend_law,
        proposal.protect_before,
        merkle_hash,
    )?;

    let world_after = match merkle_hash(proposal.workspace) {
        Ok(h) => h,
        Err(e) => {
            return Err(rollback_commit_failure(
                &store,
                proposal,
                None,
                None,
                "computing world_after",
                e,
            ));
        }
    };

    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let node = StateNode {
        schema_version: 1,
        id: String::new(),
        parent,
        world_before: proposal.base_hash.to_string(),
        world_after: world_after.clone(),
        law_before: proposal.law_before.to_string(),
        law_after: proposal.law_after.to_string(),
        energy_before: proposal.energy_before,
        energy_after: proposal.energy_after,
        failing_before,
        failing_after,
        delta: proposal.delta.clone(),
        timestamp_ms,
    }
    .seal();

    if let Err(e) = store.write_object(&node) {
        return Err(rollback_commit_failure(
            &store,
            proposal,
            Some(&node.id),
            Some(&world_after),
            "writing state object",
            e,
        ));
    }

    if let Err(e) = store.set_head(Some(&node.id)) {
        return Err(rollback_commit_failure(
            &store,
            proposal,
            Some(&node.id),
            Some(&world_after),
            "updating HEAD",
            e,
        ));
    }

    Ok(node)
}

pub fn crystallize_session(
    ws: &Path,
    id: &str,
    collapse_override: Option<CollapseMode>,
    amend_law: bool,
) -> Result<ExitCode> {
    let (canonical_ws, session_dir) = resolve_session_dir(ws, id)?;
    let session_lock = lock_existing_session(&session_dir)?;
    let (manifest, work_dir) =
        load_verified_under_lock(&canonical_ws, id, &session_dir, &session_lock)?;
    let cfg_before = RusteronConfig::load(ws)?;

    let base_hash = merkle_hash(ws)?;
    if base_hash != manifest.base_hash {
        bail!(
            "dirty workspace: workspace changed since session {id} was opened (expected {}, found {base_hash})",
            manifest.base_hash
        );
    }

    let delta = compute_diff(ws, &work_dir, list_tracked_files)?;
    if delta.is_empty() {
        println!("GATE REJECTED: no tracked changes in session {id}");
        return Ok(ExitCode::from(1));
    }

    if delta
        .changes
        .iter()
        .any(|c| matches!(c, FileChange::Deleted { path, .. } if is_config_path(path)))
    {
        bail!("refusing to delete {CONFIG_FILE_NAME}");
    }

    validate_diff(&delta, true, &[])?;

    // Strict W ⊕ Δ reconstruction BEFORE loading cfg_after or computing law_after.
    let probe_run_id = next_run_id();
    let probe_after = create_superposition(ws, &base_hash, &probe_run_id, "probe-after")?;
    apply_diff_atomic_checked(
        probe_after.path(),
        &delta,
        &base_hash,
        true,
        &[],
        merkle_hash,
    )?;

    let cfg_after = RusteronConfig::load(probe_after.path())?;
    let law_before = law_hash(ws, &cfg_before.field.protect)?;
    let law_after = law_hash(probe_after.path(), &cfg_after.field.protect)?;
    let law_changed = law_before != law_after;

    if (law_changed || validate_diff(&delta, false, &cfg_before.field.protect).is_err())
        && !amend_law
    {
        println!(
            "GATE REJECTED: invariant law or protected paths changed (pass --amend-law to amend)"
        );
        return Ok(ExitCode::from(1));
    }

    let mode = collapse_override.unwrap_or(cfg_before.field.collapse);
    if mode == CollapseMode::Auto && (law_changed || amend_law) {
        bail!("--collapse=auto is forbidden when amending invariant law or passing --amend-law");
    }

    let toml_changes: Vec<FileChange> = delta
        .changes
        .iter()
        .filter(|c| {
            matches!(
                c,
                FileChange::Added { path, .. } | FileChange::Modified { path, .. }
                if is_config_path(path)
            )
        })
        .cloned()
        .collect();
    if !toml_changes.is_empty() {
        if mode == CollapseMode::Never {
            bail!(
                "refusing --collapse=never when {CONFIG_FILE_NAME} was modified (pre-confirmation required before executing invariants)"
            );
        }
        let toml_diff = WorkspaceDiff {
            changes: toml_changes,
            changed_lines: delta.changed_lines,
        };
        println!("LAW AMENDMENT DIFF ({CONFIG_FILE_NAME}):");
        print!("{}", render_unified_diff(&toml_diff));
        if !confirm_prompt("Execute invariants under modified rusteron.toml? [y/N]")? {
            println!("DECLINED (workspace untouched)");
            return Ok(ExitCode::from(1));
        }
    }

    let timeout_before = Duration::from_secs(cfg_before.oracle.timeout_secs.max(1));
    let t_before =
        evaluate_in_probe(ws, &cfg_before.invariant, timeout_before, &cfg_before.tension)?;

    let timeout_after = Duration::from_secs(cfg_after.oracle.timeout_secs.max(1));
    let iso_after = cfg_before.tension.join(&cfg_after.tension);
    let t_after = evaluate_tension_isolated(
        probe_after.path(),
        &cfg_after.invariant,
        timeout_after,
        &iso_after,
    )?;
    drop(probe_after);

    let inv_before = invariant_pairs(&cfg_before.invariant);
    let failing_before = sorted_failing_from_report(&t_before);
    let failing_after = sorted_failing_from_report(&t_after);

    if let Err(reason) = validate_transition_acceptance(
        &delta,
        &inv_before,
        &failing_before,
        &failing_after,
        t_before.energy,
        t_after.energy,
        law_changed,
    ) {
        println!("GATE REJECTED: {reason}");
        return Ok(ExitCode::from(1));
    }

    validate_collapse_mode(mode, t_after.energy < t_before.energy && !law_changed)?;

    println!(
        "CRYSTALLIZE: T: {} -> {} ({} file(s), {} changed line(s))",
        t_before.energy,
        t_after.energy,
        delta.changes.len(),
        delta.changed_lines
    );
    print!("{}", render_unified_diff(&delta));

    match mode {
        CollapseMode::Never => {
            println!("DRY-RUN (session {id} kept open; workspace untouched)");
            return Ok(ExitCode::from(0));
        }
        CollapseMode::Ask => {
            if !confirm_prompt("Collapse delta into workspace? [y/N]")? {
                println!("DECLINED (workspace untouched)");
                return Ok(ExitCode::from(1));
            }
        }
        CollapseMode::Auto => {}
    }

    let proposal = TransitionProposal {
        workspace: ws,
        base_hash: &base_hash,
        law_before: &law_before,
        law_after: &law_after,
        allow_amend_law: amend_law,
        protect_before: &cfg_before.field.protect,
        invariants_before: &inv_before,
        energy_before: t_before.energy,
        energy_after: t_after.energy,
        failing_before: &failing_before,
        failing_after: &failing_after,
        delta: &delta,
        mode,
    };
    let node = commit_transition(&proposal)?;
    remove_locked(&session_dir, session_lock)?;
    println!("COLLAPSED {} into {}", &node.id[..12], ws.display());
    Ok(ExitCode::from(0))
}

fn load_optional_config(dir: &Path) -> Result<Option<RusteronConfig>> {
    let toml_path = dir.join(CONFIG_FILE_NAME);
    match fs::symlink_metadata(&toml_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(m) => {
            if !m.is_file() {
                bail!("{CONFIG_FILE_NAME} is not a regular file");
            }
            Ok(Some(RusteronConfig::load(dir)?))
        }
    }
}

struct VerifiedHead {
    store: LatticeStore,
    head_node: StateNode,
    target_hash: String,
}

fn map_lattice_err<T>(
    res: std::result::Result<T, LatticeError>,
) -> Result<std::result::Result<T, ExitCode>> {
    match res {
        Ok(v) => Ok(Ok(v)),
        Err(LatticeError::Tampered(msg)) => {
            println!("TAMPERED: {msg}");
            Ok(Err(ExitCode::from(1)))
        }
        Err(e) => Err(anyhow::anyhow!(e)),
    }
}

fn open_verified_head(
    ws: &Path,
    target_id: Option<&str>,
) -> Result<std::result::Result<VerifiedHead, ExitCode>> {
    let store = match map_lattice_err(LatticeStore::open_existing(ws))? {
        Ok(Some(s)) => s,
        Ok(None) => bail!("no lattice history found in {}", ws.display()),
        Err(code) => return Ok(Err(code)),
    };

    let head_id = match map_lattice_err(store.head())? {
        Ok(Some(h)) => h,
        Ok(None) => bail!("no HEAD commit in lattice history"),
        Err(code) => return Ok(Err(code)),
    };

    let head_node = match map_lattice_err(store.load(&head_id))? {
        Ok(n) => n,
        Err(code) => return Ok(Err(code)),
    };

    let target_hash = match target_id {
        Some(raw) if raw == head_id => head_id,
        Some(raw) => match map_lattice_err(store.load(raw))? {
            Ok(n) => n.id,
            Err(code) => return Ok(Err(code)),
        },
        None => head_id,
    };

    let live_hash = merkle_hash(ws)?;
    if live_hash != head_node.world_after {
        bail!(
            "dirty workspace: expected HEAD world {}, found {live_hash}",
            head_node.world_after
        );
    }

    Ok(Ok(VerifiedHead {
        store,
        head_node,
        target_hash,
    }))
}

fn verify_revert_post_image(
    ws: &Path,
    node: &StateNode,
    law_changed: bool,
) -> Result<std::result::Result<Vec<PathBuf>, String>> {
    let protect_after = match load_optional_config(ws) {
        Ok(opt) => opt.map(|c| c.field.protect).unwrap_or_default(),
        Err(e) => return Ok(Err(format!("invalid {CONFIG_FILE_NAME}: {e:#}"))),
    };

    if let Err(e) = validate_diff(&node.delta, law_changed, &protect_after) {
        return Ok(Err(format!(
            "HEAD delta violates current law/protect policy: {e:#}"
        )));
    }

    let tracked = list_tracked_files(ws)?;
    for change in &node.delta.changes {
        match change {
            FileChange::Added { path, bytes, mode }
            | FileChange::Modified {
                path,
                new_bytes: bytes,
                new_mode: mode,
                ..
            } => {
                if !tracked.contains(path) {
                    return Ok(Err(format!(
                        "post-image path {} is not tracked in workspace",
                        path.display()
                    )));
                }
                let (meta, disk_bytes) = match read_regular_file_strict(&ws.join(path)) {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(Err(format!(
                            "post-image {} is unreadable or non-regular: {e:#}",
                            path.display()
                        )));
                    }
                };
                if &disk_bytes != bytes {
                    return Ok(Err(format!(
                        "post-image byte mismatch at {}",
                        path.display()
                    )));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let disk_mode = meta.permissions().mode() & 0o777;
                    if mode.is_some_and(|m| (m & 0o777) != disk_mode) {
                        return Ok(Err(format!(
                            "post-image permission mismatch at {}",
                            path.display()
                        )));
                    }
                }
                #[cfg(not(unix))]
                let _ = (meta, mode);
            }
            FileChange::Deleted { path, .. } => {
                if let Err(e) = ensure_no_symlink_in_path(ws, path) {
                    return Ok(Err(format!(
                        "symlink in deleted path {}: {e:#}",
                        path.display()
                    )));
                }
                if tracked.contains(path) {
                    return Ok(Err(format!(
                        "deleted path {} is still tracked in workspace",
                        path.display()
                    )));
                }
                match fs::symlink_metadata(ws.join(path)) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::NotFound | ErrorKind::NotADirectory
                        ) => {}
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => {
                        return Ok(Err(format!(
                            "deleted path {} exists on disk as non-directory",
                            path.display()
                        )));
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }

    Ok(Ok(protect_after))
}

pub fn revert_head(
    ws: &Path,
    target_id: Option<&str>,
    amend_law: bool,
    collapse: CollapseMode,
) -> Result<ExitCode> {
    if collapse == CollapseMode::Auto {
        bail!("--collapse=auto is forbidden for revert (use --collapse=ask or --collapse=never)");
    }

    let vh = match open_verified_head(ws, target_id)? {
        Ok(v) => v,
        Err(code) => return Ok(code),
    };
    if vh.target_hash != vh.head_node.id {
        bail!(
            "can only revert current HEAD {} (requested {})",
            &vh.head_node.id[..12],
            &vh.target_hash[..12]
        );
    }
    let (store, node) = (vh.store, vh.head_node);

    let law_changed = node.law_before != node.law_after;
    if law_changed && !amend_law {
        println!(
            "GATE REJECTED: HEAD {} amended invariant law (pass --amend-law to revert)",
            &node.id[..12]
        );
        return Ok(ExitCode::from(1));
    }

    match verify_revert_post_image(ws, &node, law_changed)? {
        Ok(_) => {}
        Err(msg) => {
            println!("TAMPERED: {msg}");
            return Ok(ExitCode::from(1));
        }
    }

    let inv = node.delta.invert();
    print!("{}", render_unified_diff(&inv));

    match collapse {
        CollapseMode::Never => {
            println!("DRY-RUN (revert not applied; workspace untouched)");
            return Ok(ExitCode::from(0));
        }
        CollapseMode::Ask => {
            if !confirm_prompt("Revert HEAD transition in workspace? [y/N]")? {
                println!("DECLINED (workspace untouched)");
                return Ok(ExitCode::from(1));
            }
        }
        CollapseMode::Auto => unreachable!("checked above"),
    }

    let _lock = store.lock_exclusive()?;
    match map_lattice_err(store.head())? {
        Ok(Some(cur_head)) if cur_head == node.id => {}
        Ok(cur) => bail!("HEAD changed concurrently during revert prompt (now {cur:?})"),
        Err(code) => return Ok(code),
    }

    let live_after_prompt = merkle_hash(ws)?;
    if live_after_prompt != node.world_after {
        bail!(
            "workspace changed concurrently during revert prompt (expected {}, found {live_after_prompt})",
            node.world_after
        );
    }

    let protect_after = match verify_revert_post_image(ws, &node, law_changed)? {
        Ok(p) => p,
        Err(msg) => {
            println!("TAMPERED: {msg}");
            return Ok(ExitCode::from(1));
        }
    };

    apply_diff_atomic_checked(
        ws,
        &inv,
        &node.world_after,
        law_changed,
        &protect_after,
        merkle_hash,
    )?;

    if let Err(e) = store.set_head(node.parent.as_deref()) {
        if let Err(rb_err) = rollback_workspace(
            ws,
            &node.delta,
            Some(&node.world_before),
            law_changed,
            &protect_after,
        ) {
            bail!("updating HEAD during revert failed: {e:#}; rollback failed: {rb_err:#}");
        }
        return Err(e);
    }

    println!(
        "REVERTED {} (HEAD -> {})",
        &node.id[..12],
        node.parent
            .as_deref()
            .map(|p| &p[..12])
            .unwrap_or("(none)")
    );
    Ok(ExitCode::from(0))
}

fn verify_chain_step(
    cur_tree: &SuperpositionGuard,
    cur_node: &StateNode,
    run_id: &str,
    step_idx: usize,
) -> Result<SuperpositionGuard> {
    let cur_world = merkle_hash(cur_tree.path())?;
    if cur_world != cur_node.world_after {
        bail!(
            "world_after mismatch: expected {}, got {cur_world}",
            cur_node.world_after
        );
    }

    let step_label = format!("step-{step_idx}-after");
    let step_after = create_superposition(
        cur_tree.path(),
        &cur_node.world_after,
        run_id,
        &step_label,
    )?;

    let cur_after_protect = load_optional_config(cur_tree.path())?
        .map(|c| c.field.protect)
        .unwrap_or_default();
    let computed_law_after = law_hash(step_after.path(), &cur_after_protect)?;
    if computed_law_after != cur_node.law_after {
        bail!(
            "law_after mismatch: expected {}, got {computed_law_after}",
            cur_node.law_after
        );
    }

    let law_changed = cur_node.law_before != cur_node.law_after;
    let inv = cur_node.delta.invert();
    apply_diff_atomic_checked(
        cur_tree.path(),
        &inv,
        &cur_node.world_after,
        law_changed,
        &cur_after_protect,
        merkle_hash,
    )?;

    let cur_before_protect = load_optional_config(cur_tree.path())?
        .map(|c| c.field.protect)
        .unwrap_or_default();
    let computed_world_before = merkle_hash(cur_tree.path())?;
    if computed_world_before != cur_node.world_before {
        bail!(
            "world_before mismatch: expected {}, got {computed_world_before}",
            cur_node.world_before
        );
    }

    let computed_law_before = law_hash(cur_tree.path(), &cur_before_protect)?;
    if computed_law_before != cur_node.law_before {
        bail!(
            "law_before mismatch: expected {}, got {computed_law_before}",
            cur_node.law_before
        );
    }

    validate_diff(&cur_node.delta, law_changed, &cur_before_protect)?;

    let forward_diff = compute_diff(cur_tree.path(), step_after.path(), list_tracked_files)?;
    if forward_diff.changes != cur_node.delta.changes {
        bail!("forward unitarity diff mismatch");
    }

    Ok(step_after)
}

pub fn verify_node(
    ws: &Path,
    target_id: Option<&str>,
    allow_unsafe_replay: bool,
) -> Result<ExitCode> {
    let vh = match open_verified_head(ws, target_id)? {
        Ok(v) => v,
        Err(code) => return Ok(code),
    };
    let (store, head_node, target_hash) = (vh.store, vh.head_node, vh.target_hash);

    let active_cfg = match RusteronConfig::load(ws) {
        Ok(c) => c,
        Err(e) => {
            println!("TAMPERED: invalid or missing HEAD {CONFIG_FILE_NAME}: {e:#}");
            return Ok(ExitCode::from(1));
        }
    };

    let run_id = next_run_id();
    let cur_tree = create_superposition(ws, &head_node.world_after, &run_id, "walk")?;
    let mut cur_node = head_node;
    let mut visited = HashSet::new();
    let mut expected_world_after: Option<String> = None;
    let mut step_idx = 0usize;

    let (target, w_before_guard, w_after_guard) = loop {
        if !visited.insert(cur_node.id.clone()) {
            println!("TAMPERED: cycle detected at {}", &cur_node.id[..12]);
            return Ok(ExitCode::from(1));
        }
        if expected_world_after
            .as_deref()
            .is_some_and(|exp| exp != cur_node.world_after)
        {
            println!(
                "TAMPERED: chain continuity mismatch at {}",
                &cur_node.id[..12]
            );
            return Ok(ExitCode::from(1));
        }

        step_idx += 1;
        let step_after = match verify_chain_step(&cur_tree, &cur_node, &run_id, step_idx) {
            Ok(guard) => guard,
            Err(e) => {
                println!(
                    "TAMPERED: step verification failed at {}: {e:#}",
                    &cur_node.id[..12]
                );
                return Ok(ExitCode::from(1));
            }
        };

        expected_world_after = Some(cur_node.world_before.clone());
        if cur_node.id == target_hash {
            break (cur_node, cur_tree, step_after);
        }
        drop(step_after);

        let Some(parent_id) = cur_node.parent.as_deref() else {
            bail!("target node {target_hash} is unreachable from HEAD");
        };
        cur_node = match store.load(parent_id) {
            Ok(n) => n,
            Err(LatticeError::Tampered(msg)) => {
                println!("TAMPERED: parent {parent_id}: {msg}");
                return Ok(ExitCode::from(1));
            }
            Err(LatticeError::NotFound(msg)) => {
                println!("TAMPERED: missing parent {parent_id}: {msg}");
                return Ok(ExitCode::from(1));
            }
            Err(e) => return Err(anyhow::anyhow!(e)),
        };
    };

    let cfg_after = match RusteronConfig::load(w_after_guard.path()) {
        Ok(c) => c,
        Err(e) => {
            println!("TAMPERED: target post-state {CONFIG_FILE_NAME} invalid/missing: {e:#}");
            return Ok(ExitCode::from(1));
        }
    };
    let cfg_before = match load_optional_config(w_before_guard.path()) {
        Ok(c) => c,
        Err(e) => {
            println!("TAMPERED: pre-state {CONFIG_FILE_NAME} invalid: {e:#}");
            return Ok(ExitCode::from(1));
        }
    };

    let inv_before = cfg_before
        .as_ref()
        .map(|c| invariant_pairs(&c.invariant))
        .unwrap_or_default();

    let law_changed = target.law_before != target.law_after;
    if let Err(reason) = validate_transition_acceptance(
        &target.delta,
        &inv_before,
        &target.failing_before,
        &target.failing_after,
        target.energy_before,
        target.energy_after,
        law_changed,
    ) {
        println!(
            "TAMPERED: receipt {} violates transition gate predicate: {reason}",
            &target.id[..12]
        );
        return Ok(ExitCode::from(1));
    }

    let iso_after = active_cfg.tension.join(&cfg_after.tension);
    let iso_before = cfg_before
        .as_ref()
        .map(|cb| active_cfg.tension.join(&cb.tension));

    if !allow_unsafe_replay {
        let after_safe = iso_after.offline && iso_after.sandbox;
        let before_safe = iso_before.as_ref().is_none_or(|ib| ib.offline && ib.sandbox);
        if !after_safe || !before_safe {
            bail!(
                "refusing unsandboxed replay without --allow-unsafe-replay (requires [tension] offline = true and sandbox = true)"
            );
        }
    }

    let (replayed_before_energy, replayed_before_failing) = match (&cfg_before, &iso_before) {
        (Some(cb), Some(ib)) => {
            let replay_before = create_superposition(
                w_before_guard.path(),
                &target.world_before,
                &run_id,
                "replay-before",
            )?;
            let timeout = Duration::from_secs(cb.oracle.timeout_secs.max(1));
            let report =
                evaluate_tension_isolated(replay_before.path(), &cb.invariant, timeout, ib)?;
            drop(replay_before);
            (report.energy, sorted_failing_from_report(&report))
        }
        _ => (0, Vec::new()),
    };

    let replay_after = create_superposition(
        w_after_guard.path(),
        &target.world_after,
        &run_id,
        "replay-after",
    )?;
    let timeout_after = Duration::from_secs(cfg_after.oracle.timeout_secs.max(1));
    let report_after = evaluate_tension_isolated(
        replay_after.path(),
        &cfg_after.invariant,
        timeout_after,
        &iso_after,
    )?;
    drop(replay_after);
    let replayed_after_failing = sorted_failing_from_report(&report_after);

    drop(w_after_guard);
    drop(w_before_guard);

    if replayed_before_energy != target.energy_before
        || report_after.energy != target.energy_after
        || replayed_before_failing != target.failing_before
        || replayed_after_failing != target.failing_after
    {
        println!(
            "TAMPERED: tension replay mismatch for {} (receipt: {}->{}, replayed: {}->{})",
            &target.id[..12],
            target.energy_before,
            target.energy_after,
            replayed_before_energy,
            report_after.energy
        );
        return Ok(ExitCode::from(1));
    }

    println!(
        "VERIFIED {} (T: {} -> {}, law: {})",
        &target.id[..12],
        target.energy_before,
        target.energy_after,
        if law_changed { "amended" } else { "same" }
    );
    Ok(ExitCode::from(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_has_shared_regression_semantics() {
        let inv_before = vec![
            ("sec".to_string(), "check_sec".to_string()),
            ("lint".to_string(), "check_lint".to_string()),
        ];
        let fail_before = vec![("lint".to_string(), "check_lint".to_string())];

        // Still failing the previously-failing invariant is NOT a regression.
        assert!(!has_shared_regression(
            &inv_before,
            &fail_before,
            &[("lint".to_string(), "check_lint".to_string())]
        ));

        // Failing a newly-added invariant (not in inv_before) is NOT a shared regression.
        assert!(!has_shared_regression(
            &inv_before,
            &fail_before,
            &[("brand_new".to_string(), "false".to_string())]
        ));

        // Previously-passing shared invariant now failing IS a regression!
        assert!(has_shared_regression(
            &inv_before,
            &fail_before,
            &[("sec".to_string(), "check_sec".to_string())]
        ));
    }

    #[test]
    fn test_commit_transition_guards_sort_and_epoch_reset() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();
        fs::write(ws.join("a.txt"), "OLD\n").unwrap();
        let base_hash = merkle_hash(ws).unwrap();
        let law = law_hash(ws, &[]).unwrap();

        let delta = WorkspaceDiff {
            changes: vec![FileChange::Modified {
                path: PathBuf::from("a.txt"),
                old_bytes: b"OLD\n".to_vec(),
                new_bytes: b"NEW\n".to_vec(),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            }],
            changed_lines: 2,
        };

        let inv_before = vec![
            ("z".into(), "cmd_z".into()),
            ("a".into(), "cmd_a".into()),
        ];
        let unsorted_fail_before = vec![
            ("z".into(), "cmd_z".into()),
            ("a".into(), "cmd_a".into()),
        ];

        // Mode Never rejected.
        let mut p = TransitionProposal {
            workspace: ws,
            base_hash: &base_hash,
            law_before: &law,
            law_after: &law,
            allow_amend_law: false,
            protect_before: &[],
            invariants_before: &inv_before,
            energy_before: 10,
            energy_after: 0,
            failing_before: &unsorted_fail_before,
            failing_after: &[],
            delta: &delta,
            mode: CollapseMode::Never,
        };
        assert!(commit_transition(&p).is_err());

        // Auto + allow_amend_law rejected.
        p.mode = CollapseMode::Auto;
        p.allow_amend_law = true;
        assert!(commit_transition(&p).is_err());

        // Regression rejected.
        p.allow_amend_law = false;
        let reg_inv = vec![("keep".into(), "true".into()), ("z".into(), "cmd_z".into())];
        p.invariants_before = &reg_inv;
        let reg_after = vec![("keep".into(), "true".into())];
        p.failing_after = &reg_after;
        assert!(commit_transition(&p).is_err());

        // Valid commit sorts failing_before and records N1.
        p.invariants_before = &inv_before;
        p.failing_after = &[];
        let n1 = commit_transition(&p).unwrap();
        assert_eq!(
            n1.failing_before,
            vec![
                ("a".to_string(), "cmd_a".to_string()),
                ("z".to_string(), "cmd_z".to_string())
            ]
        );
        assert!(n1.parent.is_none());

        // Out-of-band edit to W resets parent to None (clean new epoch).
        fs::write(ws.join("a.txt"), "OOB\n").unwrap();
        let oob_hash = merkle_hash(ws).unwrap();
        let delta2 = WorkspaceDiff {
            changes: vec![FileChange::Modified {
                path: PathBuf::from("a.txt"),
                old_bytes: b"OOB\n".to_vec(),
                new_bytes: b"FINAL\n".to_vec(),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            }],
            changed_lines: 2,
        };
        let p2 = TransitionProposal {
            workspace: ws,
            base_hash: &oob_hash,
            law_before: &law,
            law_after: &law,
            allow_amend_law: false,
            protect_before: &[],
            invariants_before: &inv_before,
            energy_before: 10,
            energy_after: 0,
            failing_before: &unsorted_fail_before,
            failing_after: &[],
            delta: &delta2,
            mode: CollapseMode::Auto,
        };
        let n2 = commit_transition(&p2).unwrap();
        assert!(n2.parent.is_none());
    }

    #[test]
    fn test_revert_and_verify_reject_resealed_forged_receipts() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();
        fs::write(ws.join(".gitignore"), ".env\n").unwrap();
        fs::write(ws.join(".env"), "SECRET=keep\n").unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/a.rs"), "fn t() {}\n").unwrap();
        fs::write(ws.join("val.txt"), "BAD\n").unwrap();
        fs::write(
            ws.join(CONFIG_FILE_NAME),
            r#"
[oracle]
kind = "cmd"
command = "true"

[field]
protect = ["tests/"]

[[invariant]]
name = "ok"
run = "grep -qx OK val.txt"
weight = 10
"#,
        )
        .unwrap();

        let store = LatticeStore::open(ws).unwrap();

        // Forge re-sealed receipt attempting to clobber gitignored .env via revert!
        let cur_world = merkle_hash(ws).unwrap();
        let cur_law = law_hash(ws, &[PathBuf::from("tests")]).unwrap();
        let forged_env = StateNode {
            schema_version: 1,
            id: String::new(),
            parent: None,
            world_before: "b".repeat(64),
            world_after: cur_world.clone(),
            law_before: cur_law.clone(),
            law_after: cur_law.clone(),
            energy_before: 10,
            energy_after: 0,
            failing_before: vec![("ok".into(), "grep -qx OK val.txt".into())],
            failing_after: vec![],
            delta: WorkspaceDiff {
                changes: vec![FileChange::Deleted {
                    path: PathBuf::from(".env"),
                    bytes: b"OVERWRITE\n".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            },
            timestamp_ms: 100,
        }
        .seal();
        store.write_object(&forged_env).unwrap();
        store.set_head(Some(&forged_env.id)).unwrap();
        assert_eq!(
            revert_head(ws, None, false, CollapseMode::Never).unwrap(),
            ExitCode::from(1)
        );
        assert_eq!(fs::read_to_string(ws.join(".env")).unwrap(), "SECRET=keep\n");

        // Forge re-sealed receipt touching protected file tests/a.rs with law_before == law_after.
        let forged_prot = StateNode {
            schema_version: 1,
            id: String::new(),
            parent: None,
            world_before: "b".repeat(64),
            world_after: cur_world.clone(),
            law_before: cur_law.clone(),
            law_after: cur_law.clone(),
            energy_before: 10,
            energy_after: 0,
            failing_before: vec![("ok".into(), "grep -qx OK val.txt".into())],
            failing_after: vec![],
            delta: WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from("tests/a.rs"),
                    old_bytes: b"fn old() {}\n".to_vec(),
                    new_bytes: b"fn t() {}\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                }],
                changed_lines: 2,
            },
            timestamp_ms: 101,
        }
        .seal();
        store.write_object(&forged_prot).unwrap();
        store.set_head(Some(&forged_prot.id)).unwrap();
        assert_eq!(
            revert_head(ws, None, false, CollapseMode::Never).unwrap(),
            ExitCode::from(1)
        );
        assert_eq!(verify_node(ws, None, true).unwrap(), ExitCode::from(1));

        // Forge re-sealed receipt claiming energy_after = 0 when val.txt is still BAD!
        fs::write(ws.join("val.txt"), "OLD\n").unwrap();
        let w0 = merkle_hash(ws).unwrap();
        fs::write(ws.join("val.txt"), "BAD\n").unwrap();
        let w1 = merkle_hash(ws).unwrap();
        let forged_energy = StateNode {
            schema_version: 1,
            id: String::new(),
            parent: None,
            world_before: w0,
            world_after: w1,
            law_before: cur_law.clone(),
            law_after: cur_law,
            energy_before: 10,
            energy_after: 0,
            failing_before: vec![("ok".into(), "grep -qx OK val.txt".into())],
            failing_after: vec![],
            delta: WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from("val.txt"),
                    old_bytes: b"OLD\n".to_vec(),
                    new_bytes: b"BAD\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                }],
                changed_lines: 2,
            },
            timestamp_ms: 102,
        }
        .seal();
        store.write_object(&forged_energy).unwrap();
        store.set_head(Some(&forged_energy.id)).unwrap();
        assert_eq!(verify_node(ws, None, true).unwrap(), ExitCode::from(1));
    }

    #[test]
    fn test_crystallize_session_rejects_missing_lock_without_recreating() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("val.txt"), "BAD\n").unwrap();
        fs::write(
            ws.join(CONFIG_FILE_NAME),
            "[oracle]\nkind = \"cmd\"\ncommand = \"true\"\n[[invariant]]\nname = \"ok\"\nrun = \"grep -qx OK val.txt\"\n",
        )
        .unwrap();

        let (manifest, work_dir) = crate::session::open(&ws).unwrap();
        let session_dir = work_dir.parent().unwrap().to_path_buf();
        fs::write(work_dir.join("val.txt"), "OK\n").unwrap();
        fs::remove_file(session_dir.join("session.lock")).unwrap();

        let res = crystallize_session(&ws, &manifest.id, Some(CollapseMode::Auto), false);
        assert!(res.is_err());
        assert!(!session_dir.join("session.lock").exists());
        let _ = fs::remove_dir_all(&session_dir);
    }
}
