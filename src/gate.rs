use crate::collapse::{
    BlobLookup, CollapseMode, FileChange, WorkspaceDiff, apply_diff_atomic_checked, compute_diff,
    is_valid_hash_64, render_unified_diff, validate_collapse_mode, validate_diff,
};
use crate::config::{CONFIG_FILE_NAME, RusteronConfig};
use crate::cow::{SuperpositionGuard, create_superposition, next_run_id};
use crate::lattice::{JournalEntry, JournalKind, LatticeError, LatticeStore, StateNode};
use crate::session::{
    load_verified_under_lock, lock_existing_session, remove_locked, resolve_session_dir,
};
use crate::sys::read_regular_file_strict;
use crate::tension::{
    InvariantSpec, TensionIsolation, TensionReport, evaluate_tension_isolated,
};
use crate::world::{
    is_config_file_name, law_hash, list_tracked_files, merkle_hash,
};
use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub enum ConfirmationPrompt {
    LawExec {
        toml_diff: String,
    },
    Commit {
        diff: String,
        energy_before: u64,
        energy_after: u64,
        law_changed: bool,
    },
    Revert {
        node_id: String,
        inverse_diff: String,
        law_changed: bool,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusOutcome {
    pub world_hash: String,
    pub law_hash: String,
    pub report: TensionReport,
}

#[derive(Debug, Clone)]
pub enum CrystallizeOutcome {
    Committed {
        node: Box<StateNode>,
        diff_text: String,
    },
    DryRunAccepted {
        diff_text: String,
        energy_before: u64,
        energy_after: u64,
        law_changed: bool,
    },
    Rejected {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub enum RevertOutcome {
    Reverted {
        reverted_id: String,
        new_head: Option<String>,
        inverse_diff: String,
    },
    DryRun {
        node_id: String,
        inverse_diff: String,
    },
    Rejected {
        reason: String,
    },
    Tampered {
        reason: String,
    },
}

#[derive(Debug, Clone)]
pub enum VerifyOutcome {
    Verified { node: Box<StateNode>, hops: usize },
    Tampered { reason: String },
}

#[derive(Debug, Clone)]
pub struct ShowOutcome {
    pub node: StateNode,
    pub diff_text: String,
}

pub struct TransitionProposal<'a> {
    pub workspace: &'a Path,
    pub base_hash: &'a str,
    pub expected_world_after: Option<&'a str>,
    pub law_before: &'a str,
    pub law_after: &'a str,
    pub allow_amend_law: bool,
    pub protect_before: &'a [PathBuf],
    pub message: Option<&'a str>,
    pub invariants_before: &'a [(String, String)],
    pub energy_before: u64,
    pub energy_after: u64,
    pub failing_before: &'a [(String, String)],
    pub failing_after: &'a [(String, String)],
    pub delta: &'a WorkspaceDiff,
    pub blobs: &'a BTreeMap<String, Vec<u8>>,
    pub mode: CollapseMode,
}

pub fn evaluate_in_probe(
    ws: &Path,
    known_hash: Option<&str>,
    invariants: &[InvariantSpec],
    timeout: Duration,
    isolation: &TensionIsolation,
) -> Result<TensionReport> {
    let ws_hash = match known_hash {
        Some(h) => h.to_string(),
        None => merkle_hash(ws)?,
    };
    let run_id = next_run_id();
    let probe = create_superposition(ws, &ws_hash, &run_id, "probe")?;
    let report = evaluate_tension_isolated(probe.path(), invariants, timeout, isolation)?;
    drop(probe);
    Ok(report)
}

pub fn evaluate_status(ws: &Path) -> Result<StatusOutcome> {
    let cfg = RusteronConfig::load(ws)?;
    let world_hash = merkle_hash(ws)?;
    let law = law_hash(ws, &cfg.field.protect)?;
    let timeout = Duration::from_secs(cfg.tension.timeout_secs.max(1));
    let report = evaluate_in_probe(
        ws,
        Some(&world_hash),
        &cfg.invariant,
        timeout,
        &cfg.tension.isolation(),
    )?;
    Ok(StatusOutcome {
        world_hash,
        law_hash: law,
        report,
    })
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
    blobs: &impl BlobLookup,
    expected_hash: Option<&str>,
    allow_law_files: bool,
    protect: &[PathBuf],
) -> Result<()> {
    match expected_hash {
        Some(hash) => {
            apply_diff_atomic_checked(ws, diff, blobs, hash, allow_law_files, protect, merkle_hash)
        }
        None => apply_diff_atomic_checked(
            ws,
            diff,
            blobs,
            "",
            allow_law_files,
            protect,
            |_| Ok(String::new()),
        ),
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
    let inv = proposal.delta.invert();
    let rb_res = rollback_workspace(
        proposal.workspace,
        &inv,
        proposal.blobs,
        world_after,
        proposal.allow_amend_law,
        proposal.protect_before,
    );
    let _ = store.clear_journal();
    if let Some(id) = node_id {
        let _ = store.remove_object(id);
    }
    if let Err(rb_err) = rb_res {
        return anyhow::anyhow!("{stage} failed: {err:#}; rollback failed: {rb_err:#}");
    }
    err
}

pub fn commit_transition(proposal: &TransitionProposal<'_>) -> Result<StateNode> {
    if proposal.mode == CollapseMode::Never {
        bail!("commit_transition cannot be called with CollapseMode::Never");
    }
    if !is_valid_hash_64(proposal.base_hash)
        || !is_valid_hash_64(proposal.law_before)
        || !is_valid_hash_64(proposal.law_after)
    {
        bail!("invalid hash in TransitionProposal");
    }
    let law_changed = proposal.law_before != proposal.law_after;
    if law_changed && !proposal.allow_amend_law {
        bail!("law changed without --amend-law");
    }
    if proposal.mode == CollapseMode::Auto && (law_changed || proposal.allow_amend_law) {
        bail!("--collapse=auto is forbidden when law is amended");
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
        bail!("{reason}");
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
    for hash in proposal.delta.referenced_blobs() {
        let _ = proposal.blobs.get_blob(&hash)?;
    }

    let expected_world_after = match proposal.expected_world_after {
        Some(h) => {
            if !is_valid_hash_64(h) {
                bail!("invalid expected_world_after hash {h:?}");
            }
            h.to_string()
        }
        None => {
            let run_id = next_run_id();
            let probe = create_superposition(
                proposal.workspace,
                proposal.base_hash,
                &run_id,
                "precommit-after",
            )?;
            apply_diff_atomic_checked(
                probe.path(),
                proposal.delta,
                proposal.blobs,
                proposal.base_hash,
                proposal.allow_amend_law,
                proposal.protect_before,
                merkle_hash,
            )?;
            let h = merkle_hash(probe.path())?;
            drop(probe);
            h
        }
    };

    let store = LatticeStore::open(proposal.workspace)?;
    let lock = store.lock_exclusive()?;
    let _ = store.recover_if_needed(proposal.workspace, &lock)?;

    let live_hash = merkle_hash(proposal.workspace)?;
    if live_hash != proposal.base_hash {
        bail!(
            "workspace modified concurrently before commit (expected {}, found {live_hash})",
            proposal.base_hash
        );
    }

    let prior_head = store.head()?;
    let parent = match &prior_head {
        Some(head_id) => {
            let prev = store.load(head_id)?;
            if prev.world_after == proposal.base_hash {
                Some(head_id.clone())
            } else {
                None
            }
        }
        None => None,
    };

    for hash in proposal.delta.referenced_blobs() {
        let bytes = proposal.blobs.get_blob(&hash)?;
        store.put_blob(&hash, &bytes)?;
    }

    let mut failing_before = proposal.failing_before.to_vec();
    failing_before.sort();
    let mut failing_after = proposal.failing_after.to_vec();
    failing_after.sort();

    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    let node = StateNode {
        schema_version: 2,
        id: String::new(),
        parent,
        message: proposal.message.map(|s| s.to_string()),
        world_before: proposal.base_hash.to_string(),
        world_after: expected_world_after.clone(),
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

    store.write_object(&node)?;

    let journal = JournalEntry {
        schema_version: 1,
        kind: JournalKind::Commit,
        node_id: node.id.clone(),
        prior_head,
        target_head: Some(node.id.clone()),
        expected_before: proposal.base_hash.to_string(),
        expected_after: expected_world_after.clone(),
        allow_law_files: proposal.allow_amend_law,
        protect: proposal.protect_before.to_vec(),
    };
    if let Err(e) = store.write_journal(&journal) {
        let _ = store.remove_object(&node.id);
        return Err(e);
    }

    if let Err(e) = apply_diff_atomic_checked(
        proposal.workspace,
        proposal.delta,
        proposal.blobs,
        proposal.base_hash,
        proposal.allow_amend_law,
        proposal.protect_before,
        merkle_hash,
    ) {
        return Err(rollback_commit_failure(
            &store,
            proposal,
            Some(&node.id),
            None,
            "applying workspace diff",
            e,
        ));
    }

    let world_after = match merkle_hash(proposal.workspace) {
        Ok(h) => h,
        Err(e) => {
            return Err(rollback_commit_failure(
                &store,
                proposal,
                Some(&node.id),
                None,
                "hashing world_after",
                e,
            ));
        }
    };
    if world_after != expected_world_after {
        return Err(rollback_commit_failure(
            &store,
            proposal,
            Some(&node.id),
            Some(&world_after),
            "verifying post-apply world hash",
            anyhow::anyhow!(
                "world_after mismatch (expected {expected_world_after}, got {world_after})"
            ),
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

    store.clear_journal()?;
    drop(lock);
    Ok(node)
}

fn is_root_config_change(change: &FileChange) -> bool {
    let path = match change {
        FileChange::Added { path, .. }
        | FileChange::Modified { path, .. }
        | FileChange::Deleted { path, .. } => path,
    };
    let comps: Vec<_> = path.components().collect();
    comps.len() == 1
        && matches!(comps[0], Component::Normal(seg) if is_config_file_name(seg))
}

pub fn crystallize_session(
    ws: &Path,
    id: &str,
    collapse_override: Option<CollapseMode>,
    amend_law: bool,
    message: Option<&str>,
    mut confirm: impl FnMut(&ConfirmationPrompt) -> Result<bool>,
) -> Result<CrystallizeOutcome> {
    if let Some(store) = LatticeStore::open_existing(ws)? {
        let lock = store.lock_exclusive()?;
        let _ = store.recover_if_needed(ws, &lock)?;
    }

    let cfg_before = RusteronConfig::load(ws)?;
    let (canonical_ws, full_id, session_dir) = resolve_session_dir(ws, id)?;
    let session_lock = lock_existing_session(&session_dir)?;
    let (manifest, work_dir) =
        load_verified_under_lock(&canonical_ws, &full_id, &session_dir, &session_lock)?;

    let live_hash = merkle_hash(ws)?;
    if live_hash != manifest.base_hash {
        bail!(
            "workspace modified since session {} opened (expected {}, found {live_hash})",
            manifest.id,
            manifest.base_hash
        );
    }

    let staged = compute_diff(ws, &work_dir, list_tracked_files)?;
    if staged.diff.is_empty() {
        return Ok(CrystallizeOutcome::Rejected {
            reason: "empty diff (no tracked changes in session)".into(),
        });
    }

    let toml_changes: Vec<FileChange> = staged
        .diff
        .changes
        .iter()
        .filter(|c| is_root_config_change(c))
        .cloned()
        .collect();
    for c in &toml_changes {
        if matches!(c, FileChange::Deleted { .. }) {
            bail!("crystallize cannot delete {CONFIG_FILE_NAME}");
        }
    }

    let run_id = next_run_id();
    let probe_after =
        create_superposition(ws, &manifest.base_hash, &run_id, "probe-after")?;
    apply_diff_atomic_checked(
        probe_after.path(),
        &staged.diff,
        &staged.blobs,
        &manifest.base_hash,
        true,
        &[],
        merkle_hash,
    )?;

    let cfg_after = RusteronConfig::load(probe_after.path())?;
    let law_before = law_hash(ws, &cfg_before.field.protect)?;
    let law_after = law_hash(probe_after.path(), &cfg_after.field.protect)?;
    let law_changed = law_before != law_after;

    if law_changed && !amend_law {
        return Ok(CrystallizeOutcome::Rejected {
            reason: "invariant law changed without --amend-law (touches rusteron.toml, .gitignore, or protected path)".into(),
        });
    }

    let mode = collapse_override.unwrap_or(cfg_before.field.collapse);
    if mode == CollapseMode::Auto && (law_changed || amend_law) {
        bail!("--collapse=auto is forbidden with law amendments (--amend-law)");
    }

    if !toml_changes.is_empty() {
        if mode == CollapseMode::Never {
            bail!(
                "--collapse=never cannot evaluate a modified {CONFIG_FILE_NAME} without explicit pre-execution confirmation (use --collapse=ask)"
            );
        }
        let toml_diff = render_unified_diff(
            &WorkspaceDiff {
                changes: toml_changes,
            },
            &staged.blobs,
        )?;
        if !confirm(&ConfirmationPrompt::LawExec { toml_diff })? {
            return Ok(CrystallizeOutcome::Rejected {
                reason: format!("declined modified {CONFIG_FILE_NAME} execution"),
            });
        }
    }

    let report_before = evaluate_in_probe(
        ws,
        Some(&manifest.base_hash),
        &cfg_before.invariant,
        Duration::from_secs(cfg_before.tension.timeout_secs.max(1)),
        &cfg_before.tension.isolation(),
    )?;

    let expected_world_after = merkle_hash(probe_after.path())?;
    let eval_after_probe =
        create_superposition(probe_after.path(), &expected_world_after, &run_id, "eval-after")?;
    let iso_after = cfg_before.tension.isolation().join(&cfg_after.tension.isolation());
    let report_after = evaluate_tension_isolated(
        eval_after_probe.path(),
        &cfg_after.invariant,
        Duration::from_secs(cfg_after.tension.timeout_secs.max(1)),
        &iso_after,
    )?;
    drop(eval_after_probe);
    drop(probe_after);

    let inv_before = invariant_pairs(&cfg_before.invariant);
    let failing_before = sorted_failing_from_report(&report_before);
    let failing_after = sorted_failing_from_report(&report_after);

    if let Err(reason) = validate_transition_acceptance(
        &staged.diff,
        &inv_before,
        &failing_before,
        &failing_after,
        report_before.energy,
        report_after.energy,
        law_changed,
    ) {
        return Ok(CrystallizeOutcome::Rejected { reason });
    }

    let strict_decrease = report_after.energy < report_before.energy && !law_changed;
    validate_collapse_mode(mode, strict_decrease)?;

    let diff_text = render_unified_diff(&staged.diff, &staged.blobs)?;

    match mode {
        CollapseMode::Never => {
            drop(session_lock);
            return Ok(CrystallizeOutcome::DryRunAccepted {
                diff_text,
                energy_before: report_before.energy,
                energy_after: report_after.energy,
                law_changed,
            });
        }
        CollapseMode::Ask => {
            if !confirm(&ConfirmationPrompt::Commit {
                diff: diff_text.clone(),
                energy_before: report_before.energy,
                energy_after: report_after.energy,
                law_changed,
            })? {
                return Ok(CrystallizeOutcome::Rejected {
                    reason: "declined at collapse gate".into(),
                });
            }
        }
        CollapseMode::Auto => {}
    }

    let proposal = TransitionProposal {
        workspace: ws,
        base_hash: &manifest.base_hash,
        expected_world_after: Some(&expected_world_after),
        law_before: &law_before,
        law_after: &law_after,
        allow_amend_law: amend_law,
        protect_before: &cfg_before.field.protect,
        message,
        invariants_before: &inv_before,
        energy_before: report_before.energy,
        energy_after: report_after.energy,
        failing_before: &failing_before,
        failing_after: &failing_after,
        delta: &staged.diff,
        blobs: &staged.blobs,
        mode,
    };

    let node = commit_transition(&proposal)?;
    remove_locked(&session_dir, session_lock)?;
    Ok(CrystallizeOutcome::Committed {
        node: Box::new(node),
        diff_text,
    })
}

fn load_optional_config(dir: &Path) -> Result<Option<RusteronConfig>> {
    let entries = crate::world::find_root_config_entries(dir)?;
    if entries.is_empty() {
        return Ok(None);
    }
    Ok(Some(RusteronConfig::load(dir)?))
}

fn map_lattice_err<T>(res: std::result::Result<T, LatticeError>) -> Result<std::result::Result<T, String>> {
    match res {
        Ok(v) => Ok(Ok(v)),
        Err(LatticeError::Tampered(msg)) => Ok(Err(msg)),
        Err(e) => Err(anyhow::anyhow!(e)),
    }
}

struct VerifiedHead {
    store: LatticeStore,
    head_node: StateNode,
    target_hash: String,
}

fn open_verified_head(
    ws: &Path,
    target_id: Option<&str>,
) -> Result<std::result::Result<VerifiedHead, String>> {
    let Some(store) = (match map_lattice_err(LatticeStore::open_existing(ws))? {
        Ok(s) => s,
        Err(msg) => return Ok(Err(msg)),
    }) else {
        bail!("no lattice store (.rusteron) in {}", ws.display());
    };

    match map_lattice_err(store.has_journal())? {
        Ok(true) => {
            return Ok(Err(
                "unrecovered WAL .rusteron/JOURNAL present (run `rusteron gc` to recover)"
                    .to_string(),
            ));
        }
        Ok(false) => {}
        Err(msg) => return Ok(Err(msg)),
    }

    let head_id = match map_lattice_err(store.head())? {
        Ok(Some(h)) => h,
        Ok(None) => bail!("no HEAD commit in lattice"),
        Err(msg) => return Ok(Err(msg)),
    };

    let head_node = match map_lattice_err(store.load(&head_id))? {
        Ok(n) => n,
        Err(msg) => return Ok(Err(msg)),
    };

    let target_hash = match target_id {
        Some(raw) => match map_lattice_err(store.load(raw))? {
            Ok(n) => n.id,
            Err(msg) => return Ok(Err(msg)),
        },
        None => head_node.id.clone(),
    };

    let live_hash = merkle_hash(ws)?;
    if live_hash != head_node.world_after {
        bail!(
            "workspace is dirty relative to HEAD {} (expected {}, found {live_hash})",
            &head_node.id[..12],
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
    store: &LatticeStore,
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
            FileChange::Added { path, blob, mode }
            | FileChange::Modified {
                path,
                new_blob: blob,
                new_mode: mode,
                ..
            } => {
                if !tracked.contains(path) {
                    return Ok(Err(format!(
                        "post-image path {} is not tracked in workspace",
                        path.display()
                    )));
                }
                if let Err(e) = store.get_blob(blob) {
                    return Ok(Err(format!("blob {blob} invalid: {e:#}")));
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
                let actual_blob = blake3::hash(&disk_bytes).to_hex().to_string();
                if &actual_blob != blob {
                    return Ok(Err(format!(
                        "post-image blob mismatch at {}",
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
            FileChange::Deleted { path, blob, .. } => {
                if let Err(e) = store.get_blob(blob) {
                    return Ok(Err(format!("deleted pre-image blob {blob} invalid: {e:#}")));
                }
                if tracked.contains(path) {
                    return Ok(Err(format!(
                        "deleted path {} is still tracked in workspace",
                        path.display()
                    )));
                }
                // Check no symlink along path & leaf absent or dir
                let mut cur = ws.to_path_buf();
                let mut comps = path.components().peekable();
                while let Some(comp) = comps.next() {
                    cur.push(comp.as_os_str());
                    match fs::symlink_metadata(&cur) {
                        Ok(m) if m.file_type().is_symlink() => {
                            return Ok(Err(format!("symlink in deleted path {}", path.display())));
                        }
                        Ok(m) if comps.peek().is_none() => {
                            if !m.is_dir() {
                                return Ok(Err(format!(
                                    "deleted path {} exists on disk as non-directory",
                                    path.display()
                                )));
                            }
                        }
                        Ok(_) => {}
                        Err(e)
                            if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) =>
                        {
                            break;
                        }
                        Err(e) => return Err(e.into()),
                    }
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
    mut confirm: impl FnMut(&ConfirmationPrompt) -> Result<bool>,
) -> Result<RevertOutcome> {
    if collapse == CollapseMode::Auto {
        bail!("--collapse=auto is forbidden for revert (use --collapse=ask or --collapse=never)");
    }

    let vh = match open_verified_head(ws, target_id)? {
        Ok(v) => v,
        Err(reason) => return Ok(RevertOutcome::Tampered { reason }),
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
        return Ok(RevertOutcome::Rejected {
            reason: format!(
                "HEAD {} amended invariant law (pass --amend-law to revert)",
                &node.id[..12]
            ),
        });
    }

    if let Err(reason) = verify_revert_post_image(ws, &store, &node, law_changed)? {
        return Ok(RevertOutcome::Tampered { reason });
    }

    let inv = node.delta.invert();
    let inverse_diff = render_unified_diff(&inv, &store)?;

    match collapse {
        CollapseMode::Never => {
            return Ok(RevertOutcome::DryRun {
                node_id: node.id,
                inverse_diff,
            });
        }
        CollapseMode::Ask => {
            if !confirm(&ConfirmationPrompt::Revert {
                node_id: node.id.clone(),
                inverse_diff: inverse_diff.clone(),
                law_changed,
            })? {
                return Ok(RevertOutcome::Rejected {
                    reason: "declined revert at collapse gate".into(),
                });
            }
        }
        CollapseMode::Auto => unreachable!("checked above"),
    }

    let lock = store.lock_exclusive()?;
    let _ = store.recover_if_needed(ws, &lock)?;
    match map_lattice_err(store.head())? {
        Ok(Some(cur_head)) if cur_head == node.id => {}
        Ok(cur) => bail!("HEAD changed concurrently during revert prompt (now {cur:?})"),
        Err(reason) => return Ok(RevertOutcome::Tampered { reason }),
    }

    let live_after_prompt = merkle_hash(ws)?;
    if live_after_prompt != node.world_after {
        bail!(
            "workspace changed concurrently during revert prompt (expected {}, found {live_after_prompt})",
            node.world_after
        );
    }

    let protect_after = match verify_revert_post_image(ws, &store, &node, law_changed)? {
        Ok(p) => p,
        Err(reason) => return Ok(RevertOutcome::Tampered { reason }),
    };

    let journal = JournalEntry {
        schema_version: 1,
        kind: JournalKind::Revert,
        node_id: node.id.clone(),
        prior_head: Some(node.id.clone()),
        target_head: node.parent.clone(),
        expected_before: node.world_after.clone(),
        expected_after: node.world_before.clone(),
        allow_law_files: law_changed,
        protect: protect_after.clone(),
    };
    store.write_journal(&journal)?;

    if let Err(e) = apply_diff_atomic_checked(
        ws,
        &inv,
        &store,
        &node.world_after,
        law_changed,
        &protect_after,
        merkle_hash,
    ) {
        let _ = rollback_workspace(
            ws,
            &node.delta,
            &store,
            None,
            law_changed,
            &protect_after,
        );
        let _ = store.clear_journal();
        return Err(e);
    }

    if let Err(e) = store.set_head(node.parent.as_deref()) {
        if let Err(rb_err) = rollback_workspace(
            ws,
            &node.delta,
            &store,
            Some(&node.world_before),
            law_changed,
            &protect_after,
        ) {
            bail!("updating HEAD during revert failed: {e:#}; rollback failed: {rb_err:#}");
        }
        let _ = store.clear_journal();
        return Err(e);
    }

    store.clear_journal()?;
    drop(lock);
    Ok(RevertOutcome::Reverted {
        reverted_id: node.id,
        new_head: node.parent,
        inverse_diff,
    })
}

fn verify_chain_step(
    store: &LatticeStore,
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
        store,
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

    let forward = compute_diff(cur_tree.path(), step_after.path(), list_tracked_files)?;
    if forward.diff.changes != cur_node.delta.changes {
        bail!("forward unitarity diff mismatch");
    }

    Ok(step_after)
}

pub fn verify_node(
    ws: &Path,
    target_id: Option<&str>,
    allow_unsafe_replay: bool,
) -> Result<VerifyOutcome> {
    let vh = match open_verified_head(ws, target_id)? {
        Ok(v) => v,
        Err(reason) => return Ok(VerifyOutcome::Tampered { reason }),
    };
    let (store, head_node, target_hash) = (vh.store, vh.head_node, vh.target_hash);

    let active_cfg = match RusteronConfig::load(ws) {
        Ok(c) => c,
        Err(e) => {
            return Ok(VerifyOutcome::Tampered {
                reason: format!("invalid or missing HEAD {CONFIG_FILE_NAME}: {e:#}"),
            });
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
            return Ok(VerifyOutcome::Tampered {
                reason: format!("cycle detected at {}", &cur_node.id[..12]),
            });
        }
        if expected_world_after
            .as_deref()
            .is_some_and(|exp| exp != cur_node.world_after)
        {
            return Ok(VerifyOutcome::Tampered {
                reason: format!("chain continuity mismatch at {}", &cur_node.id[..12]),
            });
        }

        step_idx += 1;
        let step_after = match verify_chain_step(&store, &cur_tree, &cur_node, &run_id, step_idx) {
            Ok(guard) => guard,
            Err(e) => {
                return Ok(VerifyOutcome::Tampered {
                    reason: format!(
                        "step verification failed at {}: {e:#}",
                        &cur_node.id[..12]
                    ),
                });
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
                return Ok(VerifyOutcome::Tampered {
                    reason: format!("parent {parent_id}: {msg}"),
                });
            }
            Err(LatticeError::NotFound(msg)) => {
                return Ok(VerifyOutcome::Tampered {
                    reason: format!("missing parent {parent_id}: {msg}"),
                });
            }
            Err(e) => return Err(anyhow::anyhow!(e)),
        };
    };

    let cfg_after = match RusteronConfig::load(w_after_guard.path()) {
        Ok(c) => c,
        Err(e) => {
            return Ok(VerifyOutcome::Tampered {
                reason: format!("target post-state {CONFIG_FILE_NAME} invalid/missing: {e:#}"),
            });
        }
    };
    let cfg_before = match load_optional_config(w_before_guard.path()) {
        Ok(c) => c,
        Err(e) => {
            return Ok(VerifyOutcome::Tampered {
                reason: format!("pre-state {CONFIG_FILE_NAME} invalid: {e:#}"),
            });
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
        return Ok(VerifyOutcome::Tampered {
            reason: format!(
                "receipt {} violates transition gate predicate: {reason}",
                &target.id[..12]
            ),
        });
    }

    let active_iso = active_cfg.tension.isolation();
    let iso_after = active_iso.join(&cfg_after.tension.isolation());
    let iso_before = cfg_before
        .as_ref()
        .map(|cb| active_iso.join(&cb.tension.isolation()));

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
            let timeout = Duration::from_secs(cb.tension.timeout_secs.max(1));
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
    let timeout_after = Duration::from_secs(cfg_after.tension.timeout_secs.max(1));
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
        return Ok(VerifyOutcome::Tampered {
            reason: format!(
                "tension replay mismatch for {} (receipt: {}->{}, replayed: {}->{})",
                &target.id[..12],
                target.energy_before,
                target.energy_after,
                replayed_before_energy,
                report_after.energy
            ),
        });
    }

    Ok(VerifyOutcome::Verified {
        node: Box::new(target),
        hops: step_idx,
    })
}

pub fn show_node(ws: &Path, target_id: Option<&str>) -> std::result::Result<ShowOutcome, LatticeError> {
    let Some(store) = LatticeStore::open_existing(ws)? else {
        return Err(LatticeError::NotFound(format!(
            "no lattice store (.rusteron) in {}",
            ws.display()
        )));
    };
    if store.has_journal()? {
        return Err(LatticeError::Tampered(
            "unrecovered WAL .rusteron/JOURNAL present".into(),
        ));
    }
    let resolved_id = match target_id {
        Some(id) => id.to_string(),
        None => store
            .head()?
            .ok_or_else(|| LatticeError::NotFound("no HEAD commit in lattice".into()))?,
    };
    let node = store.load(&resolved_id)?;
    let diff_text = render_unified_diff(&node.delta, &store)
        .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
    Ok(ShowOutcome { node, diff_text })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_has_shared_regression_semantics() {
        let inv = vec![
            ("sec".into(), "true".into()),
            ("ui".into(), "false".into()),
        ];
        assert!(has_shared_regression(
            &inv,
            &[("ui".into(), "false".into())],
            &[("sec".into(), "true".into())],
        ));
        assert!(!has_shared_regression(
            &inv,
            &[("sec".into(), "true".into()), ("ui".into(), "false".into())],
            &[("sec".into(), "true".into())],
        ));
        assert!(!has_shared_regression(
            &inv,
            &[],
            &[("new_inv".into(), "false".into())],
        ));
    }

    #[test]
    fn test_commit_transition_guards_sort_and_epoch_reset() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();
        fs::write(ws.join("a.txt"), "old\n").unwrap();
        let base_hash = merkle_hash(ws).unwrap();
        let law = law_hash(ws, &[]).unwrap();

        let old_b = blake3::hash(b"old\n").to_hex().to_string();
        let new_b = blake3::hash(b"new\n").to_hex().to_string();
        let mut blobs = BTreeMap::new();
        blobs.insert(old_b.clone(), b"old\n".to_vec());
        blobs.insert(new_b.clone(), b"new\n".to_vec());

        let diff = WorkspaceDiff {
            changes: vec![FileChange::Modified {
                path: PathBuf::from("a.txt"),
                old_blob: old_b,
                new_blob: new_b,
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            }],
        };

        let n1 = commit_transition(&TransitionProposal {
            workspace: ws,
            base_hash: &base_hash,
            expected_world_after: None,
            law_before: &law,
            law_after: &law,
            allow_amend_law: false,
            protect_before: &[],
            message: Some("first"),
            invariants_before: &[],
            energy_before: 10,
            energy_after: 5,
            failing_before: &[("z".into(), "rz".into()), ("a".into(), "ra".into())],
            failing_after: &[("a".into(), "ra".into())],
            delta: &diff,
            blobs: &blobs,
            mode: CollapseMode::Auto,
        })
        .unwrap();

        assert_eq!(n1.parent, None);
        assert_eq!(n1.failing_before[0].0, "a");
        assert_eq!(n1.failing_before[1].0, "z");
        assert!(!ws.join(".rusteron/JOURNAL").exists());

        // Out-of-band edit starts a new epoch (parent == None)
        fs::write(ws.join("oob.txt"), "manual\n").unwrap();
        let oob_hash = merkle_hash(ws).unwrap();
        let del_b = blake3::hash(b"new\n").to_hex().to_string();
        let diff2 = WorkspaceDiff {
            changes: vec![FileChange::Deleted {
                path: PathBuf::from("a.txt"),
                blob: del_b,
                mode: Some(0o644),
            }],
        };
        let n2 = commit_transition(&TransitionProposal {
            workspace: ws,
            base_hash: &oob_hash,
            expected_world_after: None,
            law_before: &law,
            law_after: &law,
            allow_amend_law: false,
            protect_before: &[],
            message: None,
            invariants_before: &[],
            energy_before: 5,
            energy_after: 0,
            failing_before: &[("a".into(), "ra".into())],
            failing_after: &[],
            delta: &diff2,
            blobs: &blobs,
            mode: CollapseMode::Auto,
        })
        .unwrap();
        assert_eq!(n2.parent, None);
    }
}
