use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CollapseMode {
    Ask,
    Auto,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileChange {
    Added(PathBuf, Vec<u8>),
    Modified(PathBuf, Vec<u8>, Vec<u8>),
    Deleted(PathBuf, Vec<u8>),
}

impl FileChange {
    pub fn path(&self) -> &Path {
        match self {
            FileChange::Added(p, _)
            | FileChange::Modified(p, _, _)
            | FileChange::Deleted(p, _) => p,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDiff {
    pub changes: Vec<FileChange>,
    pub changed_lines: usize,
}

impl WorkspaceDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum PatchOp {
    Write { path: String, content: String },
    Delete { path: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchPayload {
    pub ops: Vec<PatchOp>,
}

/// Validates a relative patch path: rejects absolute paths, `..` traversal, `.git/`,
/// `rusteron.toml`, and any `.gitignore`.
pub fn validate_patch_path(rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    if rel.is_empty() || p.is_absolute() {
        bail!("invalid patch path `{rel}`: must be non-empty relative path");
    }
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                bail!("forbidden path traversal in patch path `{rel}`");
            }
            std::path::Component::Normal(name) => {
                let s = name.to_string_lossy();
                if s == ".git" || s == ".rusteron" || s == ".gitignore" || s == "rusteron.toml" {
                    bail!("forbidden protected path `{rel}` in patch");
                }
            }
            std::path::Component::CurDir => {}
        }
    }
    Ok(p.to_path_buf())
}

/// Verifies that neither `root.join(rel)` nor any existing ancestor component inside `root`
/// is a symlink (closing symlink write-through escapes in both patch apply and collapse).
pub fn ensure_no_symlink_in_path(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing to traverse or overwrite existing symlink `{}`",
                cur.display()
            );
        }
    }
    Ok(())
}

/// Applies a validated pure `PatchPayload` into an isolated superposition directory `W'`.
pub fn apply_patch_to_dir(dir: &Path, patch: &PatchPayload) -> Result<()> {
    for op in &patch.ops {
        match op {
            PatchOp::Write { path, content } => {
                let rel = validate_patch_path(path)?;
                ensure_no_symlink_in_path(dir, &rel)?;
                let dest = dir.join(&rel);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&dest, content.as_bytes())
                    .with_context(|| format!("applying patch write to {}", dest.display()))?;
            }
            PatchOp::Delete { path } => {
                let rel = validate_patch_path(path)?;
                ensure_no_symlink_in_path(dir, &rel)?;
                let dest = dir.join(&rel);
                if fs::symlink_metadata(&dest).is_ok() {
                    fs::remove_file(&dest)
                        .with_context(|| format!("applying patch delete to {}", dest.display()))?;
                }
            }
        }
    }
    Ok(())
}

/// Validates whether `mode` is permitted for the given convergence result.
/// `--collapse=auto` is strictly forbidden unless tension strictly decreased.
pub fn validate_collapse_mode(mode: CollapseMode, strict_decrease: bool) -> Result<()> {
    if mode == CollapseMode::Auto && !strict_decrease {
        bail!(
            "--collapse=auto is forbidden when tension did not strictly decrease (use --collapse=ask or --collapse=never)"
        );
    }
    Ok(())
}

/// Computes `Δ = diff(base, candidate)` strictly over the tracked file set returned by `filter_files`.
pub fn compute_diff(
    base: &Path,
    candidate: &Path,
    filter_files: impl Fn(&Path) -> Result<BTreeSet<PathBuf>>,
) -> Result<WorkspaceDiff> {
    let base_files = filter_files(base)?;
    let cand_files = filter_files(candidate)?;

    let mut all_paths: BTreeSet<PathBuf> = BTreeSet::new();
    all_paths.extend(base_files.iter().cloned());
    all_paths.extend(cand_files.iter().cloned());

    let mut changes = Vec::new();
    let mut changed_lines = 0usize;

    for rel in all_paths {
        let in_base = base_files.contains(&rel);
        let in_cand = cand_files.contains(&rel);

        match (in_base, in_cand) {
            (false, true) => {
                let full = candidate.join(&rel);
                if fs::symlink_metadata(&full)?.file_type().is_symlink() {
                    bail!(
                        "rejecting candidate: oracle created symlink `{}`",
                        rel.display()
                    );
                }
                let bytes = fs::read(&full)
                    .with_context(|| format!("reading added file {}", rel.display()))?;
                changed_lines += count_changed_lines(&[], &bytes);
                changes.push(FileChange::Added(rel, bytes));
            }
            (true, false) => {
                let full = base.join(&rel);
                let bytes = if fs::symlink_metadata(&full)?.file_type().is_symlink() {
                    Vec::new()
                } else {
                    fs::read(&full)
                        .with_context(|| format!("reading deleted file {}", rel.display()))?
                };
                changed_lines += count_changed_lines(&bytes, &[]);
                changes.push(FileChange::Deleted(rel, bytes));
            }
            (true, true) => {
                let base_full = base.join(&rel);
                let cand_full = candidate.join(&rel);
                let base_is_link = fs::symlink_metadata(&base_full)?.file_type().is_symlink();
                let cand_is_link = fs::symlink_metadata(&cand_full)?.file_type().is_symlink();
                if base_is_link || cand_is_link {
                    let b_tgt = fs::read_link(&base_full).ok();
                    let c_tgt = fs::read_link(&cand_full).ok();
                    if b_tgt != c_tgt {
                        bail!(
                            "rejecting candidate: oracle modified symlink `{}`",
                            rel.display()
                        );
                    }
                    continue;
                }
                let old_bytes = fs::read(&base_full)
                    .with_context(|| format!("reading base file {}", rel.display()))?;
                let new_bytes = fs::read(&cand_full)
                    .with_context(|| format!("reading candidate file {}", rel.display()))?;
                if old_bytes != new_bytes {
                    changed_lines += count_changed_lines(&old_bytes, &new_bytes);
                    changes.push(FileChange::Modified(rel, old_bytes, new_bytes));
                }
            }
            (false, false) => unreachable!(),
        }
    }

    Ok(WorkspaceDiff {
        changes,
        changed_lines,
    })
}

fn count_changed_lines(old: &[u8], new: &[u8]) -> usize {
    match (std::str::from_utf8(old), std::str::from_utf8(new)) {
        (Ok(a), Ok(b)) => TextDiff::from_lines(a, b)
            .iter_all_changes()
            .filter(|c| !matches!(c.tag(), ChangeTag::Equal))
            .count(),
        _ => 1,
    }
}

/// Renders a human-readable unified diff for `Δ`, handling binary files without panicking.
pub fn render_unified_diff(diff: &WorkspaceDiff) -> String {
    let mut out = String::new();
    for change in &diff.changes {
        let rel = change.path().display();
        match change {
            FileChange::Added(_, new_bytes) => {
                out.push_str(&format!("--- /dev/null\n+++ b/{rel}\n"));
                match std::str::from_utf8(new_bytes) {
                    Ok(text) => {
                        let d = TextDiff::from_lines("", text);
                        out.push_str(&d.unified_diff().to_string());
                    }
                    Err(_) => out.push_str("Binary file added\n"),
                }
            }
            FileChange::Deleted(_, old_bytes) => {
                out.push_str(&format!("--- a/{rel}\n+++ /dev/null\n"));
                match std::str::from_utf8(old_bytes) {
                    Ok(text) => {
                        let d = TextDiff::from_lines(text, "");
                        out.push_str(&d.unified_diff().to_string());
                    }
                    Err(_) => out.push_str("Binary file deleted\n"),
                }
            }
            FileChange::Modified(_, old_bytes, new_bytes) => {
                out.push_str(&format!("--- a/{rel}\n+++ b/{rel}\n"));
                match (std::str::from_utf8(old_bytes), std::str::from_utf8(new_bytes)) {
                    (Ok(a), Ok(b)) => {
                        let d = TextDiff::from_lines(a, b);
                        out.push_str(&d.unified_diff().to_string());
                    }
                    _ => out.push_str("Binary files differ\n"),
                }
            }
        }
    }
    out
}

/// Applies `Δ` atomically to `target`, aborting if `target`'s Merkle hash changed concurrently.
pub fn apply_diff_atomic(
    target: &Path,
    diff: &WorkspaceDiff,
    expected_base_hash: &str,
    current_hash_fn: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    let actual_hash = current_hash_fn(target)?;
    if actual_hash != expected_base_hash {
        bail!(
            "collapse aborted: workspace changed concurrently during relaxation (expected {expected_base_hash}, found {actual_hash})"
        );
    }

    for change in &diff.changes {
        match change {
            FileChange::Added(rel, bytes) | FileChange::Modified(rel, _, bytes) => {
                ensure_no_symlink_in_path(target, rel)?;
                let dest = target.join(rel);
                let parent = dest
                    .parent()
                    .ok_or_else(|| anyhow::anyhow!("invalid target path {}", dest.display()))?;
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating parent dir {}", parent.display()))?;

                let file_name = dest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");
                let tmp_path = parent.join(format!(
                    ".{file_name}.rusteron-tmp-{}",
                    std::process::id()
                ));
                let existing_perms = fs::metadata(&dest).ok().map(|m| m.permissions());
                fs::write(&tmp_path, bytes)
                    .with_context(|| format!("writing temp file {}", tmp_path.display()))?;
                if let Some(perms) = existing_perms {
                    let _ = fs::set_permissions(&tmp_path, perms);
                }
                fs::rename(&tmp_path, &dest).with_context(|| {
                    let _ = fs::remove_file(&tmp_path);
                    format!("atomically replacing {}", dest.display())
                })?;
            }
            FileChange::Deleted(rel, _) => {
                let dest = target.join(rel);
                if fs::symlink_metadata(&dest).is_ok() {
                    fs::remove_file(&dest)
                        .with_context(|| format!("removing deleted file {}", dest.display()))?;
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn list_all_files(root: &Path) -> Result<BTreeSet<PathBuf>> {
        let mut set = BTreeSet::new();
        fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<PathBuf>) -> Result<()> {
            for entry in fs::read_dir(cur)? {
                let entry = entry?;
                let p = entry.path();
                if p.is_dir() {
                    walk(base, &p, out)?;
                } else {
                    out.insert(p.strip_prefix(base)?.to_path_buf());
                }
            }
            Ok(())
        }
        walk(root, root, &mut set)?;
        Ok(set)
    }

    #[test]
    fn test_diff_added_modified_deleted_and_binary() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();

        fs::write(base.path().join("keep.txt"), "same\n").unwrap();
        fs::write(cand.path().join("keep.txt"), "same\n").unwrap();

        fs::write(base.path().join("mod.txt"), "old\n").unwrap();
        fs::write(cand.path().join("mod.txt"), "new\n").unwrap();

        fs::write(base.path().join("del.txt"), "gone\n").unwrap();

        fs::create_dir_all(cand.path().join("nested/dir")).unwrap();
        fs::write(cand.path().join("nested/dir/add.txt"), "hello\n").unwrap();

        fs::write(base.path().join("bin.dat"), [0xff, 0x00, 0xfe]).unwrap();
        fs::write(cand.path().join("bin.dat"), [0xff, 0x01, 0xfe]).unwrap();

        let diff = compute_diff(base.path(), cand.path(), list_all_files).unwrap();
        assert_eq!(diff.changes.len(), 4);
        assert!(diff.changed_lines >= 4);

        let rendered = render_unified_diff(&diff);
        assert!(rendered.contains("-old"));
        assert!(rendered.contains("+new"));
        assert!(rendered.contains("+hello"));
        assert!(rendered.contains("Binary files differ"));
    }

    #[test]
    fn test_apply_diff_aborts_on_concurrent_modification() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();
        fs::write(base.path().join("a.txt"), "v1\n").unwrap();
        fs::write(cand.path().join("a.txt"), "v2\n").unwrap();

        let diff = compute_diff(base.path(), cand.path(), list_all_files).unwrap();
        let err = apply_diff_atomic(base.path(), &diff, "hash-before", |_| {
            Ok("hash-changed".to_string())
        })
        .unwrap_err();
        assert!(err.to_string().contains("concurrently"));
        assert_eq!(fs::read_to_string(base.path().join("a.txt")).unwrap(), "v1\n");
    }

    #[test]
    fn test_auto_collapse_rejected_without_strict_decrease() {
        assert!(validate_collapse_mode(CollapseMode::Auto, false).is_err());
        assert!(validate_collapse_mode(CollapseMode::Auto, true).is_ok());
        assert!(validate_collapse_mode(CollapseMode::Ask, false).is_ok());
        assert!(validate_collapse_mode(CollapseMode::Never, false).is_ok());
    }

    #[test]
    fn test_apply_diff_creates_nested_dirs_and_removes_deleted() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();

        fs::write(base.path().join("remove_me.txt"), "bye\n").unwrap();
        fs::create_dir_all(cand.path().join("sub/deep")).unwrap();
        fs::write(cand.path().join("sub/deep/new.txt"), "fresh\n").unwrap();

        let diff = compute_diff(base.path(), cand.path(), list_all_files).unwrap();
        apply_diff_atomic(base.path(), &diff, "same-hash", |_| {
            Ok("same-hash".to_string())
        })
        .unwrap();

        assert!(!base.path().join("remove_me.txt").exists());
        assert_eq!(
            fs::read_to_string(base.path().join("sub/deep/new.txt")).unwrap(),
            "fresh\n"
        );
    }
}
