use crate::field::{SuperpositionFactory, SuperpositionHandle};
use anyhow::{Context, Result};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// RAII guard for an ephemeral Copy-on-Write superposition directory (`W'`).
/// Removes its directory (and any empty parent run/workspace buckets) on drop.
#[derive(Debug)]
pub struct SuperpositionGuard {
    branch_dir: PathBuf,
    runs_root: PathBuf,
}

impl SuperpositionGuard {
    pub fn path(&self) -> &Path {
        &self.branch_dir
    }
}

impl SuperpositionHandle for SuperpositionGuard {
    fn path(&self) -> &Path {
        &self.branch_dir
    }
}

impl Drop for SuperpositionGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.branch_dir);
        let mut cur = self.branch_dir.parent();
        while let Some(p) = cur {
            if p == self.runs_root {
                break;
            }
            if fs::remove_dir(p).is_err() {
                break;
            }
            cur = p.parent();
        }
    }
}

/// Chooses `${XDG_CACHE_HOME:-$HOME/.cache}/rusteron/runs` when it resides on the same
/// filesystem (`st_dev`) as `source` (enabling zero-copy Btrfs/APFS reflinks), falling
/// back to `std::env::temp_dir()/rusteron/runs` otherwise.
pub fn resolve_cache_root(source: &Path) -> PathBuf {
    let xdg_base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")));
    resolve_cache_root_with_base(source, xdg_base.as_deref())
}

pub fn resolve_cache_root_with_base(source: &Path, cache_base: Option<&Path>) -> PathBuf {
    if let Some(base) = cache_base {
        let candidate = base.join("rusteron").join("runs");
        let _ = fs::create_dir_all(&candidate);
        if let (Ok(src_meta), Ok(cand_meta)) = (fs::metadata(source), fs::metadata(&candidate))
            && src_meta.dev() == cand_meta.dev()
        {
            return candidate;
        }
    }

    let fallback = std::env::temp_dir().join("rusteron").join("runs");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

/// Pure-Rust recursive CoW clone using `reflink_copy::reflink_or_copy` (zero-copy on
/// Btrfs/APFS/XFS/ReFS, automatic byte-copy fallback elsewhere; zero shell subprocesses).
fn clone_tree_cow(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("stat {}", src_path.display()))?;

        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src_path)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &dst_path)?;
        } else if meta.is_dir() {
            clone_tree_cow(&src_path, &dst_path)?;
        } else if meta.is_file() {
            reflink_copy::reflink_or_copy(&src_path, &dst_path).with_context(|| {
                format!(
                    "reflink_or_copy {} -> {}",
                    src_path.display(),
                    dst_path.display()
                )
            })?;
            let _ = fs::set_permissions(&dst_path, meta.permissions());
        }
    }
    Ok(())
}

/// Clones `source` into an isolated superposition directory using pure-Rust `reflink_or_copy`.
pub fn create_superposition(
    source: &Path,
    ws_hash: &str,
    run_id: &str,
    label: &str,
) -> Result<SuperpositionGuard> {
    let canonical_source = fs::canonicalize(source)
        .with_context(|| format!("canonicalizing source workspace {}", source.display()))?;
    let runs_root = resolve_cache_root(&canonical_source);
    let short_hash = &ws_hash[..ws_hash.len().min(12)];
    let branch_dir = runs_root.join(short_hash).join(run_id).join(label);

    if branch_dir.exists() {
        fs::remove_dir_all(&branch_dir)?;
    }

    clone_tree_cow(&canonical_source, &branch_dir)?;

    Ok(SuperpositionGuard {
        branch_dir,
        runs_root,
    })
}

pub struct CowSuperpositionFactory {
    pub ws_hash: String,
    pub run_id: String,
}

impl SuperpositionFactory for CowSuperpositionFactory {
    type Handle = SuperpositionGuard;

    fn spawn(&self, source: &Path, label: &str) -> Result<Self::Handle> {
        create_superposition(source, &self.ws_hash, &self.run_id, label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_superposition_isolates_writes_and_cleans_up_on_drop() {
        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join("hello.txt"), "world\n").unwrap();

        let branch_path: PathBuf;
        {
            let guard = create_superposition(ws.path(), "abcdef123456", "run1", "b1").unwrap();
            branch_path = guard.path().to_path_buf();
            assert!(branch_path.join("hello.txt").exists());

            fs::write(branch_path.join("hello.txt"), "mutated\n").unwrap();
            assert_eq!(fs::read_to_string(ws.path().join("hello.txt")).unwrap(), "world\n");
        }
        assert!(!branch_path.exists(), "superposition dir must be deleted on drop");
    }

    #[test]
    fn test_same_dev_prefers_xdg_cache_root() {
        let base = TempDir::new().unwrap();
        let src = base.path().join("ws");
        let cache = base.path().join("cache");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let resolved = resolve_cache_root_with_base(&src, Some(&cache));
        assert_eq!(resolved, cache.join("rusteron").join("runs"));
    }
}
