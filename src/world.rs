use anyhow::{Context, Result};
use ignore::WalkBuilder;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Returns the sorted set of `.gitignore`-filtered relative file paths in `root`,
/// excluding `.git/` and `.rusteron/` internals.
pub fn list_tracked_files(root: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut files = BTreeSet::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .require_git(false)
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            name != ".git" && name != ".rusteron"
        })
        .build();

    for entry in walker {
        let entry = entry?;
        let path = entry.path();
        if path == root {
            continue;
        }
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("reading metadata for {}", path.display()))?;
        if meta.is_file() || meta.file_type().is_symlink() {
            let rel = path.strip_prefix(root)?.to_path_buf();
            files.insert(rel);
        }
    }

    Ok(files)
}

/// Computes a deterministic `blake3` Merkle/content hash over all tracked files in `root`.
/// Handles binary files and symlinks without panicking.
pub fn merkle_hash(root: &Path) -> Result<String> {
    let files = list_tracked_files(root)?;
    let mut hasher = blake3::Hasher::new();

    for rel in files {
        let full = root.join(&rel);
        let meta = fs::symlink_metadata(&full)
            .with_context(|| format!("stat {}", full.display()))?;

        hasher.update(rel.to_string_lossy().as_bytes());
        hasher.update(&[0u8]);

        if meta.file_type().is_symlink() {
            hasher.update(b"L:");
            let target = fs::read_link(&full)
                .with_context(|| format!("read_link {}", full.display()))?;
            hasher.update(target.to_string_lossy().as_bytes());
        } else {
            hasher.update(b"F:");
            let bytes = fs::read(&full).with_context(|| format!("read {}", full.display()))?;
            hasher.update(&bytes);
        }
        hasher.update(&[0u8]);
    }

    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_merkle_hash_deterministic_and_respects_gitignore() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(".gitignore"), "target/\n*.log\n").unwrap();
        fs::write(dir.path().join("main.rs"), "fn main() {}\n").unwrap();
        fs::write(dir.path().join("bin.dat"), [0x00, 0xff, 0x10]).unwrap();

        let h1 = merkle_hash(dir.path()).unwrap();

        // Ignored artifacts and .git/ must NOT change the Merkle hash
        fs::create_dir_all(dir.path().join("target/debug")).unwrap();
        fs::write(dir.path().join("target/debug/app"), "binary").unwrap();
        fs::write(dir.path().join("debug.log"), "ignored").unwrap();
        fs::create_dir_all(dir.path().join(".git")).unwrap();
        fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let h2 = merkle_hash(dir.path()).unwrap();
        assert_eq!(h1, h2);

        // Changing a tracked file MUST change the Merkle hash
        fs::write(dir.path().join("main.rs"), "fn main() { println!(\"hi\"); }\n").unwrap();
        let h3 = merkle_hash(dir.path()).unwrap();
        assert_ne!(h1, h3);
    }
}
