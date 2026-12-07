use crate::sys::sanitize_control_chars;
#[cfg(unix)]
use crate::sys::{DirHandle, LeafStat};
#[cfg(not(unix))]
use crate::sys::{read_regular_file_strict, write_atomic_fsync};
use crate::world::{
    is_config_file_name, is_gitignore_file_name, is_internal_dir_name, matches_protected_prefix,
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use similar::TextDiff;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
#[cfg(not(unix))]
use std::fs;
#[cfg(not(unix))]
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CollapseMode {
    Ask,
    Auto,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileChange {
    Added {
        path: PathBuf,
        blob: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
    },
    Modified {
        path: PathBuf,
        old_blob: String,
        new_blob: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old_mode: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_mode: Option<u32>,
    },
    Deleted {
        path: PathBuf,
        blob: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub changes: Vec<FileChange>,
}

pub trait BlobLookup {
    fn get_blob(&self, hash: &str) -> Result<Vec<u8>>;
}

pub(crate) fn is_valid_hash_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl BlobLookup for BTreeMap<String, Vec<u8>> {
    fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        if !is_valid_hash_64(hash) {
            bail!("invalid blob hash {hash:?}");
        }
        let bytes = self
            .get(hash)
            .ok_or_else(|| anyhow::anyhow!("missing blob {hash}"))?;
        let actual = blake3::hash(bytes).to_hex().to_string();
        if actual != hash {
            bail!("blob hash mismatch for {hash}: actual {actual}");
        }
        Ok(bytes.clone())
    }
}

#[derive(Debug, Clone, Default)]
pub struct StagedDiff {
    pub diff: WorkspaceDiff,
    pub blobs: BTreeMap<String, Vec<u8>>,
}

impl WorkspaceDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn invert(&self) -> WorkspaceDiff {
        let changes = self
            .changes
            .iter()
            .map(|c| match c {
                FileChange::Added { path, blob, mode } => FileChange::Deleted {
                    path: path.clone(),
                    blob: blob.clone(),
                    mode: *mode,
                },
                FileChange::Deleted { path, blob, mode } => FileChange::Added {
                    path: path.clone(),
                    blob: blob.clone(),
                    mode: *mode,
                },
                FileChange::Modified {
                    path,
                    old_blob,
                    new_blob,
                    old_mode,
                    new_mode,
                } => FileChange::Modified {
                    path: path.clone(),
                    old_blob: new_blob.clone(),
                    new_blob: old_blob.clone(),
                    old_mode: *new_mode,
                    new_mode: *old_mode,
                },
            })
            .collect();
        WorkspaceDiff { changes }
    }

    pub fn referenced_blobs(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for c in &self.changes {
            match c {
                FileChange::Added { blob, .. } | FileChange::Deleted { blob, .. } => {
                    out.insert(blob.clone());
                }
                FileChange::Modified {
                    old_blob, new_blob, ..
                } => {
                    out.insert(old_blob.clone());
                    out.insert(new_blob.clone());
                }
            }
        }
        out
    }

    pub fn changed_lines(&self, blobs: &impl BlobLookup) -> Result<usize> {
        let mut lines = 0usize;
        for c in &self.changes {
            match c {
                FileChange::Added { blob, .. } | FileChange::Deleted { blob, .. } => {
                    let bytes = blobs.get_blob(blob)?;
                    lines += count_bytes_lines(&bytes);
                }
                FileChange::Modified {
                    old_blob, new_blob, ..
                } => {
                    if old_blob != new_blob {
                        let old_b = blobs.get_blob(old_blob)?;
                        let new_b = blobs.get_blob(new_blob)?;
                        lines += count_changed_lines(&old_b, &new_b);
                    }
                }
            }
        }
        Ok(lines)
    }
}

fn format_unix_mode(mode: u32) -> String {
    format!("{:06o}", 0o100_000 | (mode & 0o777))
}

pub fn validate_strict_relative_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("diff path must not be empty");
    }
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 diff path: {}", path.display()))?;
    if raw.contains('\0') || raw.contains('\\') {
        bail!("forbidden control or backslash character in path `{raw}`");
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid segment `{seg}` in diff path `{raw}`");
        }
    }
    for comp in path.components() {
        match comp {
            Component::Normal(s) if is_internal_dir_name(s) => {
                bail!("forbidden internal path component in `{raw}`");
            }
            Component::Normal(_) => {}
            _ => bail!("non-normal path component in `{raw}`"),
        }
    }
    Ok(())
}

fn validate_no_post_state_ancestor_collisions(diff: &WorkspaceDiff) -> Result<()> {
    let mut surviving_dirs: BTreeSet<String> = BTreeSet::new();
    let mut surviving_files: BTreeSet<String> = BTreeSet::new();

    for c in &diff.changes {
        let (path, is_surviving) = match c {
            FileChange::Added { path, .. } | FileChange::Modified { path, .. } => (path, true),
            FileChange::Deleted { path, .. } => (path, false),
        };
        if !is_surviving {
            continue;
        }
        let raw = path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path: {}", path.display()))?;
        let lower = raw.to_ascii_lowercase();
        surviving_files.insert(lower.clone());
        let mut cur = Path::new(&lower);
        while let Some(parent) = cur.parent() {
            if parent.as_os_str().is_empty() {
                break;
            }
            surviving_dirs.insert(parent.to_string_lossy().into_owned());
            cur = parent;
        }
    }

    for f in &surviving_files {
        if surviving_dirs.contains(f) {
            bail!("diff has file/directory ancestor collision at `{f}`");
        }
    }
    Ok(())
}

pub fn validate_diff(diff: &WorkspaceDiff, allow_law_files: bool, protect: &[PathBuf]) -> Result<()> {
    let mut seen_ci = BTreeSet::new();

    for c in &diff.changes {
        let (path, blobs, modes) = match c {
            FileChange::Added { path, blob, mode } => {
                (path, vec![blob.as_str()], vec![*mode])
            }
            FileChange::Deleted { path, blob, mode } => {
                (path, vec![blob.as_str()], vec![*mode])
            }
            FileChange::Modified {
                path,
                old_blob,
                new_blob,
                old_mode,
                new_mode,
            } => (
                path,
                vec![old_blob.as_str(), new_blob.as_str()],
                vec![*old_mode, *new_mode],
            ),
        };

        validate_strict_relative_path(path)?;
        let raw_lower = path
            .to_str()
            .expect("validated UTF-8")
            .to_ascii_lowercase();
        if !seen_ci.insert(raw_lower) {
            bail!("duplicate or case-colliding path in diff: {}", path.display());
        }

        for b in blobs {
            if !is_valid_hash_64(b) {
                bail!("invalid blob hash `{b}` in diff for {}", path.display());
            }
        }
        for m in modes.into_iter().flatten() {
            if m > 0o777 {
                bail!(
                    "forbidden special permission bits {:o} on {}",
                    m,
                    path.display()
                );
            }
        }

        if !allow_law_files {
            let comps: Vec<_> = path.components().collect();
            if comps.len() == 1
                && let Component::Normal(first) = comps[0]
                && is_config_file_name(first)
            {
                bail!("diff cannot touch {} without --amend-law", path.display());
            }
            if let Some(Component::Normal(file_name)) = comps.last()
                && is_gitignore_file_name(file_name)
            {
                bail!("diff cannot touch {} without --amend-law", path.display());
            }
            if matches_protected_prefix(path, protect) {
                bail!(
                    "diff touches protected path {} without --amend-law",
                    path.display()
                );
            }
        }
    }

    validate_no_post_state_ancestor_collisions(diff)?;
    Ok(())
}

pub fn validate_collapse_mode(mode: CollapseMode, strict_decrease: bool) -> Result<()> {
    if mode == CollapseMode::Auto && !strict_decrease {
        bail!("--collapse=auto requires strictly decreasing tension without law amendment");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeLeaf {
    NotFound,
    Regular { mode: u32 },
    Dir { mode: u32 },
    Symlink,
    Special,
}

#[cfg(unix)]
struct TreeRoot {
    dir: DirHandle,
}

#[cfg(unix)]
struct TreeParent {
    dir: DirHandle,
}

#[cfg(unix)]
impl TreeRoot {
    fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            dir: DirHandle::open_root(path)?,
        })
    }

    fn open_parent_existing(&self, rel: &Path) -> Result<Option<TreeParent>> {
        let mut cur = self.dir.open_subdir(OsStr::new("."))?;
        let mut comps = rel.components().peekable();
        while let Some(comp) = comps.next() {
            if comps.peek().is_none() {
                return Ok(Some(TreeParent { dir: cur }));
            }
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in {}", rel.display());
            };
            match cur.stat_leaf(seg)? {
                TreeLeafStatus::Symlink => bail!("refusing symlink ancestor in {}", rel.display()),
                LeafStat::Dir { .. } => {
                    cur = cur.open_subdir(seg)?;
                }
                LeafStat::NotFound => return Ok(None),
                LeafStat::RegularFile { .. } | LeafStat::Special => return Ok(None),
            }
        }
        Ok(Some(TreeParent { dir: cur }))
    }

    fn ensure_no_symlink(&self, rel: &Path) -> Result<()> {
        let mut cur = self.dir.open_subdir(OsStr::new("."))?;
        let mut comps = rel.components().peekable();
        while let Some(comp) = comps.next() {
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in {}", rel.display());
            };
            match cur.stat_leaf(seg)? {
                LeafStat::Symlink => bail!("refusing symlink at {}", rel.display()),
                LeafStat::Dir { .. } => {
                    if comps.peek().is_some() {
                        cur = cur.open_subdir(seg)?;
                    }
                }
                LeafStat::RegularFile { .. } | LeafStat::NotFound => {
                    if comps.peek().is_some() {
                        return Ok(());
                    }
                }
                LeafStat::Special => {
                    if comps.peek().is_none() {
                        bail!("refusing special file at {}", rel.display());
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn open_or_create_parents(
        &self,
        rel: &Path,
        created_dirs: &mut Vec<PathBuf>,
    ) -> Result<TreeParent> {
        let mut cur = self.dir.open_subdir(OsStr::new("."))?;
        let mut cur_rel = PathBuf::new();
        let mut comps = rel.components().peekable();
        while let Some(comp) = comps.next() {
            if comps.peek().is_none() {
                break;
            }
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in {}", rel.display());
            };
            cur_rel.push(seg);
            match cur.stat_leaf(seg)? {
                LeafStat::Symlink => bail!("refusing symlink ancestor {}", cur_rel.display()),
                LeafStat::Dir { .. } => {
                    cur = cur.open_subdir(seg)?;
                }
                LeafStat::NotFound => {
                    cur.mkdir_leaf(seg, 0o755)?;
                    created_dirs.push(cur_rel.clone());
                    cur = cur.open_subdir(seg)?;
                }
                LeafStat::RegularFile { .. } | LeafStat::Special => {
                    bail!(
                        "cannot create parent directory {}: blocked by non-directory",
                        cur_rel.display()
                    );
                }
            }
        }
        Ok(TreeParent { dir: cur })
    }
}

#[cfg(unix)]
use LeafStat as TreeLeafStatus;

#[cfg(unix)]
impl TreeParent {
    fn stat_leaf(&self, name: &OsStr) -> Result<TreeLeaf> {
        match self.dir.stat_leaf(name)? {
            LeafStat::NotFound => Ok(TreeLeaf::NotFound),
            LeafStat::RegularFile { mode, .. } => Ok(TreeLeaf::Regular { mode }),
            LeafStat::Dir { mode } => Ok(TreeLeaf::Dir { mode }),
            LeafStat::Symlink => Ok(TreeLeaf::Symlink),
            LeafStat::Special => Ok(TreeLeaf::Special),
        }
    }

    fn read_regular_leaf(&self, name: &OsStr) -> Result<(u32, Vec<u8>)> {
        self.dir.read_regular_leaf(name)
    }

    fn readlink_leaf(&self, name: &OsStr) -> Result<PathBuf> {
        self.dir.readlink_leaf(name)
    }

    fn write_atomic_leaf(&self, name: &OsStr, bytes: &[u8], mode: Option<u32>) -> Result<()> {
        self.dir.write_atomic_leaf(name, bytes, mode)
    }

    fn unlink_leaf(&self, name: &OsStr) -> Result<()> {
        self.dir.unlink_leaf(name)
    }

    fn rmdir_leaf(&self, name: &OsStr) -> Result<()> {
        self.dir.rmdir_leaf(name)
    }

    fn is_dir_empty(&self) -> Result<bool> {
        Ok(self.dir.read_dir_names()?.is_empty())
    }
}

#[cfg(not(unix))]
struct TreeRoot {
    root: PathBuf,
}

#[cfg(not(unix))]
struct TreeParent {
    dir: PathBuf,
}

#[cfg(not(unix))]
impl TreeRoot {
    fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            root: path.to_path_buf(),
        })
    }

    fn open_parent_existing(&self, rel: &Path) -> Result<Option<TreeParent>> {
        let mut cur = self.root.clone();
        let mut comps = rel.components().peekable();
        while let Some(comp) = comps.next() {
            if comps.peek().is_none() {
                return Ok(Some(TreeParent { dir: cur }));
            }
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in {}", rel.display());
            };
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!("refusing symlink ancestor in {}", rel.display());
                }
                Ok(m) if m.is_dir() => {}
                Ok(_) => return Ok(None),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    return Ok(None);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(Some(TreeParent { dir: cur }))
    }

    fn ensure_no_symlink(&self, rel: &Path) -> Result<()> {
        let mut cur = self.root.clone();
        for comp in rel.components() {
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in {}", rel.display());
            };
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    bail!("refusing symlink at {}", rel.display());
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn open_or_create_parents(
        &self,
        rel: &Path,
        created_dirs: &mut Vec<PathBuf>,
    ) -> Result<TreeParent> {
        let mut cur = self.root.clone();
        let mut cur_rel = PathBuf::new();
        let mut comps = rel.components().peekable();
        while let Some(comp) = comps.next() {
            if comps.peek().is_none() {
                break;
            }
            let Component::Normal(seg) = comp else {
                bail!("non-normal component in {}", rel.display());
            };
            cur.push(seg);
            cur_rel.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                    bail!("invalid parent directory {}", cur_rel.display());
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    fs::create_dir(&cur)?;
                    created_dirs.push(cur_rel.clone());
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(TreeParent { dir: cur })
    }
}

#[cfg(not(unix))]
impl TreeParent {
    fn stat_leaf(&self, name: &OsStr) -> Result<TreeLeaf> {
        let p = self.dir.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.file_type().is_symlink() => Ok(TreeLeaf::Symlink),
            Ok(m) if m.is_file() => Ok(TreeLeaf::Regular { mode: 0o644 }),
            Ok(m) if m.is_dir() => Ok(TreeLeaf::Dir { mode: 0o755 }),
            Ok(_) => Ok(TreeLeaf::Special),
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                Ok(TreeLeaf::NotFound)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn read_regular_leaf(&self, name: &OsStr) -> Result<(u32, Vec<u8>)> {
        let (_m, bytes) = read_regular_file_strict(&self.dir.join(name))?;
        Ok((0o644, bytes))
    }

    fn readlink_leaf(&self, name: &OsStr) -> Result<PathBuf> {
        Ok(fs::read_link(self.dir.join(name))?)
    }

    fn write_atomic_leaf(&self, name: &OsStr, bytes: &[u8], mode: Option<u32>) -> Result<()> {
        write_atomic_fsync(&self.dir.join(name), bytes, mode.unwrap_or(0o644))
    }

    fn unlink_leaf(&self, name: &OsStr) -> Result<()> {
        Ok(fs::remove_file(self.dir.join(name))?)
    }

    fn rmdir_leaf(&self, name: &OsStr) -> Result<()> {
        Ok(fs::remove_dir(self.dir.join(name))?)
    }

    fn is_dir_empty(&self) -> Result<bool> {
        Ok(fs::read_dir(&self.dir)?.next().is_none())
    }
}

fn leaf_name(rel: &Path) -> Result<&OsStr> {
    rel.file_name()
        .ok_or_else(|| anyhow::anyhow!("missing file name in {}", rel.display()))
}

fn opt_mode(mode: u32) -> Option<u32> {
    if cfg!(unix) {
        Some(mode & 0o777)
    } else {
        None
    }
}

fn diff_added_entry(
    cand_root: &TreeRoot,
    rel: &Path,
    blobs: &mut BTreeMap<String, Vec<u8>>,
) -> Result<FileChange> {
    let parent = cand_root
        .open_parent_existing(rel)?
        .ok_or_else(|| anyhow::anyhow!("missing parent for added {}", rel.display()))?;
    let name = leaf_name(rel)?;
    match parent.stat_leaf(name)? {
        TreeLeaf::Regular { .. } => {
            let (mode, bytes) = parent.read_regular_leaf(name)?;
            let blob = blake3::hash(&bytes).to_hex().to_string();
            blobs.entry(blob.clone()).or_insert(bytes);
            Ok(FileChange::Added {
                path: rel.to_path_buf(),
                blob,
                mode: opt_mode(mode),
            })
        }
        TreeLeaf::Symlink => bail!("refusing added symlink {}", rel.display()),
        _ => bail!("added path {} is not a regular file", rel.display()),
    }
}

fn diff_deleted_entry(
    base_root: &TreeRoot,
    cand_root: &TreeRoot,
    rel: &Path,
    blobs: &mut BTreeMap<String, Vec<u8>>,
) -> Result<Option<FileChange>> {
    let base_parent = base_root
        .open_parent_existing(rel)?
        .ok_or_else(|| anyhow::anyhow!("missing base parent for {}", rel.display()))?;
    let name = leaf_name(rel)?;
    let (mode, bytes) = match base_parent.stat_leaf(name)? {
        TreeLeaf::Regular { .. } => base_parent.read_regular_leaf(name)?,
        TreeLeaf::Symlink => bail!("refusing deleted symlink {}", rel.display()),
        _ => bail!("deleted base path {} is not a regular file", rel.display()),
    };

    cand_root.ensure_no_symlink(rel)?;
    if let Some(cand_parent) = cand_root.open_parent_existing(rel)? {
        match cand_parent.stat_leaf(name)? {
            TreeLeaf::NotFound | TreeLeaf::Dir { .. } => {}
            TreeLeaf::Regular { .. } => {
                // File still exists on disk as a regular file, newly excluded via .gitignore.
                return Ok(None);
            }
            TreeLeaf::Symlink | TreeLeaf::Special => {
                bail!("refusing symlink or special file at {}", rel.display());
            }
        }
    }

    let blob = blake3::hash(&bytes).to_hex().to_string();
    blobs.entry(blob.clone()).or_insert(bytes);
    Ok(Some(FileChange::Deleted {
        path: rel.to_path_buf(),
        blob,
        mode: opt_mode(mode),
    }))
}

fn diff_modified_entry(
    base_root: &TreeRoot,
    cand_root: &TreeRoot,
    rel: &Path,
    blobs: &mut BTreeMap<String, Vec<u8>>,
) -> Result<Option<FileChange>> {
    let base_parent = base_root
        .open_parent_existing(rel)?
        .ok_or_else(|| anyhow::anyhow!("missing base parent for {}", rel.display()))?;
    let cand_parent = cand_root
        .open_parent_existing(rel)?
        .ok_or_else(|| anyhow::anyhow!("missing candidate parent for {}", rel.display()))?;
    let name = leaf_name(rel)?;

    match (base_parent.stat_leaf(name)?, cand_parent.stat_leaf(name)?) {
        (TreeLeaf::Symlink, TreeLeaf::Symlink) => {
            let b_tgt = base_parent.readlink_leaf(name)?;
            let c_tgt = cand_parent.readlink_leaf(name)?;
            if b_tgt != c_tgt {
                bail!("refusing modified symlink {}", rel.display());
            }
            Ok(None)
        }
        (TreeLeaf::Regular { .. }, TreeLeaf::Regular { .. }) => {
            let (old_mode_raw, old_bytes) = base_parent.read_regular_leaf(name)?;
            let (new_mode_raw, new_bytes) = cand_parent.read_regular_leaf(name)?;
            let old_mode = opt_mode(old_mode_raw);
            let new_mode = opt_mode(new_mode_raw);
            let old_blob = blake3::hash(&old_bytes).to_hex().to_string();
            let new_blob = blake3::hash(&new_bytes).to_hex().to_string();
            if old_blob == new_blob && old_mode == new_mode {
                return Ok(None);
            }
            blobs.entry(old_blob.clone()).or_insert(old_bytes);
            if new_blob != old_blob {
                blobs.entry(new_blob.clone()).or_insert(new_bytes);
            }
            Ok(Some(FileChange::Modified {
                path: rel.to_path_buf(),
                old_blob,
                new_blob,
                old_mode,
                new_mode,
            }))
        }
        _ => bail!(
            "unsupported file-type transition or symlink at {}",
            rel.display()
        ),
    }
}

pub fn compute_diff(
    base: &Path,
    candidate: &Path,
    filter_files: impl Fn(&Path) -> Result<BTreeSet<PathBuf>>,
) -> Result<StagedDiff> {
    let base_files = filter_files(base)?;
    let cand_files = filter_files(candidate)?;
    let all: BTreeSet<PathBuf> = base_files.union(&cand_files).cloned().collect();

    let base_root = TreeRoot::open(base)?;
    let cand_root = TreeRoot::open(candidate)?;
    let mut changes = Vec::new();
    let mut blobs = BTreeMap::new();

    for rel in all {
        validate_strict_relative_path(&rel)?;
        let in_base = base_files.contains(&rel);
        let in_cand = cand_files.contains(&rel);
        match (in_base, in_cand) {
            (false, true) => changes.push(diff_added_entry(&cand_root, &rel, &mut blobs)?),
            (true, false) => {
                if let Some(ch) = diff_deleted_entry(&base_root, &cand_root, &rel, &mut blobs)? {
                    changes.push(ch);
                }
            }
            (true, true) => {
                if let Some(ch) = diff_modified_entry(&base_root, &cand_root, &rel, &mut blobs)? {
                    changes.push(ch);
                }
            }
            (false, false) => unreachable!(),
        }
    }

    Ok(StagedDiff {
        diff: WorkspaceDiff { changes },
        blobs,
    })
}

fn count_bytes_lines(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.lines().count().max(1),
        Err(_) => 1,
    }
}

fn count_changed_lines(old: &[u8], new: &[u8]) -> usize {
    match (std::str::from_utf8(old), std::str::from_utf8(new)) {
        (Ok(o), Ok(n)) => TextDiff::from_lines(o, n)
            .iter_all_changes()
            .filter(|c| !matches!(c.tag(), similar::ChangeTag::Equal))
            .count(),
        _ => usize::from(old != new),
    }
}

fn sanitize_unified_hunks(hunks: &str) -> String {
    let mut out = String::with_capacity(hunks.len());
    for chunk in hunks.split_inclusive('\n') {
        let (body, nl) = match chunk.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (chunk, ""),
        };
        out.push_str(&sanitize_control_chars(body, false));
        out.push_str(nl);
    }
    out
}

pub fn render_unified_diff(diff: &WorkspaceDiff, blobs: &impl BlobLookup) -> Result<String> {
    let mut out = String::new();
    for c in &diff.changes {
        match c {
            FileChange::Added { path, blob, mode } => {
                let p = sanitize_control_chars(&path.display().to_string(), true);
                let bytes = blobs.get_blob(blob)?;
                out.push_str(&format!("--- /dev/null\n+++ b/{p}\n"));
                if let Some(m) = mode {
                    out.push_str(&format!("new file mode {}\n", format_unix_mode(*m)));
                }
                match std::str::from_utf8(&bytes) {
                    Ok(text) => {
                        let u = TextDiff::from_lines("", text).unified_diff().to_string();
                        out.push_str(&sanitize_unified_hunks(&u));
                    }
                    Err(_) => out.push_str("Binary files differ\n"),
                }
            }
            FileChange::Deleted { path, blob, mode } => {
                let p = sanitize_control_chars(&path.display().to_string(), true);
                let bytes = blobs.get_blob(blob)?;
                out.push_str(&format!("--- a/{p}\n+++ /dev/null\n"));
                if let Some(m) = mode {
                    out.push_str(&format!("deleted file mode {}\n", format_unix_mode(*m)));
                }
                match std::str::from_utf8(&bytes) {
                    Ok(text) => {
                        let u = TextDiff::from_lines(text, "").unified_diff().to_string();
                        out.push_str(&sanitize_unified_hunks(&u));
                    }
                    Err(_) => out.push_str("Binary files differ\n"),
                }
            }
            FileChange::Modified {
                path,
                old_blob,
                new_blob,
                old_mode,
                new_mode,
            } => {
                let p = sanitize_control_chars(&path.display().to_string(), true);
                out.push_str(&format!("--- a/{p}\n+++ b/{p}\n"));
                if old_mode != new_mode
                    && let (Some(om), Some(nm)) = (old_mode, new_mode)
                {
                    out.push_str(&format!(
                        "old mode {}\nnew mode {}\n",
                        format_unix_mode(*om),
                        format_unix_mode(*nm)
                    ));
                }
                if old_blob != new_blob {
                    let old_bytes = blobs.get_blob(old_blob)?;
                    let new_bytes = blobs.get_blob(new_blob)?;
                    match (std::str::from_utf8(&old_bytes), std::str::from_utf8(&new_bytes)) {
                        (Ok(o), Ok(n)) => {
                            let u = TextDiff::from_lines(o, n).unified_diff().to_string();
                            out.push_str(&sanitize_unified_hunks(&u));
                        }
                        _ => out.push_str("Binary files differ\n"),
                    }
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug)]
enum PrevState {
    Absent,
    Existed { bytes: Vec<u8>, mode: Option<u32> },
}

#[derive(Debug)]
enum RollbackOp {
    File {
        rel: PathBuf,
        prev: PrevState,
    },
    DirCreated {
        rel: PathBuf,
    },
    DirRemoved {
        rel: PathBuf,
        mode: u32,
    },
}

fn prune_empty_parents_logged(
    root: &TreeRoot,
    rel_file: &Path,
    rollback_log: &mut Vec<RollbackOp>,
) {
    let mut cur = rel_file.parent();
    while let Some(dir_rel) = cur {
        if dir_rel.as_os_str().is_empty() {
            break;
        }
        let Ok(Some(parent)) = root.open_parent_existing(dir_rel) else {
            break;
        };
        let Ok(name) = leaf_name(dir_rel) else {
            break;
        };
        let mode = match parent.stat_leaf(name) {
            Ok(TreeLeaf::Dir { mode }) => mode,
            _ => break,
        };
        let Ok(sub) = root.open_parent_existing(&dir_rel.join(".dummy")) else {
            break;
        };
        let Some(sub) = sub else {
            break;
        };
        if sub.is_dir_empty().unwrap_or(false) && parent.rmdir_leaf(name).is_ok() {
            rollback_log.push(RollbackOp::DirRemoved {
                rel: dir_rel.to_path_buf(),
                mode,
            });
            cur = dir_rel.parent();
        } else {
            break;
        }
    }
}

fn prune_empty_parents_best_effort(root: &TreeRoot, rel_file: &Path) {
    let mut cur = rel_file.parent();
    while let Some(dir_rel) = cur {
        if dir_rel.as_os_str().is_empty() {
            break;
        }
        let Ok(Some(parent)) = root.open_parent_existing(dir_rel) else {
            break;
        };
        let Ok(name) = leaf_name(dir_rel) else {
            break;
        };
        let Ok(Some(sub)) = root.open_parent_existing(&dir_rel.join(".dummy")) else {
            break;
        };
        if sub.is_dir_empty().unwrap_or(false) && parent.rmdir_leaf(name).is_ok() {
            cur = dir_rel.parent();
        } else {
            break;
        }
    }
}

fn ensure_dir_chain_with_mode(root: &TreeRoot, rel_dir: &Path, leaf_mode: u32) -> Result<()> {
    let mut dummy = Vec::new();
    let parent = root.open_or_create_parents(&rel_dir.join(".leaf"), &mut dummy)?;
    let _ = parent;
    #[cfg(unix)]
    if let Some(p) = root.open_parent_existing(rel_dir)? {
        use rustix::fs::{Mode, fchmod};
        let name = leaf_name(rel_dir)?;
        if let Ok(sub) = p.dir.open_subdir(name) {
            let _ = fchmod(sub.as_fd(), Mode::from_bits_truncate((leaf_mode & 0o777) as _));
        }
    }
    #[cfg(not(unix))]
    let _ = leaf_mode;
    Ok(())
}

fn replay_rollback(root: &TreeRoot, rollback_log: Vec<RollbackOp>) -> Result<()> {
    let mut errs = Vec::new();
    for op in rollback_log.into_iter().rev() {
        let res = match op {
            RollbackOp::DirCreated { rel } => (|| -> Result<()> {
                if let Some(parent) = root.open_parent_existing(&rel)?
                    && let TreeLeaf::Dir { .. } = parent.stat_leaf(leaf_name(&rel)?)?
                {
                    parent.rmdir_leaf(leaf_name(&rel)?)?;
                }
                Ok(())
            })(),
            RollbackOp::DirRemoved { rel, mode } => ensure_dir_chain_with_mode(root, &rel, mode),
            RollbackOp::File {
                rel,
                prev: PrevState::Absent,
            } => (|| -> Result<()> {
                if let Some(parent) = root.open_parent_existing(&rel)?
                    && let TreeLeaf::Regular { .. } = parent.stat_leaf(leaf_name(&rel)?)?
                {
                    parent.unlink_leaf(leaf_name(&rel)?)?;
                }
                Ok(())
            })(),
            RollbackOp::File {
                rel,
                prev: PrevState::Existed { bytes, mode },
            } => (|| -> Result<()> {
                let mut created = Vec::new();
                let parent = root.open_or_create_parents(&rel, &mut created)?;
                parent.write_atomic_leaf(leaf_name(&rel)?, &bytes, mode)
            })(),
        };
        if let Err(e) = res {
            errs.push(format!("{e:#}"));
        }
    }
    if !errs.is_empty() {
        bail!("rollback failures: {}", errs.join("; "));
    }
    Ok(())
}

fn load_all_diff_blobs(
    diff: &WorkspaceDiff,
    blobs: &impl BlobLookup,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut map = BTreeMap::new();
    for hash in diff.referenced_blobs() {
        let bytes = blobs.get_blob(&hash)?;
        map.insert(hash, bytes);
    }
    Ok(map)
}

#[cfg(test)]
type FaultHook<'a> = dyn FnMut(usize) -> Result<()> + 'a;

pub fn apply_diff_atomic(
    target: &Path,
    diff: &WorkspaceDiff,
    blobs: &impl BlobLookup,
    expected_base_hash: &str,
    current_hash_fn: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    apply_diff_atomic_checked(
        target,
        diff,
        blobs,
        expected_base_hash,
        false,
        &[],
        current_hash_fn,
    )
}

pub fn apply_diff_atomic_checked(
    target: &Path,
    diff: &WorkspaceDiff,
    blobs: &impl BlobLookup,
    expected_base_hash: &str,
    allow_law_files: bool,
    protect: &[PathBuf],
    current_hash_fn: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    apply_diff_atomic_inner(
        target,
        diff,
        blobs,
        expected_base_hash,
        allow_law_files,
        protect,
        current_hash_fn,
        #[cfg(test)]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_diff_atomic_inner(
    target: &Path,
    diff: &WorkspaceDiff,
    blobs: &impl BlobLookup,
    expected_base_hash: &str,
    allow_law_files: bool,
    protect: &[PathBuf],
    current_hash_fn: impl Fn(&Path) -> Result<String>,
    #[cfg(test)] mut fault_hook: Option<&mut FaultHook<'_>>,
) -> Result<()> {
    validate_diff(diff, allow_law_files, protect)?;
    let loaded_blobs = load_all_diff_blobs(diff, blobs)?;

    let current = current_hash_fn(target)?;
    if current != expected_base_hash {
        bail!(
            "workspace modified concurrently before collapse (expected {expected_base_hash}, found {current})"
        );
    }

    let root = TreeRoot::open(target)?;
    for c in &diff.changes {
        let path = match c {
            FileChange::Added { path, .. }
            | FileChange::Modified { path, .. }
            | FileChange::Deleted { path, .. } => path,
        };
        root.ensure_no_symlink(path)?;
    }

    let mut rollback_log: Vec<RollbackOp> = Vec::new();
    let apply_res = (|| -> Result<()> {
        // 1. Delete phase deepest-first so dir -> file swaps succeed cleanly.
        let mut deletions: Vec<(&PathBuf, &String)> = diff
            .changes
            .iter()
            .filter_map(|c| match c {
                FileChange::Deleted { path, blob, .. } => Some((path, blob)),
                _ => None,
            })
            .collect();
        deletions.sort_by(|a, b| {
            b.0.components()
                .count()
                .cmp(&a.0.components().count())
                .then_with(|| b.0.cmp(a.0))
        });

        #[cfg(test)]
        let mut op_idx = 0usize;
        for (path, expected_blob) in deletions {
            #[cfg(test)]
            {
                if let Some(ref mut hook) = fault_hook {
                    hook(op_idx)?;
                }
                op_idx += 1;
            }

            let parent = root
                .open_parent_existing(path)?
                .ok_or_else(|| anyhow::anyhow!("missing parent for deleted {}", path.display()))?;
            let name = leaf_name(path)?;
            match parent.stat_leaf(name)? {
                TreeLeaf::Regular { .. } => {
                    let (mode, bytes) = parent.read_regular_leaf(name)?;
                    let actual_blob = blake3::hash(&bytes).to_hex().to_string();
                    if &actual_blob != expected_blob {
                        bail!(
                            "concurrent edit on deleted file {} (expected blob {expected_blob}, found {actual_blob})",
                            path.display()
                        );
                    }
                    parent.unlink_leaf(name)?;
                    rollback_log.push(RollbackOp::File {
                        rel: path.clone(),
                        prev: PrevState::Existed {
                            bytes,
                            mode: opt_mode(mode),
                        },
                    });
                    prune_empty_parents_logged(&root, path, &mut rollback_log);
                }
                _ => bail!(
                    "expected regular file to delete at {}, found non-regular or missing",
                    path.display()
                ),
            }
        }

        // 2. Write phase (Added / Modified)
        for c in &diff.changes {
            let (path, expected_old_blob, new_blob, new_mode) = match c {
                FileChange::Added { path, blob, mode } => (path, None, blob, *mode),
                FileChange::Modified {
                    path,
                    old_blob,
                    new_blob,
                    new_mode,
                    ..
                } => (path, Some(old_blob), new_blob, *new_mode),
                FileChange::Deleted { .. } => continue,
            };

            #[cfg(test)]
            {
                if let Some(ref mut hook) = fault_hook {
                    hook(op_idx)?;
                }
                op_idx += 1;
            }

            let mut created_dirs = Vec::new();
            let parent = root.open_or_create_parents(path, &mut created_dirs)?;
            for d in created_dirs {
                rollback_log.push(RollbackOp::DirCreated { rel: d });
            }

            let name = leaf_name(path)?;
            let prev = match (expected_old_blob, parent.stat_leaf(name)?) {
                (None, TreeLeaf::NotFound) => PrevState::Absent,
                (None, _) => {
                    bail!("added destination {} already exists", path.display());
                }
                (Some(old_hash), TreeLeaf::Regular { .. }) => {
                    let (old_mode, old_bytes) = parent.read_regular_leaf(name)?;
                    let actual_old = blake3::hash(&old_bytes).to_hex().to_string();
                    if &actual_old != old_hash {
                        bail!(
                            "concurrent edit on modified file {} (expected blob {old_hash}, found {actual_old})",
                            path.display()
                        );
                    }
                    PrevState::Existed {
                        bytes: old_bytes,
                        mode: opt_mode(old_mode),
                    }
                }
                (Some(_), _) => {
                    bail!(
                        "expected regular file to modify at {}, found missing or non-regular",
                        path.display()
                    );
                }
            };

            let new_bytes = loaded_blobs
                .get(new_blob)
                .ok_or_else(|| anyhow::anyhow!("missing loaded blob {new_blob}"))?;
            parent.write_atomic_leaf(name, new_bytes, new_mode)?;
            rollback_log.push(RollbackOp::File {
                rel: path.clone(),
                prev,
            });
        }

        Ok(())
    })();

    if let Err(apply_err) = apply_res {
        if let Err(rb_err) = replay_rollback(&root, rollback_log) {
            return Err(anyhow::anyhow!(
                "apply failed: {apply_err:#}; rollback also failed: {rb_err:#}"
            ));
        }
        return Err(apply_err);
    }

    Ok(())
}

/// Idempotently restores `target` back to the pre-image of `diff` after an interrupted
/// collapse (crash/SIGKILL recovery via `.rusteron/JOURNAL`).
pub(crate) fn force_restore_preimage(
    target: &Path,
    diff: &WorkspaceDiff,
    blobs: &impl BlobLookup,
    allow_law_files: bool,
    protect: &[PathBuf],
) -> Result<()> {
    validate_diff(diff, allow_law_files, protect)?;
    let loaded_blobs = load_all_diff_blobs(diff, blobs)?;
    let root = TreeRoot::open(target)?;

    // First unlink any Added files that may have been materialized before crash.
    for c in &diff.changes {
        if let FileChange::Added { path, .. } = c {
            root.ensure_no_symlink(path)?;
            if let Some(parent) = root.open_parent_existing(path)? {
                let name = leaf_name(path)?;
                match parent.stat_leaf(name)? {
                    TreeLeaf::Regular { .. } => {
                        parent.unlink_leaf(name)?;
                        prune_empty_parents_best_effort(&root, path);
                    }
                    TreeLeaf::NotFound => {
                        prune_empty_parents_best_effort(&root, path);
                    }
                    _ => bail!("cannot recover added path {}: non-regular", path.display()),
                }
            }
        }
    }

    // Then restore Modified and Deleted files to their pre-operation blobs and modes.
    for c in &diff.changes {
        let (path, blob, mode) = match c {
            FileChange::Modified {
                path,
                old_blob,
                old_mode,
                ..
            } => (path, old_blob, *old_mode),
            FileChange::Deleted { path, blob, mode } => (path, blob, *mode),
            FileChange::Added { .. } => continue,
        };
        root.ensure_no_symlink(path)?;
        let mut created = Vec::new();
        let parent = root.open_or_create_parents(path, &mut created)?;
        let name = leaf_name(path)?;
        match parent.stat_leaf(name)? {
            TreeLeaf::NotFound | TreeLeaf::Regular { .. } => {}
            _ => bail!(
                "cannot restore pre-image at {}: non-regular entry",
                path.display()
            ),
        }
        let bytes = loaded_blobs
            .get(blob)
            .ok_or_else(|| anyhow::anyhow!("missing recovery blob {blob}"))?;
        parent.write_atomic_leaf(name, bytes, mode)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    fn collect_all(root: &Path) -> Result<BTreeSet<PathBuf>> {
        crate::world::list_tracked_files(root)
    }

    #[test]
    fn test_diff_added_modified_deleted_and_binary_blobs() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();

        fs::write(base.path().join("keep.txt"), "one\ntwo\n").unwrap();
        fs::write(base.path().join("del.txt"), "bye\n").unwrap();
        fs::write(base.path().join("bin.dat"), [0xff, 0x00, 0xaa]).unwrap();

        fs::write(cand.path().join("keep.txt"), "one\nthree\n").unwrap();
        fs::create_dir_all(cand.path().join("sub")).unwrap();
        fs::write(cand.path().join("sub/add.txt"), "hi\n").unwrap();
        fs::write(cand.path().join("bin.dat"), [0xff, 0x01, 0xaa]).unwrap();

        let staged = compute_diff(base.path(), cand.path(), collect_all).unwrap();
        assert_eq!(staged.diff.changes.len(), 4);
        let rendered = render_unified_diff(&staged.diff, &staged.blobs).unwrap();
        assert!(rendered.contains("Binary files differ"));
        assert!(rendered.contains("+hi"));
        assert_eq!(staged.diff.changed_lines(&staged.blobs).unwrap(), 5);

        let inv = staged.diff.invert();
        assert_eq!(inv.invert(), staged.diff);
    }

    #[test]
    fn test_apply_diff_aborts_on_concurrent_modification() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();
        fs::write(base.path().join("a.txt"), "old\n").unwrap();
        fs::write(cand.path().join("a.txt"), "new\n").unwrap();

        let staged = compute_diff(base.path(), cand.path(), collect_all).unwrap();
        let err = apply_diff_atomic(base.path(), &staged.diff, &staged.blobs, "badhash", |_| {
            Ok("otherhash".into())
        })
        .unwrap_err();
        assert!(err.to_string().contains("concurrently"));
        assert_eq!(fs::read_to_string(base.path().join("a.txt")).unwrap(), "old\n");
    }

    #[test]
    fn test_apply_diff_mid_batch_failure_rolls_back_bytes_modes_and_dirs() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();
        fs::write(base.path().join("first.txt"), "orig1\n").unwrap();
        fs::write(base.path().join("second.txt"), "orig2\n").unwrap();
        fs::create_dir_all(base.path().join("dir")).unwrap();
        fs::write(base.path().join("dir/del.txt"), "keep_del\n").unwrap();

        fs::write(cand.path().join("first.txt"), "new1\n").unwrap();
        fs::write(cand.path().join("second.txt"), "new2\n").unwrap();
        fs::create_dir_all(cand.path().join("added_dir")).unwrap();
        fs::write(cand.path().join("added_dir/x.txt"), "x\n").unwrap();

        let staged = compute_diff(base.path(), cand.path(), collect_all).unwrap();
        let base_hash = crate::world::merkle_hash(base.path()).unwrap();

        // Inject fault on op #2 (after deletion and first write)
        let mut hook = |idx: usize| -> Result<()> {
            if idx == 2 {
                bail!("simulated IO fault");
            }
            Ok(())
        };
        let err = apply_diff_atomic_inner(
            base.path(),
            &staged.diff,
            &staged.blobs,
            &base_hash,
            false,
            &[],
            crate::world::merkle_hash,
            Some(&mut hook),
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated IO fault"));
        assert_eq!(
            crate::world::merkle_hash(base.path()).unwrap(),
            base_hash,
            "full workspace state must roll back cleanly"
        );
        assert!(!base.path().join("added_dir").exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_compute_diff_and_apply_reject_symlinks_fifos_and_special_bits() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();
        let fifo = base.path().join("pipe.fifo");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert!(compute_diff(base.path(), cand.path(), collect_all).is_err());

        let diff = WorkspaceDiff {
            changes: vec![FileChange::Added {
                path: PathBuf::from("suid.sh"),
                blob: blake3::hash(b"x").to_hex().to_string(),
                mode: Some(0o4755),
            }],
        };
        assert!(validate_diff(&diff, false, &[]).is_err());
    }
}
