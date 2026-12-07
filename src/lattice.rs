use crate::collapse::{
    BlobLookup, FileChange, WorkspaceDiff, force_restore_preimage, is_valid_hash_64, validate_diff,
};
use crate::sys::{
    current_uid, ensure_private_dir_0700, read_regular_file_strict, verify_private_dir_meta,
    write_atomic_fsync,
};
use crate::world::merkle_hash;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

#[derive(Debug)]
pub enum LatticeError {
    InvalidId(String),
    NotFound(String),
    Tampered(String),
    Io(anyhow::Error),
}

impl fmt::Display for LatticeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(msg) => write!(f, "invalid lattice id: {msg}"),
            Self::NotFound(msg) => write!(f, "lattice object not found: {msg}"),
            Self::Tampered(msg) => write!(f, "tampered lattice store: {msg}"),
            Self::Io(err) => write!(f, "{err:#}"),
        }
    }
}

impl std::error::Error for LatticeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err.root_cause()),
            Self::InvalidId(_) | Self::NotFound(_) | Self::Tampered(_) => None,
        }
    }
}

impl From<anyhow::Error> for LatticeError {
    fn from(err: anyhow::Error) -> Self {
        Self::Io(err)
    }
}

impl From<std::io::Error> for LatticeError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateNode {
    pub schema_version: u32,
    pub id: String,
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub world_before: String,
    pub world_after: String,
    pub law_before: String,
    pub law_after: String,
    pub energy_before: u64,
    pub energy_after: u64,
    pub failing_before: Vec<(String, String)>,
    pub failing_after: Vec<(String, String)>,
    pub delta: WorkspaceDiff,
    pub timestamp_ms: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalKind {
    Commit,
    Revert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub schema_version: u32,
    pub kind: JournalKind,
    pub node_id: String,
    pub prior_head: Option<String>,
    pub target_head: Option<String>,
    pub expected_before: String,
    pub expected_after: String,
    pub allow_law_files: bool,
    pub protect: Vec<PathBuf>,
}

fn push_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) {
    push_len_bytes(buf, s.as_bytes());
}

fn push_opt_str(buf: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        None => buf.push(0u8),
        Some(s) => {
            buf.push(1u8);
            push_len_str(buf, s);
        }
    }
}

fn push_opt_mode(buf: &mut Vec<u8>, mode: Option<u32>) {
    match mode {
        None => buf.push(0u8),
        Some(m) => {
            buf.push(1u8);
            buf.extend_from_slice(&m.to_le_bytes());
        }
    }
}

fn push_failing(buf: &mut Vec<u8>, failing: &[(String, String)]) {
    buf.extend_from_slice(&(failing.len() as u64).to_le_bytes());
    for (name, run) in failing {
        push_len_str(buf, name);
        push_len_str(buf, run);
    }
}

impl StateNode {
    /// Deterministic fixed-width little-endian binary preimage covering all fields except `id`.
    pub fn try_canonical_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.schema_version.to_le_bytes());
        push_opt_str(&mut buf, self.parent.as_deref());
        push_opt_str(&mut buf, self.message.as_deref());
        push_len_str(&mut buf, &self.world_before);
        push_len_str(&mut buf, &self.world_after);
        push_len_str(&mut buf, &self.law_before);
        push_len_str(&mut buf, &self.law_after);
        buf.extend_from_slice(&self.energy_before.to_le_bytes());
        buf.extend_from_slice(&self.energy_after.to_le_bytes());
        push_failing(&mut buf, &self.failing_before);
        push_failing(&mut buf, &self.failing_after);

        buf.extend_from_slice(&(self.delta.changes.len() as u64).to_le_bytes());
        for change in &self.delta.changes {
            match change {
                FileChange::Added { path, blob, mode } => {
                    buf.push(0u8);
                    let p = path
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path {}", path.display()))?;
                    push_len_str(&mut buf, p);
                    push_len_str(&mut buf, blob);
                    push_opt_mode(&mut buf, *mode);
                }
                FileChange::Modified {
                    path,
                    old_blob,
                    new_blob,
                    old_mode,
                    new_mode,
                } => {
                    buf.push(1u8);
                    let p = path
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path {}", path.display()))?;
                    push_len_str(&mut buf, p);
                    push_len_str(&mut buf, old_blob);
                    push_len_str(&mut buf, new_blob);
                    push_opt_mode(&mut buf, *old_mode);
                    push_opt_mode(&mut buf, *new_mode);
                }
                FileChange::Deleted { path, blob, mode } => {
                    buf.push(2u8);
                    let p = path
                        .to_str()
                        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 path {}", path.display()))?;
                    push_len_str(&mut buf, p);
                    push_len_str(&mut buf, blob);
                    push_opt_mode(&mut buf, *mode);
                }
            }
        }

        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        Ok(buf)
    }

    /// Computes and assigns `self.id` from `try_canonical_bytes()`.
    pub fn seal(mut self) -> Self {
        let canonical = self
            .try_canonical_bytes()
            .expect("StateNode paths must be valid UTF-8");
        self.id = blake3::hash(&canonical).to_hex().to_string();
        self
    }
}

fn is_valid_id_or_prefix(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) enum LockOutcome {
    Acquired(File),
    Missing,
    WouldBlock,
}

pub(crate) fn lock_regular_file_mode(
    lock_path: &Path,
    create: bool,
    blocking: bool,
) -> Result<LockOutcome> {
    match fs::symlink_metadata(lock_path) {
        Ok(m) if !m.is_file() => {
            bail!("refusing non-regular lock file {}", lock_path.display());
        }
        Ok(_) => {}
        Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(LockOutcome::Missing),
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", lock_path.display())),
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        if create {
            opts.mode(0o600);
        }
        opts.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC).bits() as i32);
    }

    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(LockOutcome::Missing),
        Err(e) => return Err(e).with_context(|| format!("opening lock file {}", lock_path.display())),
    };
    let fd_meta = file
        .metadata()
        .with_context(|| format!("stat lock file {}", lock_path.display()))?;
    if !fd_meta.is_file() {
        bail!("opened lock {} is not a regular file", lock_path.display());
    }

    if blocking {
        file.lock()
            .with_context(|| format!("acquiring exclusive lock {}", lock_path.display()))?;
    } else {
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(LockOutcome::WouldBlock),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("trying exclusive lock {}", lock_path.display()));
            }
        }
    }

    let path_meta = match fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(LockOutcome::Missing),
        Err(e) => {
            return Err(e).with_context(|| format!("verifying lock file {}", lock_path.display()));
        }
    };
    if !path_meta.is_file() {
        bail!("refusing non-regular lock file {}", lock_path.display());
    }
    #[cfg(unix)]
    if path_meta.dev() != fd_meta.dev() || path_meta.ino() != fd_meta.ino() {
        bail!("lock file {} replaced concurrently", lock_path.display());
    }

    Ok(LockOutcome::Acquired(file))
}

pub(crate) fn lock_regular_file(lock_path: &Path) -> Result<File> {
    match lock_regular_file_mode(lock_path, true, true)? {
        LockOutcome::Acquired(file) => Ok(file),
        LockOutcome::Missing | LockOutcome::WouldBlock => {
            unreachable!("blocking create lock cannot return Missing or WouldBlock")
        }
    }
}

pub(crate) fn lock_existing_regular_file(lock_path: &Path) -> Result<File> {
    match lock_regular_file_mode(lock_path, false, true)? {
        LockOutcome::Acquired(file) => Ok(file),
        LockOutcome::Missing => Err(std::io::Error::new(
            ErrorKind::NotFound,
            format!("lock file {} does not exist", lock_path.display()),
        ))
        .with_context(|| format!("locking existing {}", lock_path.display())),
        LockOutcome::WouldBlock => {
            unreachable!("blocking lock cannot return WouldBlock")
        }
    }
}

#[derive(Debug, Clone)]
pub struct LatticeStore {
    root: PathBuf,
}

impl BlobLookup for LatticeStore {
    fn get_blob(&self, hash: &str) -> Result<Vec<u8>> {
        if !is_valid_hash_64(hash) {
            bail!("invalid blob hash {hash:?}");
        }
        let blobs_dir = self.blobs_dir();
        let meta = fs::symlink_metadata(&blobs_dir)
            .with_context(|| format!("inspecting {}", blobs_dir.display()))?;
        verify_private_dir_meta(&blobs_dir, &meta, current_uid())?;

        let path = blobs_dir.join(hash);
        let (_fm, bytes) = read_regular_file_strict(&path)
            .with_context(|| format!("reading blob {hash}"))?;
        let actual = blake3::hash(&bytes).to_hex().to_string();
        if actual != hash {
            bail!("tampered blob {hash}: blake3 digest mismatch (got {actual})");
        }
        Ok(bytes)
    }
}

impl LatticeStore {
    fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    fn nodes_dir(&self) -> PathBuf {
        self.objects_dir().join("nodes")
    }

    fn blobs_dir(&self) -> PathBuf {
        self.objects_dir().join("blobs")
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join("JOURNAL")
    }

    /// Initializes or opens `.rusteron` inside `ws`.
    pub fn open(ws: &Path) -> Result<Self> {
        let uid = current_uid();
        let root = ws.join(".rusteron");
        ensure_private_dir_0700(&root, uid)?;

        let store = Self { root };
        ensure_private_dir_0700(&store.objects_dir(), uid)?;
        ensure_private_dir_0700(&store.nodes_dir(), uid)?;
        ensure_private_dir_0700(&store.blobs_dir(), uid)?;

        let gitignore = store.root.join(".gitignore");
        match fs::symlink_metadata(&gitignore) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                write_atomic_fsync(&gitignore, b"*\n", 0o600)?;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting {}", gitignore.display()));
            }
            Ok(m) => {
                if !m.is_file() {
                    bail!("refusing symlink or non-regular file at {}", gitignore.display());
                }
                let (_meta, bytes) = read_regular_file_strict(&gitignore)?;
                if bytes != b"*\n" {
                    write_atomic_fsync(&gitignore, b"*\n", 0o600)?;
                }
            }
        }

        Ok(store)
    }

    /// Opens an existing `.rusteron` store without creating it when absent.
    pub fn open_existing(ws: &Path) -> std::result::Result<Option<Self>, LatticeError> {
        let uid = current_uid();
        let root = ws.join(".rusteron");
        match fs::symlink_metadata(&root) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LatticeError::Io(e.into())),
            Ok(m) => {
                verify_private_dir_meta(&root, &m, uid)
                    .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
            }
        }

        let store = Self { root };
        for sub in [store.objects_dir(), store.nodes_dir(), store.blobs_dir()] {
            match fs::symlink_metadata(&sub) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(LatticeError::Io(e.into())),
                Ok(m) => {
                    verify_private_dir_meta(&sub, &m, uid)
                        .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
                }
            }
        }

        Ok(Some(store))
    }

    pub fn lock_exclusive(&self) -> Result<File> {
        let meta = fs::symlink_metadata(&self.root)
            .with_context(|| format!("inspecting {}", self.root.display()))?;
        verify_private_dir_meta(&self.root, &meta, current_uid())?;
        lock_regular_file(&self.root.join("LOCK"))
    }

    pub fn head(&self) -> std::result::Result<Option<String>, LatticeError> {
        let head_path = self.root.join("HEAD");
        match fs::symlink_metadata(&head_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LatticeError::Io(e.into())),
            Ok(m) if !m.is_file() => {
                return Err(LatticeError::Tampered(format!(
                    "HEAD {} is not a regular file",
                    head_path.display()
                )));
            }
            Ok(_) => {}
        }

        let (_meta, bytes) = read_regular_file_strict(&head_path).map_err(|e| {
            LatticeError::Tampered(format!(
                "unable to read regular HEAD {}: {e:#}",
                head_path.display()
            ))
        })?;
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| LatticeError::Tampered("HEAD is not valid UTF-8".into()))?;
        let trimmed = text.trim_end_matches(['\r', '\n']);
        if !is_valid_hash_64(trimmed) {
            return Err(LatticeError::Tampered(format!(
                "corrupt HEAD hash {trimmed:?}"
            )));
        }
        Ok(Some(trimmed.to_string()))
    }

    pub fn set_head(&self, id: Option<&str>) -> Result<()> {
        let head_path = self.root.join("HEAD");
        match id {
            Some(h) => {
                if !is_valid_hash_64(h) {
                    bail!("invalid HEAD id {h:?}");
                }
                write_atomic_fsync(&head_path, format!("{h}\n").as_bytes(), 0o600)
            }
            None => match fs::symlink_metadata(&head_path) {
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("inspecting {}", head_path.display())),
                Ok(m) if m.is_file() => match fs::remove_file(&head_path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e).with_context(|| format!("removing {}", head_path.display())),
                },
                Ok(_) => bail!("refusing to remove non-regular HEAD {}", head_path.display()),
            },
        }
    }

    pub fn has_journal(&self) -> std::result::Result<bool, LatticeError> {
        let jp = self.journal_path();
        match fs::symlink_metadata(&jp) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(LatticeError::Io(e.into())),
            Ok(m) if m.is_file() => Ok(true),
            Ok(_) => Err(LatticeError::Tampered(format!(
                "JOURNAL {} is not a regular file",
                jp.display()
            ))),
        }
    }

    pub fn write_journal(&self, entry: &JournalEntry) -> Result<()> {
        if entry.schema_version != 1 {
            bail!("unsupported journal schema_version {}", entry.schema_version);
        }
        let json = serde_json::to_vec_pretty(entry).context("serializing journal entry")?;
        write_atomic_fsync(&self.journal_path(), &json, 0o600)
    }

    pub fn read_journal(&self) -> std::result::Result<Option<JournalEntry>, LatticeError> {
        if !self.has_journal()? {
            return Ok(None);
        }
        let jp = self.journal_path();
        let (_meta, bytes) = read_regular_file_strict(&jp).map_err(|e| {
            LatticeError::Tampered(format!("unable to read JOURNAL {}: {e:#}", jp.display()))
        })?;
        let entry: JournalEntry = serde_json::from_slice(&bytes).map_err(|e| {
            LatticeError::Tampered(format!("corrupt JSON in JOURNAL: {e}"))
        })?;
        if entry.schema_version != 1
            || !is_valid_hash_64(&entry.node_id)
            || !is_valid_hash_64(&entry.expected_before)
            || !is_valid_hash_64(&entry.expected_after)
            || !entry.prior_head.as_deref().is_none_or(is_valid_hash_64)
            || !entry.target_head.as_deref().is_none_or(is_valid_hash_64)
        {
            return Err(LatticeError::Tampered("invalid fields in JOURNAL".into()));
        }
        Ok(Some(entry))
    }

    pub fn clear_journal(&self) -> Result<()> {
        let jp = self.journal_path();
        match fs::symlink_metadata(&jp) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("inspecting {}", jp.display())),
            Ok(m) if m.is_file() => match fs::remove_file(&jp) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("removing {}", jp.display())),
            },
            Ok(_) => bail!("refusing non-regular JOURNAL {}", jp.display()),
        }
    }

    pub fn recover_if_needed(&self, workspace: &Path, _lock: &File) -> Result<bool> {
        let Some(journal) = self.read_journal()? else {
            return Ok(false);
        };

        let cur_head = self.head()?;
        let cur_world = merkle_hash(workspace)?;

        if cur_head == journal.target_head && cur_world == journal.expected_after {
            self.clear_journal()?;
            return Ok(true);
        }

        if cur_world == journal.expected_before {
            self.set_head(journal.prior_head.as_deref())?;
            self.clear_journal()?;
            return Ok(true);
        }

        // Torn mid-apply: restore pre-image deterministically from content-addressed node & blobs.
        let node = self.load(&journal.node_id)?;
        let preimage_diff = match journal.kind {
            JournalKind::Commit => node.delta.clone(),
            JournalKind::Revert => node.delta.invert(),
        };
        force_restore_preimage(
            workspace,
            &preimage_diff,
            self,
            journal.allow_law_files,
            &journal.protect,
        )?;
        let restored_world = merkle_hash(workspace)?;
        if restored_world != journal.expected_before {
            bail!(
                "WAL recovery failed to restore expected pre-image {} (got {restored_world})",
                journal.expected_before
            );
        }
        self.set_head(journal.prior_head.as_deref())?;
        self.clear_journal()?;
        Ok(true)
    }

    pub fn put_blob(&self, hash: &str, bytes: &[u8]) -> Result<()> {
        if !is_valid_hash_64(hash) {
            bail!("invalid blob hash {hash:?}");
        }
        let actual = blake3::hash(bytes).to_hex().to_string();
        if actual != hash {
            bail!("blob digest mismatch for {hash}: actual {actual}");
        }
        let blobs_dir = self.blobs_dir();
        ensure_private_dir_0700(&blobs_dir, current_uid())?;
        let path = blobs_dir.join(hash);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {
                if let Ok((_, existing)) = read_regular_file_strict(&path)
                    && blake3::hash(&existing).to_hex().as_str() == hash
                {
                    return Ok(());
                }
            }
            Ok(_) => bail!("refusing non-regular blob file {}", path.display()),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", path.display())),
        }
        write_atomic_fsync(&path, bytes, 0o600)
    }

    pub fn write_object(&self, node: &StateNode) -> Result<()> {
        if !is_valid_hash_64(&node.id) {
            bail!("invalid state node id {:?}", node.id);
        }
        let nodes_dir = self.nodes_dir();
        ensure_private_dir_0700(&nodes_dir, current_uid())?;
        let obj_path = nodes_dir.join(format!("{}.json", node.id));
        let json = serde_json::to_vec_pretty(node).context("serializing state node")?;
        write_atomic_fsync(&obj_path, &json, 0o600)
    }

    pub fn remove_object(&self, id: &str) -> Result<()> {
        if !is_valid_hash_64(id) {
            bail!("invalid state node id {id:?}");
        }
        let obj_path = self.nodes_dir().join(format!("{id}.json"));
        match fs::symlink_metadata(&obj_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("inspecting {}", obj_path.display())),
            Ok(m) if m.is_file() => match fs::remove_file(&obj_path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("removing {}", obj_path.display())),
            },
            Ok(_) => bail!("refusing to remove non-regular object {}", obj_path.display()),
        }
    }

    pub fn load(&self, id_or_prefix: &str) -> std::result::Result<StateNode, LatticeError> {
        if !is_valid_id_or_prefix(id_or_prefix) {
            return Err(LatticeError::InvalidId(format!(
                "expected 8..=64 lowercase hex characters, got {id_or_prefix:?}"
            )));
        }

        let nodes_dir = self.nodes_dir();
        match fs::symlink_metadata(&nodes_dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(LatticeError::NotFound(format!(
                    "object {id_or_prefix} not found"
                )));
            }
            Err(e) => return Err(LatticeError::Io(e.into())),
            Ok(m) => {
                verify_private_dir_meta(&nodes_dir, &m, current_uid())
                    .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
            }
        }

        let (filename_id, obj_path) = if id_or_prefix.len() == 64 {
            let p = nodes_dir.join(format!("{id_or_prefix}.json"));
            match fs::symlink_metadata(&p) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(LatticeError::NotFound(format!(
                        "object {id_or_prefix} not found"
                    )));
                }
                Err(e) => return Err(LatticeError::Io(e.into())),
                Ok(m) if !m.is_file() => {
                    return Err(LatticeError::Tampered(format!(
                        "object {} is not a regular file",
                        p.display()
                    )));
                }
                Ok(_) => (id_or_prefix.to_string(), p),
            }
        } else {
            let mut matches = Vec::new();
            let entries = fs::read_dir(&nodes_dir).map_err(|e| LatticeError::Io(e.into()))?;
            for entry_res in entries {
                let entry = entry_res.map_err(|e| LatticeError::Io(e.into()))?;
                let file_name = entry.file_name();
                let Some(name_str) = file_name.to_str() else {
                    continue;
                };
                let Some(stem) = name_str.strip_suffix(".json") else {
                    continue;
                };
                if !is_valid_hash_64(stem) || !stem.starts_with(id_or_prefix) {
                    continue;
                }
                let p = entry.path();
                match fs::symlink_metadata(&p) {
                    Ok(m) if m.is_file() => matches.push((stem.to_string(), p)),
                    Ok(_) => {
                        return Err(LatticeError::Tampered(format!(
                            "matching object {} is not a regular file",
                            p.display()
                        )));
                    }
                    Err(e) => return Err(LatticeError::Io(e.into())),
                }
            }
            match matches.len() {
                0 => {
                    return Err(LatticeError::NotFound(format!(
                        "object prefix {id_or_prefix} not found"
                    )));
                }
                1 => matches.pop().expect("len == 1"),
                _ => {
                    return Err(LatticeError::InvalidId(format!(
                        "ambiguous object id prefix {id_or_prefix}"
                    )));
                }
            }
        };

        let (_meta, bytes) = read_regular_file_strict(&obj_path).map_err(|e| {
            LatticeError::Tampered(format!("unable to read object {}: {e:#}", obj_path.display()))
        })?;
        let node: StateNode = serde_json::from_slice(&bytes).map_err(|e| {
            LatticeError::Tampered(format!("corrupt JSON in object {filename_id}: {e}"))
        })?;

        if node.schema_version != 2 {
            return Err(LatticeError::Tampered(format!(
                "unsupported schema_version {} in {filename_id}",
                node.schema_version
            )));
        }
        if node.id != filename_id {
            return Err(LatticeError::Tampered(format!(
                "object id {} does not match filename {filename_id}",
                node.id
            )));
        }
        if !is_valid_hash_64(&node.world_before)
            || !is_valid_hash_64(&node.world_after)
            || !is_valid_hash_64(&node.law_before)
            || !is_valid_hash_64(&node.law_after)
            || !node.parent.as_deref().is_none_or(is_valid_hash_64)
        {
            return Err(LatticeError::Tampered(format!(
                "invalid hash field in object {filename_id}"
            )));
        }
        let canonical = node.try_canonical_bytes().map_err(|e| {
            LatticeError::Tampered(format!("non-canonical path in object {filename_id}: {e:#}"))
        })?;
        let expected_id = blake3::hash(&canonical).to_hex().to_string();
        if expected_id != node.id {
            return Err(LatticeError::Tampered(format!(
                "canonical blake3 mismatch in object {filename_id}"
            )));
        }
        if node.delta.is_empty() {
            return Err(LatticeError::Tampered(format!(
                "empty delta in object {filename_id}"
            )));
        }
        let law_changed = node.law_before != node.law_after;
        if let Err(e) = validate_diff(&node.delta, law_changed, &[]) {
            return Err(LatticeError::Tampered(format!(
                "invalid delta in object {filename_id}: {e:#}"
            )));
        }
        for blob_hash in node.delta.referenced_blobs() {
            if let Err(e) = self.get_blob(&blob_hash) {
                return Err(LatticeError::Tampered(format!(
                    "blob integrity check failed in object {filename_id}: {e:#}"
                )));
            }
        }

        Ok(node)
    }

    pub fn log(&self, limit: usize) -> std::result::Result<Vec<StateNode>, LatticeError> {
        let Some(mut cur_id) = self.head()? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut visited = HashSet::new();

        while out.len() < limit {
            if !visited.insert(cur_id.clone()) {
                return Err(LatticeError::Tampered("cycle in lattice history".into()));
            }
            let node = self.load(&cur_id)?;
            let next_parent = node.parent.clone();
            out.push(node);
            match next_parent {
                Some(p) => cur_id = p,
                None => break,
            }
        }
        Ok(out)
    }

    /// Reaps orphaned nodes and blobs unreachable from `HEAD` after running WAL recovery.
    pub fn gc_unreferenced(&self, workspace: &Path) -> Result<usize> {
        let lock = self.lock_exclusive()?;
        let _ = self.recover_if_needed(workspace, &lock)?;

        let mut reachable_nodes = HashSet::new();
        let mut reachable_blobs = HashSet::new();
        if let Some(mut cur_id) = self.head()? {
            loop {
                if !reachable_nodes.insert(cur_id.clone()) {
                    bail!("cycle detected in lattice history during gc");
                }
                let node = self.load(&cur_id)?;
                for b in node.delta.referenced_blobs() {
                    reachable_blobs.insert(b);
                }
                match node.parent {
                    Some(p) => cur_id = p,
                    None => break,
                }
            }
        }

        let mut reaped = 0usize;
        let nodes_dir = self.nodes_dir();
        if fs::symlink_metadata(&nodes_dir).is_ok_and(|m| m.is_dir()) {
            for entry in fs::read_dir(&nodes_dir)? {
                let entry = entry?;
                let p = entry.path();
                if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let name = entry.file_name();
                let keep = name
                    .to_str()
                    .and_then(|s| s.strip_suffix(".json"))
                    .is_some_and(|stem| reachable_nodes.contains(stem));
                if !keep && fs::remove_file(&p).is_ok() {
                    reaped += 1;
                }
            }
        }

        let blobs_dir = self.blobs_dir();
        if fs::symlink_metadata(&blobs_dir).is_ok_and(|m| m.is_dir()) {
            for entry in fs::read_dir(&blobs_dir)? {
                let entry = entry?;
                let p = entry.path();
                if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                let keep = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|s| reachable_blobs.contains(s));
                if !keep && fs::remove_file(&p).is_ok() {
                    reaped += 1;
                }
            }
        }

        Ok(reaped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_node(parent: Option<String>, msg: Option<String>, bytes: &[u8]) -> (String, StateNode) {
        let blob = blake3::hash(bytes).to_hex().to_string();
        let node = StateNode {
            schema_version: 2,
            id: String::new(),
            parent,
            message: msg,
            world_before: "0".repeat(64),
            world_after: "1".repeat(64),
            law_before: "2".repeat(64),
            law_after: "2".repeat(64),
            energy_before: 10,
            energy_after: 0,
            failing_before: vec![("check".into(), "cargo test".into())],
            failing_after: vec![],
            delta: WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from("src/a.rs"),
                    blob: blob.clone(),
                    mode: Some(0o644),
                }],
            },
            timestamp_ms: 42,
        }
        .seal();
        (blob, node)
    }

    #[test]
    fn test_canonical_bytes_covers_message_and_is_json_immune() {
        let (blob, n1) = sample_node(None, Some("hello".into()), b"fn a() {}\n");
        let (_, n2) = sample_node(None, Some("world".into()), b"fn a() {}\n");
        assert_ne!(n1.id, n2.id);

        let dir = TempDir::new().unwrap();
        let store = LatticeStore::open(dir.path()).unwrap();
        store.put_blob(&blob, b"fn a() {}\n").unwrap();
        let compact = serde_json::to_vec(&n1).unwrap();
        write_atomic_fsync(&store.nodes_dir().join(format!("{}.json", n1.id)), &compact, 0o600)
            .unwrap();
        let loaded = store.load(&n1.id[..12]).unwrap();
        assert_eq!(loaded, n1);
    }

    #[test]
    fn test_open_existing_does_not_create_store_and_load_classifies_errors() {
        let dir = TempDir::new().unwrap();
        assert!(LatticeStore::open_existing(dir.path()).unwrap().is_none());
        assert!(!dir.path().join(".rusteron").exists());

        let store = LatticeStore::open(dir.path()).unwrap();
        assert!(matches!(store.load("bad"), Err(LatticeError::InvalidId(_))));
        assert!(matches!(
            store.load(&"f".repeat(64)),
            Err(LatticeError::NotFound(_))
        ));

        let (blob, node) = sample_node(None, None, b"hi");
        store.put_blob(&blob, b"hi").unwrap();
        store.write_object(&node).unwrap();

        // Corrupt blob -> load returns Tampered
        fs::write(store.blobs_dir().join(&blob), b"corrupt").unwrap();
        assert!(matches!(
            store.load(&node.id),
            Err(LatticeError::Tampered(_))
        ));
    }

    #[test]
    fn test_gc_unreferenced_reaps_orphaned_nodes_and_blobs() {
        let dir = TempDir::new().unwrap();
        let store = LatticeStore::open(dir.path()).unwrap();
        let (b1, n1) = sample_node(None, None, b"keep");
        let (b2, n2) = sample_node(Some(n1.id.clone()), None, b"orphan");
        store.put_blob(&b1, b"keep").unwrap();
        store.put_blob(&b2, b"orphan").unwrap();
        store.write_object(&n1).unwrap();
        store.write_object(&n2).unwrap();
        store.set_head(Some(&n1.id)).unwrap();

        let reaped = store.gc_unreferenced(dir.path()).unwrap();
        assert_eq!(reaped, 2);
        assert!(store.nodes_dir().join(format!("{}.json", n1.id)).exists());
        assert!(!store.nodes_dir().join(format!("{}.json", n2.id)).exists());
        assert!(store.blobs_dir().join(&b1).exists());
        assert!(!store.blobs_dir().join(&b2).exists());
    }
}
