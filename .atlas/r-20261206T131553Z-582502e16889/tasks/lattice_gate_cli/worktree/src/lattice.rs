use crate::collapse::{FileChange, WorkspaceDiff, validate_diff};
use crate::world::read_regular_file_strict;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

#[cfg(unix)]
mod unix_open_flags {
    macro_rules! unix_flags {
        ( $( $pred:meta => ($nofollow:expr, $nonblock:expr) ),+ $(,)? ) => {
            $(
                #[cfg($pred)]
                const FLAGS: (i32, i32) = ($nofollow, $nonblock);
            )+

            #[cfg(not(any( $( $pred ),+ )))]
            const FLAGS: (i32, i32) = {
                compile_error!("unsupported Unix target for O_NOFOLLOW/O_NONBLOCK");
                (0, 0)
            };
        };
    }

    unix_flags!(
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        ) => (0o100_000, 0o4_000),
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "loongarch64"
            )
        ) => (0o400_000, 0o4_000),
        all(
            target_os = "linux",
            any(
                target_arch = "mips",
                target_arch = "mips32r6",
                target_arch = "mips64",
                target_arch = "mips64r6"
            )
        ) => (0o400_000, 0o200),
        all(
            target_os = "linux",
            any(target_arch = "sparc", target_arch = "sparc64")
        ) => (0o400_000, 0x4000),
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ) => (0x0100, 0x0004),
        any(target_os = "illumos", target_os = "solaris") => (0x20000, 0x0080),
    );

    pub(crate) const O_NOFOLLOW: i32 = FLAGS.0;
    pub(crate) const O_NONBLOCK: i32 = FLAGS.1;
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

fn push_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn push_len_str(buf: &mut Vec<u8>, s: &str) {
    push_len_bytes(buf, s.as_bytes());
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
    /// Produces the deterministic fixed-width LE binary preimage of all fields except `id`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.schema_version.to_le_bytes());

        match &self.parent {
            None => buf.push(0u8),
            Some(p) => {
                buf.push(1u8);
                push_len_str(&mut buf, p);
            }
        }

        push_len_str(&mut buf, &self.world_before);
        push_len_str(&mut buf, &self.world_after);
        push_len_str(&mut buf, &self.law_before);
        push_len_str(&mut buf, &self.law_after);
        buf.extend_from_slice(&self.energy_before.to_le_bytes());
        buf.extend_from_slice(&self.energy_after.to_le_bytes());
        push_failing(&mut buf, &self.failing_before);
        push_failing(&mut buf, &self.failing_after);

        buf.extend_from_slice(&(self.delta.changed_lines as u64).to_le_bytes());
        buf.extend_from_slice(&(self.delta.changes.len() as u64).to_le_bytes());

        for change in &self.delta.changes {
            match change {
                FileChange::Added { path, bytes, mode } => {
                    buf.push(0u8);
                    push_len_bytes(&mut buf, path.as_os_str().as_encoded_bytes());
                    push_len_bytes(&mut buf, bytes);
                    push_opt_mode(&mut buf, *mode);
                }
                FileChange::Modified {
                    path,
                    old_bytes,
                    new_bytes,
                    old_mode,
                    new_mode,
                } => {
                    buf.push(1u8);
                    push_len_bytes(&mut buf, path.as_os_str().as_encoded_bytes());
                    push_len_bytes(&mut buf, old_bytes);
                    push_len_bytes(&mut buf, new_bytes);
                    push_opt_mode(&mut buf, *old_mode);
                    push_opt_mode(&mut buf, *new_mode);
                }
                FileChange::Deleted { path, bytes, mode } => {
                    buf.push(2u8);
                    push_len_bytes(&mut buf, path.as_os_str().as_encoded_bytes());
                    push_len_bytes(&mut buf, bytes);
                    push_opt_mode(&mut buf, *mode);
                }
            }
        }

        buf.extend_from_slice(&self.timestamp_ms.to_le_bytes());
        buf
    }

    /// Computes and assigns `self.id` from `canonical_bytes()`.
    pub fn seal(mut self) -> Self {
        self.id = blake3::hash(&self.canonical_bytes()).to_hex().to_string();
        self
    }
}

pub fn is_valid_hash_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_id_or_prefix(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: `getuid(2)` takes no pointers, has no preconditions, and cannot fail.
    unsafe { getuid() }
}

fn verify_private_dir_meta(meta: &fs::Metadata, path: &Path) -> Result<()> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("refusing symlink or non-directory at {}", path.display());
    }
    #[cfg(unix)]
    {
        let uid = current_uid();
        if meta.uid() != uid {
            bail!(
                "refusing directory {} owned by uid {} (expected {uid})",
                path.display(),
                meta.uid()
            );
        }
        if (meta.mode() & 0o077) != 0 {
            bail!(
                "refusing directory {} with insecure mode {:o} (must be 0700)",
                path.display(),
                meta.mode() & 0o777
            );
        }
    }
    Ok(())
}

fn ensure_private_dir_0700(path: &Path) -> Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating directory {}", path.display())),
    }
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting directory {}", path.display()))?;
    verify_private_dir_meta(&meta, path)
}

pub(crate) fn write_atomic_0600(dest: &Path, bytes: &[u8]) -> Result<()> {
    match fs::symlink_metadata(dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Ok(m) if m.is_file() => {}
        Ok(_) => bail!(
            "refusing to overwrite symlink or non-regular file at {}",
            dest.display()
        ),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", dest.display())),
    }

    let parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent for {}", dest.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".rusteron-tmp-{}-{seq}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;

    let write_res = file
        .write_all(bytes)
        .and_then(|()| file.flush())
        .with_context(|| format!("writing temp file {}", tmp_path.display()));
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("renaming temp file to {}", dest.display()));
    }
    Ok(())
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
        if create {
            opts.mode(0o600);
        }
        opts.custom_flags(unix_open_flags::O_NOFOLLOW | unix_open_flags::O_NONBLOCK);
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

impl LatticeStore {
    /// Initializes or opens .rusteron inside `ws`. Called only by `commit_transition`.
    pub fn open(ws: &Path) -> Result<Self> {
        let root = ws.join(".rusteron");
        ensure_private_dir_0700(&root)?;

        let objects = root.join("objects");
        ensure_private_dir_0700(&objects)?;

        let gitignore = root.join(".gitignore");
        match fs::symlink_metadata(&gitignore) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                write_atomic_0600(&gitignore, b"*\n")?;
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
                    write_atomic_0600(&gitignore, b"*\n")?;
                }
            }
        }

        Ok(Self { root })
    }

    /// Opens an existing .rusteron store without creating it when absent.
    pub fn open_existing(ws: &Path) -> std::result::Result<Option<Self>, LatticeError> {
        let root = ws.join(".rusteron");
        match fs::symlink_metadata(&root) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LatticeError::Io(e.into())),
            Ok(m) => {
                verify_private_dir_meta(&m, &root)
                    .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
            }
        }

        let objects = root.join("objects");
        match fs::symlink_metadata(&objects) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(LatticeError::Io(e.into())),
            Ok(m) => {
                verify_private_dir_meta(&m, &objects)
                    .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
            }
        }

        Ok(Some(Self { root }))
    }

    pub fn lock_exclusive(&self) -> Result<File> {
        let meta = fs::symlink_metadata(&self.root)
            .with_context(|| format!("inspecting {}", self.root.display()))?;
        verify_private_dir_meta(&meta, &self.root)?;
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
            LatticeError::Tampered(format!("unable to read regular HEAD {}: {e:#}", head_path.display()))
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
                write_atomic_0600(&head_path, format!("{h}\n").as_bytes())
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

    pub fn write_object(&self, node: &StateNode) -> Result<()> {
        if !is_valid_hash_64(&node.id) {
            bail!("invalid state node id {:?}", node.id);
        }
        let objects = self.root.join("objects");
        ensure_private_dir_0700(&objects)?;
        let obj_path = objects.join(format!("{}.json", node.id));
        let json = serde_json::to_vec_pretty(node).context("serializing state node")?;
        write_atomic_0600(&obj_path, &json)
    }

    pub fn remove_object(&self, id: &str) -> Result<()> {
        if !is_valid_hash_64(id) {
            bail!("invalid state node id {id:?}");
        }
        let obj_path = self.root.join("objects").join(format!("{id}.json"));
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

        let objects_dir = self.root.join("objects");
        match fs::symlink_metadata(&objects_dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(LatticeError::NotFound(format!("object {id_or_prefix} not found")));
            }
            Err(e) => return Err(LatticeError::Io(e.into())),
            Ok(m) => {
                verify_private_dir_meta(&m, &objects_dir)
                    .map_err(|e| LatticeError::Tampered(format!("{e:#}")))?;
            }
        }

        let (filename_id, obj_path) = if id_or_prefix.len() == 64 {
            let p = objects_dir.join(format!("{id_or_prefix}.json"));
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
            let entries = fs::read_dir(&objects_dir).map_err(|e| LatticeError::Io(e.into()))?;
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

        if node.schema_version != 1 {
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
        let expected_id = blake3::hash(&node.canonical_bytes()).to_hex().to_string();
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_hash(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    fn sample_node(parent: Option<String>, changed_path: &str, bytes: &[u8]) -> StateNode {
        StateNode {
            schema_version: 1,
            id: String::new(),
            parent,
            world_before: sample_hash('a'),
            world_after: sample_hash('b'),
            law_before: sample_hash('c'),
            law_after: sample_hash('c'),
            energy_before: 10,
            energy_after: 0,
            failing_before: vec![("chk".into(), "true".into())],
            failing_after: vec![],
            delta: WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from(changed_path),
                    bytes: bytes.to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            },
            timestamp_ms: 12345,
        }
        .seal()
    }

    #[test]
    fn test_canonical_bytes_covers_path_and_changed_lines_and_json_immune() {
        let n1 = sample_node(None, "src/a.rs", b"hello\n");
        let mut n2 = sample_node(None, "src/b.rs", b"hello\n");
        assert_ne!(n1.id, n2.id);

        n2.delta.changed_lines = 99;
        let n3 = n2.clone().seal();
        assert_ne!(n2.id, n3.id);

        // Re-serializing compact vs pretty JSON does not affect seal verification.
        let dir = TempDir::new().unwrap();
        let store = LatticeStore::open(dir.path()).unwrap();
        let obj_path = dir
            .path()
            .join(".rusteron/objects")
            .join(format!("{}.json", n1.id));
        fs::write(&obj_path, serde_json::to_vec(&n1).unwrap()).unwrap();
        let loaded = store.load(&n1.id[..12]).unwrap();
        assert_eq!(loaded, n1);
    }

    #[test]
    fn test_open_existing_does_not_create_store_and_load_classifies_errors() {
        let dir = TempDir::new().unwrap();
        assert!(LatticeStore::open_existing(dir.path()).unwrap().is_none());
        assert!(!dir.path().join(".rusteron").exists());

        let store = LatticeStore::open(dir.path()).unwrap();
        assert!(store.head().unwrap().is_none());
        assert!(matches!(store.load("short"), Err(LatticeError::InvalidId(_))));
        assert!(matches!(
            store.load("../escape"),
            Err(LatticeError::InvalidId(_))
        ));
        assert!(matches!(
            store.load("ABCDEF01"),
            Err(LatticeError::InvalidId(_))
        ));
        assert!(matches!(
            store.load("deadbeef00"),
            Err(LatticeError::NotFound(_))
        ));

        let n1 = sample_node(None, "a.txt", b"1\n");
        store.write_object(&n1).unwrap();
        store.set_head(Some(&n1.id)).unwrap();

        let obj_path = dir
            .path()
            .join(".rusteron/objects")
            .join(format!("{}.json", n1.id));
        let mut tampered = n1.clone();
        tampered.energy_after = 99;
        fs::write(&obj_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        assert!(matches!(
            store.load(&n1.id),
            Err(LatticeError::Tampered(_))
        ));

        fs::write(dir.path().join(".rusteron/HEAD"), "not-a-hash\n").unwrap();
        assert!(matches!(store.head(), Err(LatticeError::Tampered(_))));
    }

    #[test]
    fn test_log_walks_chain_respects_limit_and_rejects_corrupt_links() {
        let dir = TempDir::new().unwrap();
        let store = LatticeStore::open(dir.path()).unwrap();

        let n1 = sample_node(None, "a.txt", b"1\n");
        let n2 = sample_node(Some(n1.id.clone()), "b.txt", b"2\n");
        let n3 = sample_node(Some(n2.id.clone()), "c.txt", b"3\n");
        store.write_object(&n1).unwrap();
        store.write_object(&n2).unwrap();
        store.write_object(&n3).unwrap();
        store.set_head(Some(&n3.id)).unwrap();

        let full = store.log(10).unwrap();
        assert_eq!(full.len(), 3);
        assert_eq!(full[0].id, n3.id);
        assert_eq!(full[1].id, n2.id);
        assert_eq!(full[2].id, n1.id);

        let limited = store.log(2).unwrap();
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].id, n3.id);
        assert_eq!(limited[1].id, n2.id);
        assert!(store.log(0).unwrap().is_empty());

        // Attempting to forge a cycle by altering an object's parent link fails seal check as Tampered.
        let obj_n2 = dir
            .path()
            .join(".rusteron/objects")
            .join(format!("{}.json", n2.id));
        let orig_n2 = fs::read(&obj_n2).unwrap();
        let mut forged = n2.clone();
        forged.parent = Some(n3.id.clone());
        fs::write(&obj_n2, serde_json::to_vec(&forged).unwrap()).unwrap();
        assert!(matches!(store.log(10), Err(LatticeError::Tampered(_))));

        // Restoring n2 repairs the chain; pointing HEAD to a node with missing parent fails NotFound.
        fs::write(&obj_n2, orig_n2).unwrap();
        assert_eq!(store.log(10).unwrap().len(), 3);

        let orphan = sample_node(Some(sample_hash('f')), "d.txt", b"4\n");
        store.write_object(&orphan).unwrap();
        store.set_head(Some(&orphan.id)).unwrap();
        assert!(matches!(store.log(10), Err(LatticeError::NotFound(_))));
    }

    #[cfg(unix)]
    #[test]
    fn test_open_and_open_existing_reject_insecure_dir_permissions() {
        use std::os::unix::fs::PermissionsExt;

        for bad_mode in [0o755, 0o777] {
            let dir = TempDir::new().unwrap();
            let store_root = dir.path().join(".rusteron");
            fs::create_dir(&store_root).unwrap();
            fs::set_permissions(&store_root, fs::Permissions::from_mode(bad_mode)).unwrap();

            assert!(
                LatticeStore::open(dir.path()).is_err(),
                "LatticeStore::open must reject .rusteron with mode {:o}",
                bad_mode
            );
            assert!(
                matches!(
                    LatticeStore::open_existing(dir.path()),
                    Err(LatticeError::Tampered(_))
                ),
                "LatticeStore::open_existing must return Tampered for .rusteron with mode {:o}",
                bad_mode
            );

            let dir_obj = TempDir::new().unwrap();
            let root_ok = dir_obj.path().join(".rusteron");
            let objects_bad = root_ok.join("objects");
            fs::create_dir(&root_ok).unwrap();
            fs::set_permissions(&root_ok, fs::Permissions::from_mode(0o700)).unwrap();
            fs::create_dir(&objects_bad).unwrap();
            fs::set_permissions(&objects_bad, fs::Permissions::from_mode(bad_mode)).unwrap();

            assert!(
                LatticeStore::open(dir_obj.path()).is_err(),
                "LatticeStore::open must reject objects dir with mode {:o}",
                bad_mode
            );
            assert!(
                matches!(
                    LatticeStore::open_existing(dir_obj.path()),
                    Err(LatticeError::Tampered(_))
                ),
                "LatticeStore::open_existing must return Tampered for objects dir with mode {:o}",
                bad_mode
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_lattice_rejects_symlinks_in_rusteron_paths() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        symlink(outside.path(), dir.path().join(".rusteron")).unwrap();
        assert!(matches!(
            LatticeStore::open_existing(dir.path()),
            Err(LatticeError::Tampered(_))
        ));
        assert!(LatticeStore::open(dir.path()).is_err());

        let dir2 = TempDir::new().unwrap();
        let store = LatticeStore::open(dir2.path()).unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "0000\n").unwrap();
        symlink(&secret, dir2.path().join(".rusteron/HEAD")).unwrap();
        assert!(matches!(store.head(), Err(LatticeError::Tampered(_))));
        assert!(store.set_head(Some(&sample_hash('0'))).is_err());
        assert_eq!(fs::read_to_string(&secret).unwrap(), "0000\n");
    }
}
