use crate::world::CONFIG_FILE_NAME;
#[cfg(not(unix))]
use crate::world::read_regular_file_strict;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicU64;
#[cfg(not(unix))]
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CollapseMode {
    Ask,
    Auto,
    Never,
}

mod bytes_codec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::fmt::Write;

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum EncodedBytes {
        Utf8(String),
        Hex(String),
    }

    pub fn serialize<S: Serializer>(
        bytes: &[u8],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match std::str::from_utf8(bytes) {
            Ok(s) => EncodedBytes::Utf8(s.to_owned()).serialize(serializer),
            Err(_) => {
                let mut hex = String::with_capacity(bytes.len() * 2);
                for &b in bytes {
                    let _ = write!(&mut hex, "{b:02x}");
                }
                EncodedBytes::Hex(hex).serialize(serializer)
            }
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Vec<u8>, D::Error> {
        match EncodedBytes::deserialize(deserializer)? {
            EncodedBytes::Utf8(s) => Ok(s.into_bytes()),
            EncodedBytes::Hex(h) => decode_hex(&h).map_err(serde::de::Error::custom),
        }
    }

    fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
        let (pairs, rem) = hex.as_bytes().as_chunks::<2>();
        if !rem.is_empty() {
            return Err(format!("invalid hex length {}: must be even", hex.len()));
        }
        let mut out = Vec::with_capacity(pairs.len());
        for &[hi_b, lo_b] in pairs {
            let hi = hex_nibble(hi_b)?;
            let lo = hex_nibble(lo_b)?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn hex_nibble(b: u8) -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(format!("invalid hex character byte 0x{b:02x}")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileChange {
    Added {
        path: PathBuf,
        #[serde(with = "bytes_codec")]
        bytes: Vec<u8>,
        mode: Option<u32>,
    },
    Modified {
        path: PathBuf,
        #[serde(with = "bytes_codec")]
        old_bytes: Vec<u8>,
        #[serde(with = "bytes_codec")]
        new_bytes: Vec<u8>,
        old_mode: Option<u32>,
        new_mode: Option<u32>,
    },
    Deleted {
        path: PathBuf,
        #[serde(with = "bytes_codec")]
        bytes: Vec<u8>,
        mode: Option<u32>,
    },
}

impl FileChange {
    pub fn path(&self) -> &Path {
        match self {
            FileChange::Added { path, .. }
            | FileChange::Modified { path, .. }
            | FileChange::Deleted { path, .. } => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceDiff {
    pub changes: Vec<FileChange>,
    pub changed_lines: usize,
}

impl WorkspaceDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Returns the exact involution Δ⁻¹ of this diff.
    pub fn invert(&self) -> WorkspaceDiff {
        let changes = self
            .changes
            .iter()
            .map(|c| match c {
                FileChange::Added { path, bytes, mode } => FileChange::Deleted {
                    path: path.clone(),
                    bytes: bytes.clone(),
                    mode: *mode,
                },
                FileChange::Deleted { path, bytes, mode } => FileChange::Added {
                    path: path.clone(),
                    bytes: bytes.clone(),
                    mode: *mode,
                },
                FileChange::Modified {
                    path,
                    old_bytes,
                    new_bytes,
                    old_mode,
                    new_mode,
                } => FileChange::Modified {
                    path: path.clone(),
                    old_bytes: new_bytes.clone(),
                    new_bytes: old_bytes.clone(),
                    old_mode: *new_mode,
                    new_mode: *old_mode,
                },
            })
            .collect();
        WorkspaceDiff {
            changes,
            changed_lines: self.changed_lines,
        }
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

fn sanitize_terminal_text(s: &str, escape_tabs: bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() && (escape_tabs || c != '\t') {
            let code = c as u32;
            if code <= 0xff {
                let _ = write!(&mut out, "\\x{code:02x}");
            } else {
                let _ = write!(&mut out, "\\u{{{code:x}}}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn format_unix_mode(m: u32) -> String {
    if m <= 0o777 {
        format!("100{m:03o}")
    } else {
        format!("10{m:04o}")
    }
}

/// Shared strict relative-path validator used across patch validation, diff validation,
/// diff computation, symlink checking, and rollback.
fn validate_strict_relative_path(path: &Path) -> Result<&str> {
    let raw = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 relative path: {}", path.display()))?;
    if raw.is_empty() {
        bail!("invalid relative path: must be non-empty");
    }
    if raw.contains('\\') || raw.chars().any(|c| c.is_control()) {
        bail!(
            "invalid relative path \"{}\": forbidden backslash or control character",
            sanitize_terminal_text(raw, true)
        );
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid relative path \"{raw}\": empty, dot, or parent segment");
        }
    }
    let mut comp_count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(name) => {
                comp_count += 1;
                if name
                    .to_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(".git") || s.eq_ignore_ascii_case(".rusteron"))
                {
                    bail!("forbidden internal path \"{raw}\"");
                }
            }
            _ => bail!("invalid relative path \"{raw}\": non-normal path component"),
        }
    }
    if comp_count == 0 {
        bail!("invalid relative path \"{raw}\": empty components");
    }
    Ok(raw)
}

/// Validates a relative patch path: rejects empty/non-UTF-8 paths, traversal, backslash/control chars,
/// empty segments, internal git/rusteron directories, rusteron.toml, and any .gitignore.
pub fn validate_patch_path(rel: &str) -> Result<PathBuf> {
    let p = Path::new(rel);
    let raw = validate_strict_relative_path(p)?;
    for seg in raw.split('/') {
        if seg.eq_ignore_ascii_case(".gitignore") || seg.eq_ignore_ascii_case(CONFIG_FILE_NAME) {
            bail!("forbidden protected path \"{rel}\" in patch");
        }
    }
    Ok(p.to_path_buf())
}

fn matches_protected_prefix_ci(rel: &Path, protect: &[PathBuf]) -> bool {
    protect.iter().any(|p| {
        let mut p_iter = p.components();
        let Some(first) = p_iter.next() else {
            return false;
        };
        std::iter::once(first)
            .chain(p_iter)
            .zip(rel.components().map(Some).chain(std::iter::repeat(None)))
            .all(|(pc, rc)| match (pc, rc) {
                (Component::Normal(ps), Some(Component::Normal(rs))) => {
                    match (ps.to_str(), rs.to_str()) {
                        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                        _ => ps == rs,
                    }
                }
                _ => false,
            })
    })
}

fn validate_no_post_state_ancestor_collisions(
    post_files: &HashMap<String, &Path>,
) -> Result<()> {
    for (lower, &path) in post_files {
        let mut search_end = lower.len();
        while let Some(slash_idx) = lower[..search_end].rfind('/') {
            let anc_lower = &lower[..slash_idx];
            if let Some(&anc_path) = post_files.get(anc_lower) {
                bail!(
                    "conflicting post-state paths in diff: \"{}\" and \"{}\"",
                    anc_path.display(),
                    path.display()
                );
            }
            search_end = slash_idx;
        }
    }
    Ok(())
}

/// Validates a `WorkspaceDiff` statelessly: strict normal relative paths, no duplicates or
/// case-colliding paths, no post-state ancestor collisions, no internal git/rusteron dirs,
/// no setuid/setgid/sticky bits (`mode > 0o777`), and no law/protected files unless
/// `allow_law_files` is true.
pub fn validate_diff(
    diff: &WorkspaceDiff,
    allow_law_files: bool,
    protect: &[PathBuf],
) -> Result<()> {
    let mut seen = HashSet::with_capacity(diff.changes.len());
    let mut post_files: HashMap<String, &Path> = HashMap::with_capacity(diff.changes.len());
    for change in &diff.changes {
        let rel = change.path();
        let rel_str = validate_strict_relative_path(rel)?;
        let rel_lower = rel_str.to_ascii_lowercase();
        if seen.contains(&rel_lower) {
            bail!(
                "duplicate or case-colliding path \"{}\" in workspace diff",
                rel.display()
            );
        }
        if matches!(change, FileChange::Added { .. } | FileChange::Modified { .. }) {
            post_files.insert(rel_lower.clone(), rel);
        }
        seen.insert(rel_lower);

        let modes = match change {
            FileChange::Added { mode, .. } | FileChange::Deleted { mode, .. } => [*mode, None],
            FileChange::Modified {
                old_mode, new_mode, ..
            } => [*old_mode, *new_mode],
        };
        for m in modes.into_iter().flatten() {
            if m > 0o777 {
                bail!(
                    "forbidden special permission bits {:04o} on \"{}\"",
                    m,
                    rel.display()
                );
            }
        }

        if !allow_law_files {
            if rel_str
                .split('/')
                .next()
                .is_some_and(|first| first.eq_ignore_ascii_case(CONFIG_FILE_NAME))
            {
                bail!("forbidden law file modification \"{}\"", rel.display());
            }
            if rel_str
                .split('/')
                .any(|seg| seg.eq_ignore_ascii_case(".gitignore"))
            {
                bail!("forbidden gitignore modification \"{}\"", rel.display());
            }
            if matches_protected_prefix_ci(rel, protect) {
                bail!(
                    "forbidden protected path modification \"{}\"",
                    rel.display()
                );
            }
        }
    }
    validate_no_post_state_ancestor_collisions(&post_files)?;
    Ok(())
}

#[cfg(unix)]
mod dirfd {
    use super::{RollbackOp, TMP_SEQ};
    use anyhow::{Context, Result, bail};
    use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_int, c_uint};
    use std::fs;
    use std::io::{self, ErrorKind, Read, Write};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Path, PathBuf};
    use std::sync::atomic::Ordering;

    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "aarch64",
                target_arch = "arm",
            )
        ),
        target_os = "macos"
    )))]
    compile_error!(
        "rusteron collapse dirfd requires verified O_* / AT_* / errno constants for this Unix target"
    );

    pub const O_RDONLY: c_int = 0;
    pub const O_WRONLY: c_int = 1;

    #[cfg(target_os = "linux")]
    pub const O_CREAT: c_int = 0o100;
    #[cfg(target_os = "linux")]
    pub const O_EXCL: c_int = 0o200;
    #[cfg(target_os = "linux")]
    pub const O_NONBLOCK: c_int = 0o4000;
    #[cfg(target_os = "linux")]
    pub const O_CLOEXEC: c_int = 0o2_000_000;
    #[cfg(target_os = "linux")]
    pub const AT_REMOVEDIR: c_int = 0x200;
    #[cfg(target_os = "linux")]
    const ELOOP: c_int = 40;
    #[cfg(target_os = "linux")]
    const ENXIO: c_int = 6;
    #[cfg(target_os = "linux")]
    const ENODEV: c_int = 19;
    #[cfg(target_os = "linux")]
    const EOPNOTSUPP: c_int = 95;
    #[cfg(target_os = "linux")]
    const EINVAL: c_int = 22;
    #[cfg(target_os = "linux")]
    type ModeT = c_uint;

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    pub const O_DIRECTORY: c_int = 0o200_000;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    pub const O_NOFOLLOW: c_int = 0o400_000;

    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_DIRECTORY: c_int = 0o40_000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_NOFOLLOW: c_int = 0o100_000;

    #[cfg(target_os = "macos")]
    pub const O_CREAT: c_int = 0x0200;
    #[cfg(target_os = "macos")]
    pub const O_EXCL: c_int = 0x0800;
    #[cfg(target_os = "macos")]
    pub const O_NONBLOCK: c_int = 0x0004;
    #[cfg(target_os = "macos")]
    pub const O_CLOEXEC: c_int = 0x100_0000;
    #[cfg(target_os = "macos")]
    pub const O_DIRECTORY: c_int = 0x100_000;
    #[cfg(target_os = "macos")]
    pub const O_NOFOLLOW: c_int = 0x0100;
    #[cfg(target_os = "macos")]
    pub const AT_REMOVEDIR: c_int = 0x0080;
    #[cfg(target_os = "macos")]
    const ELOOP: c_int = 62;
    #[cfg(target_os = "macos")]
    const ENXIO: c_int = 6;
    #[cfg(target_os = "macos")]
    const ENODEV: c_int = 19;
    #[cfg(target_os = "macos")]
    const EOPNOTSUPP: c_int = 102;
    #[cfg(target_os = "macos")]
    const EINVAL: c_int = 22;
    #[cfg(target_os = "macos")]
    type ModeT = u16;

    mod ffi {
        use super::{ModeT, c_char, c_int};

        unsafe extern "C" {
            pub fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
            pub fn openat(dirfd: c_int, pathname: *const c_char, flags: c_int, ...) -> c_int;
            pub fn mkdirat(dirfd: c_int, pathname: *const c_char, mode: ModeT) -> c_int;
            pub fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
            pub fn renameat(
                olddirfd: c_int,
                oldpath: *const c_char,
                newdirfd: c_int,
                newpath: *const c_char,
            ) -> c_int;
            pub fn readlinkat(
                dirfd: c_int,
                pathname: *const c_char,
                buf: *mut c_char,
                bufsiz: usize,
            ) -> isize;
        }
    }

    pub enum DirHandle<'a> {
        Borrowed(BorrowedFd<'a>),
        Owned(OwnedFd),
    }

    impl DirHandle<'_> {
        pub fn as_fd(&self) -> BorrowedFd<'_> {
            match self {
                Self::Borrowed(fd) => *fd,
                Self::Owned(fd) => fd.as_fd(),
            }
        }
    }

    pub enum EntryAt {
        NotFound,
        Regular { meta: fs::Metadata, bytes: Vec<u8> },
        Dir,
        Symlink(OsString),
        Special,
    }

    pub fn is_symlink_loop_err(e: &io::Error) -> bool {
        e.raw_os_error() == Some(ELOOP)
    }

    pub fn is_einval(e: &io::Error) -> bool {
        e.raw_os_error() == Some(EINVAL)
    }

    pub fn os_str_to_cstr(s: &OsStr) -> io::Result<CString> {
        CString::new(s.as_bytes()).map_err(|_| {
            io::Error::new(ErrorKind::InvalidInput, "path component contains NUL byte")
        })
    }

    fn split_rel_components(rel: &Path) -> io::Result<(Vec<&OsStr>, CString)> {
        let mut comps = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(s) => comps.push(s),
                _ => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!("non-normal relative path component in {}", rel.display()),
                    ));
                }
            }
        }
        let Some(leaf_os) = comps.pop() else {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "empty relative path",
            ));
        };
        let leaf = os_str_to_cstr(leaf_os)?;
        Ok((comps, leaf))
    }

    /// Opens the workspace/superposition root directory. Does not pass `O_NOFOLLOW` on `root`
    /// itself because OS temp directories may traverse platform symlinks above the workspace;
    /// every component inside `root` strictly enforces `O_NOFOLLOW`.
    pub fn open_root_dir(root: &Path) -> Result<OwnedFd> {
        let c_root = os_str_to_cstr(root.as_os_str())
            .with_context(|| format!("invalid root path {}", root.display()))?;
        let fd = loop {
            // SAFETY: `c_root` is a valid NUL-terminated C string and O_CREAT is not set.
            let rc = unsafe { ffi::open(c_root.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
            if rc >= 0 {
                break rc;
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err).with_context(|| format!("opening root directory {}", root.display()));
        };
        // SAFETY: `fd >= 0` was just returned by `open` and is uniquely owned here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn open_dir_component(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
        let fd = loop {
            // SAFETY: `parent` is an open dirfd, `name` is a valid CStr, and O_CREAT is not set.
            let rc = unsafe {
                ffi::openat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                )
            };
            if rc >= 0 {
                break rc;
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == ErrorKind::NotADirectory && readlinkat(parent, name).is_ok() {
                return Err(io::Error::from_raw_os_error(ELOOP));
            }
            return Err(err);
        };
        // SAFETY: `fd >= 0` was just returned by `openat` and is uniquely owned here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn open_existing_parents<'a>(
        root: BorrowedFd<'a>,
        rel: &Path,
    ) -> io::Result<(DirHandle<'a>, CString)> {
        let (parents, leaf) = split_rel_components(rel)?;
        let mut cur = DirHandle::Borrowed(root);
        for comp in parents {
            let c_comp = os_str_to_cstr(comp)?;
            let next = open_dir_component(cur.as_fd(), &c_comp)?;
            cur = DirHandle::Owned(next);
        }
        Ok((cur, leaf))
    }

    pub fn open_or_create_parents<'a>(
        root: BorrowedFd<'a>,
        rel: &Path,
        mut rollback: Option<&mut Vec<RollbackOp>>,
    ) -> Result<(DirHandle<'a>, CString)> {
        let (parents, leaf) = split_rel_components(rel)
            .with_context(|| format!("invalid relative path {}", rel.display()))?;
        let mut cur = DirHandle::Borrowed(root);
        let mut rel_prefix = PathBuf::new();
        for comp in parents {
            rel_prefix.push(comp);
            let c_comp = os_str_to_cstr(comp)
                .with_context(|| format!("invalid parent component {}", rel_prefix.display()))?;
            match open_dir_component(cur.as_fd(), &c_comp) {
                Ok(next) => cur = DirHandle::Owned(next),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    let mut created = false;
                    match mkdirat_at(cur.as_fd(), &c_comp, 0o777) {
                        Ok(()) => created = true,
                        Err(me) if me.kind() == ErrorKind::AlreadyExists => {}
                        Err(me) => {
                            return Err(me).with_context(|| {
                                format!("creating parent directory {}", rel_prefix.display())
                            });
                        }
                    }
                    if created && let Some(log) = rollback.as_deref_mut() {
                        log.push(RollbackOp::DirCreated(rel_prefix.clone()));
                    }
                    let next = open_dir_component(cur.as_fd(), &c_comp).with_context(|| {
                        format!(
                            "parent path {} exists and is not a real directory",
                            rel_prefix.display()
                        )
                    })?;
                    cur = DirHandle::Owned(next);
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "parent path {} exists and is not a real directory",
                            rel_prefix.display()
                        )
                    });
                }
            }
        }
        Ok((cur, leaf))
    }

    pub fn readlinkat(parent: BorrowedFd<'_>, leaf: &CStr) -> io::Result<OsString> {
        let mut buf = vec![0u8; 256];
        loop {
            // SAFETY: `parent` is an open dirfd, `leaf` is a valid CStr, and `buf` is writable for `buf.len()` bytes.
            let n = unsafe {
                ffi::readlinkat(
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    buf.as_mut_ptr().cast::<c_char>(),
                    buf.len(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let len = n as usize;
            if len < buf.len() {
                buf.truncate(len);
                return Ok(OsString::from_vec(buf));
            }
            let next_len = buf.len().saturating_mul(2);
            if next_len > 1024 * 1024 {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "symlink target exceeds 1 MiB limit",
                ));
            }
            buf.resize(next_len, 0);
        }
    }

    pub fn inspect_entry_at(parent: BorrowedFd<'_>, leaf: &CStr) -> Result<EntryAt> {
        let fd = loop {
            // SAFETY: `parent` is an open dirfd, `leaf` is a valid CStr, and O_CREAT is not set.
            let rc = unsafe {
                ffi::openat(
                    parent.as_raw_fd(),
                    leaf.as_ptr(),
                    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                )
            };
            if rc >= 0 {
                break rc;
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == ErrorKind::NotFound {
                return Ok(EntryAt::NotFound);
            }
            if let Ok(target) = readlinkat(parent, leaf) {
                return Ok(EntryAt::Symlink(target));
            }
            if err.kind() == ErrorKind::Unsupported
                || matches!(err.raw_os_error(), Some(ENXIO | ENODEV | EOPNOTSUPP))
            {
                return Ok(EntryAt::Special);
            }
            return Err(err).with_context(|| {
                format!(
                    "inspecting entry {}",
                    String::from_utf8_lossy(leaf.to_bytes())
                )
            });
        };

        // SAFETY: `fd >= 0` was just returned by `openat` and is uniquely owned here.
        let mut file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let meta = file.metadata()?;
        if meta.is_file() {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(EntryAt::Regular { meta, bytes })
        } else if meta.is_dir() {
            Ok(EntryAt::Dir)
        } else {
            Ok(EntryAt::Special)
        }
    }

    pub fn write_file_atomic_at(
        parent: BorrowedFd<'_>,
        leaf: &CStr,
        bytes: &[u8],
        perms: Option<fs::Permissions>,
    ) -> Result<()> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".rusteron-tmp-{}-{seq}", std::process::id());
        let tmp_cstr = CString::new(tmp_name.as_str()).context("invalid temp file name")?;

        let fd = loop {
            // SAFETY: `parent` is an open dirfd, `tmp_cstr` is a valid CStr, and `0o600` mode is passed for O_CREAT.
            let rc = unsafe {
                ffi::openat(
                    parent.as_raw_fd(),
                    tmp_cstr.as_ptr(),
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                    0o600 as c_uint,
                )
            };
            if rc >= 0 {
                break rc;
            }
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err).with_context(|| format!("creating temp file {tmp_name}"));
        };

        // SAFETY: `fd >= 0` was just returned by `openat` and is uniquely owned here.
        let mut file = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });

        let write_res = (|| -> Result<()> {
            file.write_all(bytes)
                .with_context(|| format!("writing temp file {tmp_name}"))?;
            if let Some(p) = perms {
                file.set_permissions(p)
                    .with_context(|| format!("setting permissions on {tmp_name}"))?;
            }
            Ok(())
        })();
        drop(file);

        if let Err(e) = write_res {
            let _ = unlink_file_at(parent, &tmp_cstr);
            return Err(e);
        }

        if let Err(e) = renameat_at(parent, &tmp_cstr, parent, leaf) {
            let _ = unlink_file_at(parent, &tmp_cstr);
            return Err(e).with_context(|| {
                format!(
                    "atomically replacing {}",
                    String::from_utf8_lossy(leaf.to_bytes())
                )
            });
        }

        Ok(())
    }

    pub fn unlink_file_at(parent: BorrowedFd<'_>, leaf: &CStr) -> io::Result<()> {
        // SAFETY: `parent` is an open dirfd and `leaf` is a valid CStr.
        let rc = unsafe { ffi::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn rmdir_at(parent: BorrowedFd<'_>, leaf: &CStr) -> io::Result<()> {
        // SAFETY: `parent` is an open dirfd and `leaf` is a valid CStr.
        let rc = unsafe { ffi::unlinkat(parent.as_raw_fd(), leaf.as_ptr(), AT_REMOVEDIR) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn mkdirat_at(parent: BorrowedFd<'_>, name: &CStr, mode: ModeT) -> io::Result<()> {
        // SAFETY: `parent` is an open dirfd and `name` is a valid CStr.
        let rc = unsafe { ffi::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn renameat_at(
        old_parent: BorrowedFd<'_>,
        old_leaf: &CStr,
        new_parent: BorrowedFd<'_>,
        new_leaf: &CStr,
    ) -> io::Result<()> {
        // SAFETY: both dirfds are open dirfds and both CStrs are valid.
        let rc = unsafe {
            ffi::renameat(
                old_parent.as_raw_fd(),
                old_leaf.as_ptr(),
                new_parent.as_raw_fd(),
                new_leaf.as_ptr(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn ensure_no_symlink_in_path_at(
        root_fd: BorrowedFd<'_>,
        root: &Path,
        rel: &Path,
    ) -> Result<()> {
        let (parents, c_leaf) = split_rel_components(rel)
            .with_context(|| format!("invalid relative path \"{}\"", rel.display()))?;
        let mut cur = DirHandle::Borrowed(root_fd);
        let mut rel_prefix = PathBuf::new();
        for comp in parents {
            rel_prefix.push(comp);
            let c_comp = os_str_to_cstr(comp)
                .with_context(|| format!("invalid path component {}", rel_prefix.display()))?;
            match open_dir_component(cur.as_fd(), &c_comp) {
                Ok(next) => cur = DirHandle::Owned(next),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) if is_symlink_loop_err(&e) => {
                    bail!(
                        "refusing to traverse or touch symlinked path \"{}\"",
                        root.join(&rel_prefix).display()
                    );
                }
                Err(e) if e.kind() == ErrorKind::NotADirectory => return Ok(()),
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "inspecting path component \"{}\"",
                            root.join(&rel_prefix).display()
                        )
                    });
                }
            }
        }
        match readlinkat(cur.as_fd(), &c_leaf) {
            Ok(_) => bail!(
                "refusing to traverse or touch symlinked path \"{}\"",
                root.join(rel).display()
            ),
            Err(e) if e.kind() == ErrorKind::NotFound || is_einval(&e) => Ok(()),
            Err(e) => Err(e).with_context(|| {
                format!("inspecting leaf path \"{}\"", root.join(rel).display())
            }),
        }
    }
}

/// Verifies that neither `root.join(rel)` nor any existing ancestor component inside `root`
/// is a symlink (closing symlink write-through escapes in both patch apply and collapse).
pub fn ensure_no_symlink_in_path(root: &Path, rel: &Path) -> Result<()> {
    validate_strict_relative_path(rel)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let root_fd = dirfd::open_root_dir(root)?;
        dirfd::ensure_no_symlink_in_path_at(root_fd.as_fd(), root, rel)
    }
    #[cfg(not(unix))]
    {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            cur.push(comp);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                bail!(
                    "refusing to traverse or touch symlinked path \"{}\"",
                    cur.display()
                );
            }
        }
        Ok(())
    }
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn mode_to_permissions(mode: u32) -> Option<fs::Permissions> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(fs::Permissions::from_mode(mode & 0o777))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        None
    }
}

fn default_regular_permissions() -> Option<fs::Permissions> {
    mode_to_permissions(0o644)
}

fn regular_file_mode(meta: &fs::Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn masked_regular_permissions(meta: &fs::Metadata) -> Option<fs::Permissions> {
    regular_file_mode(meta).and_then(mode_to_permissions)
}

#[cfg(not(unix))]
fn write_file_atomic(dest: &Path, bytes: &[u8], perms: Option<fs::Permissions>) -> Result<()> {
    use std::io::Write;

    let parent = dest
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid target path {}", dest.display()))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".rusteron-tmp-{}-{seq}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;

    let write_res = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("writing temp file {}", tmp_path.display()))?;
        if let Some(p) = perms {
            file.set_permissions(p)
                .with_context(|| format!("setting permissions on {}", tmp_path.display()))?;
        }
        Ok(())
    })();

    drop(file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("atomically replacing {}", dest.display()));
    }

    Ok(())
}

/// Creates missing parent directories for `rel` component-by-component strictly inside `target`,
/// refusing symlinks or non-directory entries at any ancestor component.
#[cfg(not(unix))]
fn create_parents_safe(
    target: &Path,
    rel: &Path,
    mut rollback_log: Option<&mut Vec<RollbackOp>>,
) -> Result<()> {
    let Some(rel_parent) = rel.parent() else {
        return Ok(());
    };
    let mut cur = target.to_path_buf();
    let mut rel_prefix = PathBuf::new();
    for comp in rel_parent.components() {
        cur.push(comp);
        rel_prefix.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    bail!(
                        "parent path {} exists and is not a real directory",
                        cur.display()
                    );
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .with_context(|| format!("creating parent directory {}", cur.display()))?;
                if let Some(log) = rollback_log.as_deref_mut() {
                    log.push(RollbackOp::DirCreated(rel_prefix.clone()));
                }
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("inspecting parent directory {}", cur.display()));
            }
        }
    }
    Ok(())
}

/// Applies a validated pure `PatchPayload` into an isolated superposition directory.
pub fn apply_patch_to_dir(dir: &Path, patch: &PatchPayload) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let root_fd = dirfd::open_root_dir(dir)?;
        for op in &patch.ops {
            match op {
                PatchOp::Write { path, content } => {
                    let rel = validate_patch_path(path)?;
                    let (parent, leaf) = dirfd::open_or_create_parents(root_fd.as_fd(), &rel, None)?;
                    let perms = match dirfd::inspect_entry_at(parent.as_fd(), &leaf).with_context(
                        || format!("inspecting patch write destination {}", dir.join(&rel).display()),
                    )? {
                        dirfd::EntryAt::NotFound => default_regular_permissions(),
                        dirfd::EntryAt::Regular { meta, .. } => masked_regular_permissions(&meta),
                        dirfd::EntryAt::Dir | dirfd::EntryAt::Symlink(_) | dirfd::EntryAt::Special => {
                            bail!(
                                "refusing to overwrite non-regular entry at \"{}\"",
                                dir.join(&rel).display()
                            );
                        }
                    };
                    dirfd::write_file_atomic_at(parent.as_fd(), &leaf, content.as_bytes(), perms)
                        .with_context(|| format!("applying patch write to {}", dir.join(&rel).display()))?;
                }
                PatchOp::Delete { path } => {
                    let rel = validate_patch_path(path)?;
                    let (parent, leaf) = match dirfd::open_existing_parents(root_fd.as_fd(), &rel) {
                        Ok(res) => res,
                        Err(e) if e.kind() == ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "inspecting patch delete target {}",
                                    dir.join(&rel).display()
                                )
                            });
                        }
                    };
                    match dirfd::inspect_entry_at(parent.as_fd(), &leaf).with_context(|| {
                        format!("inspecting patch delete target {}", dir.join(&rel).display())
                    })? {
                        dirfd::EntryAt::NotFound => {}
                        dirfd::EntryAt::Regular { .. } => {
                            dirfd::unlink_file_at(parent.as_fd(), &leaf).with_context(|| {
                                format!("applying patch delete to {}", dir.join(&rel).display())
                            })?;
                        }
                        dirfd::EntryAt::Dir | dirfd::EntryAt::Symlink(_) | dirfd::EntryAt::Special => {
                            bail!(
                                "refusing to delete non-regular entry at \"{}\"",
                                dir.join(&rel).display()
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        for op in &patch.ops {
            match op {
                PatchOp::Write { path, content } => {
                    let rel = validate_patch_path(path)?;
                    ensure_no_symlink_in_path(dir, &rel)?;
                    create_parents_safe(dir, &rel, None)?;
                    let dest = dir.join(&rel);
                    let perms = match fs::symlink_metadata(&dest) {
                        Err(e) if e.kind() == ErrorKind::NotFound => default_regular_permissions(),
                        Ok(m) if m.is_file() => masked_regular_permissions(&m),
                        Ok(_) => {
                            bail!(
                                "refusing to overwrite non-regular entry at \"{}\"",
                                dest.display()
                            );
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("inspecting patch write destination {}", dest.display())
                            });
                        }
                    };
                    write_file_atomic(&dest, content.as_bytes(), perms)
                        .with_context(|| format!("applying patch write to {}", dest.display()))?;
                }
                PatchOp::Delete { path } => {
                    let rel = validate_patch_path(path)?;
                    ensure_no_symlink_in_path(dir, &rel)?;
                    let dest = dir.join(&rel);
                    match fs::symlink_metadata(&dest) {
                        Err(e) if e.kind() == ErrorKind::NotFound => {}
                        Ok(m) if m.is_file() => {
                            fs::remove_file(&dest).with_context(|| {
                                format!("applying patch delete to {}", dest.display())
                            })?;
                        }
                        Ok(_) => {
                            bail!(
                                "refusing to delete non-regular entry at \"{}\"",
                                dest.display()
                            );
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("inspecting patch delete target {}", dest.display())
                            });
                        }
                    }
                }
            }
        }
        Ok(())
    }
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

#[cfg(unix)]
fn diff_added_entry_at(
    cand_fd: std::os::fd::BorrowedFd<'_>,
    rel: PathBuf,
) -> Result<(FileChange, usize)> {
    let (parent, leaf) = dirfd::open_existing_parents(cand_fd, &rel)
        .with_context(|| format!("opening parent of added file {}", rel.display()))?;
    let entry = dirfd::inspect_entry_at(parent.as_fd(), &leaf)
        .with_context(|| format!("reading added file {}", rel.display()))?;
    let (cand_meta, bytes) = match entry {
        dirfd::EntryAt::Regular { meta, bytes } => (meta, bytes),
        _ => bail!(
            "rejecting non-regular added entry at \"{}\"",
            rel.display()
        ),
    };
    let mode = regular_file_mode(&cand_meta);
    let lines = count_changed_lines(&[], &bytes);
    Ok((
        FileChange::Added {
            path: rel,
            bytes,
            mode,
        },
        lines,
    ))
}

#[cfg(unix)]
fn diff_deleted_entry_at(
    base_fd: std::os::fd::BorrowedFd<'_>,
    cand_fd: std::os::fd::BorrowedFd<'_>,
    rel: PathBuf,
) -> Result<Option<(FileChange, usize)>> {
    let (base_parent, base_leaf) = dirfd::open_existing_parents(base_fd, &rel)
        .with_context(|| format!("opening parent of deleted file {}", rel.display()))?;
    let base_entry = dirfd::inspect_entry_at(base_parent.as_fd(), &base_leaf)
        .with_context(|| format!("reading deleted file {}", rel.display()))?;
    let (base_meta, bytes) = match base_entry {
        dirfd::EntryAt::Regular { meta, bytes } => (meta, bytes),
        _ => bail!(
            "rejecting non-regular deleted base entry at \"{}\"",
            rel.display()
        ),
    };
    let mode = regular_file_mode(&base_meta);

    match dirfd::open_existing_parents(cand_fd, &rel) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!("inspecting candidate parent for \"{}\"", rel.display())
            });
        }
        Ok((cand_parent, cand_leaf)) => {
            match dirfd::inspect_entry_at(cand_parent.as_fd(), &cand_leaf)
                .with_context(|| format!("inspecting candidate entry \"{}\"", rel.display()))?
            {
                dirfd::EntryAt::NotFound | dirfd::EntryAt::Dir => {}
                dirfd::EntryAt::Regular { .. } => {
                    // Kept regular file newly excluded via gitignore amendment.
                    return Ok(None);
                }
                dirfd::EntryAt::Symlink(_) | dirfd::EntryAt::Special => {
                    bail!(
                        "rejecting candidate: non-regular entry at \"{}\"",
                        rel.display()
                    );
                }
            }
        }
    }
    let lines = count_changed_lines(&bytes, &[]);
    Ok(Some((
        FileChange::Deleted {
            path: rel,
            bytes,
            mode,
        },
        lines,
    )))
}

#[cfg(unix)]
fn diff_modified_entry_at(
    base_fd: std::os::fd::BorrowedFd<'_>,
    cand_fd: std::os::fd::BorrowedFd<'_>,
    rel: PathBuf,
) -> Result<Option<(FileChange, usize)>> {
    let (base_parent, base_leaf) = dirfd::open_existing_parents(base_fd, &rel)
        .with_context(|| format!("inspecting base file {}", rel.display()))?;
    let (cand_parent, cand_leaf) = dirfd::open_existing_parents(cand_fd, &rel)
        .with_context(|| format!("inspecting candidate file {}", rel.display()))?;
    let base_entry = dirfd::inspect_entry_at(base_parent.as_fd(), &base_leaf)
        .with_context(|| format!("reading base file {}", rel.display()))?;
    let cand_entry = dirfd::inspect_entry_at(cand_parent.as_fd(), &cand_leaf)
        .with_context(|| format!("reading candidate file {}", rel.display()))?;
    match (base_entry, cand_entry) {
        (dirfd::EntryAt::Symlink(b_tgt), dirfd::EntryAt::Symlink(c_tgt)) => {
            if b_tgt == c_tgt {
                return Ok(None);
            }
            bail!(
                "rejecting candidate: oracle modified symlink \"{}\"",
                rel.display()
            );
        }
        (dirfd::EntryAt::Symlink(_), _) | (_, dirfd::EntryAt::Symlink(_)) => {
            bail!(
                "rejecting candidate: symlink mismatch at \"{}\"",
                rel.display()
            );
        }
        (
            dirfd::EntryAt::Regular {
                meta: base_meta,
                bytes: old_bytes,
            },
            dirfd::EntryAt::Regular {
                meta: cand_meta,
                bytes: new_bytes,
            },
        ) => {
            let old_mode = regular_file_mode(&base_meta);
            let new_mode = regular_file_mode(&cand_meta);
            if old_bytes == new_bytes && old_mode == new_mode {
                return Ok(None);
            }
            let lines = count_changed_lines(&old_bytes, &new_bytes);
            Ok(Some((
                FileChange::Modified {
                    path: rel,
                    old_bytes,
                    new_bytes,
                    old_mode,
                    new_mode,
                },
                lines,
            )))
        }
        _ => bail!("rejecting non-regular entry at \"{}\"", rel.display()),
    }
}

#[cfg(not(unix))]
fn diff_added_entry(candidate: &Path, rel: PathBuf) -> Result<(FileChange, usize)> {
    ensure_no_symlink_in_path(candidate, &rel)?;
    let full = candidate.join(&rel);
    let (cand_meta, bytes) = read_regular_file_strict(&full)
        .with_context(|| format!("reading added file {}", rel.display()))?;
    let mode = regular_file_mode(&cand_meta);
    let lines = count_changed_lines(&[], &bytes);
    Ok((
        FileChange::Added {
            path: rel,
            bytes,
            mode,
        },
        lines,
    ))
}

#[cfg(not(unix))]
fn diff_deleted_entry(
    base: &Path,
    candidate: &Path,
    rel: PathBuf,
) -> Result<Option<(FileChange, usize)>> {
    ensure_no_symlink_in_path(base, &rel)?;
    let base_full = base.join(&rel);
    let (base_meta, bytes) = read_regular_file_strict(&base_full)
        .with_context(|| format!("reading deleted file {}", rel.display()))?;
    let mode = regular_file_mode(&base_meta);

    ensure_no_symlink_in_path(candidate, &rel)?;
    let cand_full = candidate.join(&rel);
    match fs::symlink_metadata(&cand_full) {
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
        Ok(m) if m.is_dir() => {}
        Ok(m) if m.is_file() => {
            // Kept regular file newly excluded via gitignore amendment.
            return Ok(None);
        }
        Ok(_) => {
            bail!(
                "rejecting candidate: non-regular entry at \"{}\"",
                rel.display()
            );
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("inspecting candidate entry \"{}\"", rel.display()));
        }
    }
    let lines = count_changed_lines(&bytes, &[]);
    Ok(Some((
        FileChange::Deleted {
            path: rel,
            bytes,
            mode,
        },
        lines,
    )))
}

#[cfg(not(unix))]
fn diff_modified_entry(
    base: &Path,
    candidate: &Path,
    rel: PathBuf,
) -> Result<Option<(FileChange, usize)>> {
    if let Some(parent) = rel.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_no_symlink_in_path(base, parent)?;
        ensure_no_symlink_in_path(candidate, parent)?;
    }
    let base_full = base.join(&rel);
    let cand_full = candidate.join(&rel);
    let base_lstat = fs::symlink_metadata(&base_full)
        .with_context(|| format!("inspecting base file {}", rel.display()))?;
    let cand_lstat = fs::symlink_metadata(&cand_full)
        .with_context(|| format!("inspecting candidate file {}", rel.display()))?;
    if base_lstat.file_type().is_symlink() || cand_lstat.file_type().is_symlink() {
        if base_lstat.file_type().is_symlink() && cand_lstat.file_type().is_symlink() {
            let b_tgt = fs::read_link(&base_full)
                .with_context(|| format!("reading base symlink {}", rel.display()))?;
            let c_tgt = fs::read_link(&cand_full)
                .with_context(|| format!("reading candidate symlink {}", rel.display()))?;
            if b_tgt == c_tgt {
                return Ok(None);
            }
            bail!(
                "rejecting candidate: oracle modified symlink \"{}\"",
                rel.display()
            );
        }
        bail!(
            "rejecting candidate: symlink mismatch at \"{}\"",
            rel.display()
        );
    }
    let (base_meta, old_bytes) = read_regular_file_strict(&base_full)
        .with_context(|| format!("reading base file {}", rel.display()))?;
    let (cand_meta, new_bytes) = read_regular_file_strict(&cand_full)
        .with_context(|| format!("reading candidate file {}", rel.display()))?;
    let old_mode = regular_file_mode(&base_meta);
    let new_mode = regular_file_mode(&cand_meta);
    if old_bytes == new_bytes && old_mode == new_mode {
        return Ok(None);
    }
    let lines = count_changed_lines(&old_bytes, &new_bytes);
    Ok(Some((
        FileChange::Modified {
            path: rel,
            old_bytes,
            new_bytes,
            old_mode,
            new_mode,
        },
        lines,
    )))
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

    for rel in &all_paths {
        validate_strict_relative_path(rel)?;
    }

    #[cfg(unix)]
    let (base_fd, cand_fd) = (
        dirfd::open_root_dir(base)?,
        dirfd::open_root_dir(candidate)?,
    );

    let mut changes = Vec::new();
    let mut changed_lines = 0usize;

    for rel in all_paths {
        let in_base = base_files.contains(&rel);
        let in_cand = cand_files.contains(&rel);
        #[cfg(unix)]
        let entry = {
            use std::os::fd::AsFd;
            match (in_base, in_cand) {
                (false, true) => Some(diff_added_entry_at(cand_fd.as_fd(), rel)?),
                (true, false) => diff_deleted_entry_at(base_fd.as_fd(), cand_fd.as_fd(), rel)?,
                (true, true) => diff_modified_entry_at(base_fd.as_fd(), cand_fd.as_fd(), rel)?,
                (false, false) => unreachable!(),
            }
        };
        #[cfg(not(unix))]
        let entry = match (in_base, in_cand) {
            (false, true) => Some(diff_added_entry(candidate, rel)?),
            (true, false) => diff_deleted_entry(base, candidate, rel)?,
            (true, true) => diff_modified_entry(base, candidate, rel)?,
            (false, false) => unreachable!(),
        };
        if let Some((change, lines)) = entry {
            changed_lines += lines;
            changes.push(change);
        }
    }

    Ok(WorkspaceDiff {
        changes,
        changed_lines,
    })
}

fn count_changed_lines(old: &[u8], new: &[u8]) -> usize {
    if old == new {
        return 0;
    }
    match (std::str::from_utf8(old), std::str::from_utf8(new)) {
        (Ok(a), Ok(b)) => TextDiff::from_lines(a, b)
            .iter_all_changes()
            .filter(|c| !matches!(c.tag(), ChangeTag::Equal))
            .count(),
        _ => 1,
    }
}

fn sanitize_unified_hunks(hunks: &str, out: &mut String) {
    for segment in hunks.split_inclusive('\n') {
        if let Some(body) = segment.strip_suffix('\n') {
            out.push_str(&sanitize_terminal_text(body, false));
            out.push('\n');
        } else {
            out.push_str(&sanitize_terminal_text(segment, false));
        }
    }
}

/// Renders a human-readable unified diff for `Δ`, handling Unix file modes and binary files.
pub fn render_unified_diff(diff: &WorkspaceDiff) -> String {
    let mut out = String::new();
    for change in &diff.changes {
        let rel = sanitize_terminal_text(&change.path().to_string_lossy(), true);
        match change {
            FileChange::Added {
                bytes: new_bytes,
                mode,
                ..
            } => {
                out.push_str(&format!("--- /dev/null\n+++ b/{rel}\n"));
                if let Some(m) = mode {
                    out.push_str(&format!("new file mode {}\n", format_unix_mode(*m)));
                }
                match std::str::from_utf8(new_bytes) {
                    Ok(text) => {
                        let d = TextDiff::from_lines("", text);
                        sanitize_unified_hunks(&d.unified_diff().to_string(), &mut out);
                    }
                    Err(_) => out.push_str("Binary file added\n"),
                }
            }
            FileChange::Deleted {
                bytes: old_bytes,
                mode,
                ..
            } => {
                out.push_str(&format!("--- a/{rel}\n+++ /dev/null\n"));
                if let Some(m) = mode {
                    out.push_str(&format!("deleted file mode {}\n", format_unix_mode(*m)));
                }
                match std::str::from_utf8(old_bytes) {
                    Ok(text) => {
                        let d = TextDiff::from_lines(text, "");
                        sanitize_unified_hunks(&d.unified_diff().to_string(), &mut out);
                    }
                    Err(_) => out.push_str("Binary file deleted\n"),
                }
            }
            FileChange::Modified {
                old_bytes,
                new_bytes,
                old_mode,
                new_mode,
                ..
            } => {
                out.push_str(&format!("--- a/{rel}\n+++ b/{rel}\n"));
                if old_mode != new_mode {
                    if let Some(m) = old_mode {
                        out.push_str(&format!("old mode {}\n", format_unix_mode(*m)));
                    }
                    if let Some(m) = new_mode {
                        out.push_str(&format!("new mode {}\n", format_unix_mode(*m)));
                    }
                }
                if old_bytes != new_bytes {
                    match (std::str::from_utf8(old_bytes), std::str::from_utf8(new_bytes)) {
                        (Ok(a), Ok(b)) => {
                            let d = TextDiff::from_lines(a, b);
                            sanitize_unified_hunks(&d.unified_diff().to_string(), &mut out);
                        }
                        _ => out.push_str("Binary files differ\n"),
                    }
                }
            }
        }
    }
    out
}

enum PrevState {
    Absent,
    Existed {
        bytes: Vec<u8>,
        perms: Option<fs::Permissions>,
    },
}

enum RollbackOp {
    DirCreated(PathBuf),
    File { rel: PathBuf, prev: PrevState },
}

type FaultHook<'a> = Option<&'a dyn Fn(usize, &Path) -> Result<()>>;

/// Applies `Δ` atomically to `target`, aborting if `target`'s Merkle hash changed concurrently.
pub fn apply_diff_atomic(
    target: &Path,
    diff: &WorkspaceDiff,
    expected_base_hash: &str,
    current_hash_fn: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    apply_diff_atomic_checked(target, diff, expected_base_hash, false, &[], current_hash_fn)
}

/// Applies `Δ` transactionally to `target` with explicit law/protect policy and all-or-nothing rollback.
pub fn apply_diff_atomic_checked(
    target: &Path,
    diff: &WorkspaceDiff,
    expected_base_hash: &str,
    allow_law_files: bool,
    protect: &[PathBuf],
    current_hash_fn: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    apply_diff_atomic_inner(
        target,
        diff,
        expected_base_hash,
        allow_law_files,
        protect,
        current_hash_fn,
        None,
    )
}

#[cfg(unix)]
fn prune_empty_parents_at(root_fd: std::os::fd::BorrowedFd<'_>, rel: &Path) -> Result<()> {
    let mut cur_rel = rel.parent();
    while let Some(dir_rel) = cur_rel {
        if dir_rel.as_os_str().is_empty() {
            break;
        }
        let (parent_fd, leaf) = match dirfd::open_existing_parents(root_fd, dir_rel) {
            Ok(res) => res,
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) if dirfd::is_symlink_loop_err(&e) => {
                bail!("refusing to prune symlink directory {}", dir_rel.display());
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("inspecting parent dir {}", dir_rel.display()));
            }
        };
        match dirfd::open_dir_component(parent_fd.as_fd(), &leaf) {
            Ok(_dir_fd) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) if dirfd::is_symlink_loop_err(&e) => {
                bail!("refusing to prune symlink directory {}", dir_rel.display());
            }
            Err(e) if e.kind() == ErrorKind::NotADirectory => break,
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("inspecting parent dir {}", dir_rel.display()));
            }
        }
        match dirfd::rmdir_at(parent_fd.as_fd(), &leaf) {
            Ok(()) => cur_rel = dir_rel.parent(),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists | ErrorKind::NotFound
                ) =>
            {
                break;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("pruning empty dir {}", dir_rel.display()));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn rollback_dir_created_at(root_fd: std::os::fd::BorrowedFd<'_>, rel: &Path) -> Result<()> {
    let (parent, leaf) = match dirfd::open_existing_parents(root_fd, rel) {
        Ok(res) => res,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("opening parent of created dir {}", rel.display()));
        }
    };
    match dirfd::inspect_entry_at(parent.as_fd(), &leaf)
        .with_context(|| format!("inspecting created dir {}", rel.display()))?
    {
        dirfd::EntryAt::NotFound => Ok(()),
        dirfd::EntryAt::Dir => match dirfd::rmdir_at(parent.as_fd(), &leaf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing created dir {}", rel.display())),
        },
        _ => bail!(
            "refusing to remove non-directory during rollback at {}",
            rel.display()
        ),
    }
}

#[cfg(unix)]
fn rollback_absent_file_at(root_fd: std::os::fd::BorrowedFd<'_>, rel: &Path) -> Result<()> {
    let (parent, leaf) = match dirfd::open_existing_parents(root_fd, rel) {
        Ok(res) => res,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("opening parent of added file {}", rel.display()));
        }
    };
    match dirfd::inspect_entry_at(parent.as_fd(), &leaf)
        .with_context(|| format!("inspecting added file {} during rollback", rel.display()))?
    {
        dirfd::EntryAt::NotFound => Ok(()),
        dirfd::EntryAt::Regular { .. } => match dirfd::unlink_file_at(parent.as_fd(), &leaf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("removing added file {}", rel.display())),
        },
        _ => bail!(
            "refusing to remove non-regular file during rollback at {}",
            rel.display()
        ),
    }
}

#[cfg(unix)]
fn rollback_existed_file_at(
    root_fd: std::os::fd::BorrowedFd<'_>,
    rel: &Path,
    bytes: &[u8],
    perms: Option<fs::Permissions>,
) -> Result<()> {
    let (parent, leaf) = dirfd::open_or_create_parents(root_fd, rel, None)
        .with_context(|| format!("recreating parents for {}", rel.display()))?;
    match dirfd::inspect_entry_at(parent.as_fd(), &leaf)
        .with_context(|| format!("inspecting rollback destination {}", rel.display()))?
    {
        dirfd::EntryAt::NotFound | dirfd::EntryAt::Regular { .. } => {}
        _ => bail!(
            "refusing to restore over non-regular entry at {}",
            rel.display()
        ),
    }
    dirfd::write_file_atomic_at(parent.as_fd(), &leaf, bytes, perms)
        .with_context(|| format!("restoring {}", rel.display()))
}

#[cfg(unix)]
fn rollback_operations_at(
    root_fd: std::os::fd::BorrowedFd<'_>,
    rollback_log: Vec<RollbackOp>,
) -> Vec<String> {
    let mut errors = Vec::new();
    for op in rollback_log.into_iter().rev() {
        let res = match op {
            RollbackOp::DirCreated(rel) => validate_strict_relative_path(&rel)
                .map(|_| ())
                .and_then(|()| rollback_dir_created_at(root_fd, &rel)),
            RollbackOp::File { rel, prev } => validate_strict_relative_path(&rel)
                .map(|_| ())
                .and_then(|()| match prev {
                    PrevState::Absent => rollback_absent_file_at(root_fd, &rel),
                    PrevState::Existed { bytes, perms } => {
                        rollback_existed_file_at(root_fd, &rel, &bytes, perms)
                    }
                }),
        };
        if let Err(e) = res {
            errors.push(format!("{e:#}"));
        }
    }
    errors
}

fn sorted_deleted_paths(diff: &WorkspaceDiff) -> Vec<&Path> {
    let mut deleted: Vec<&Path> = diff
        .changes
        .iter()
        .filter_map(|c| match c {
            FileChange::Deleted { path, .. } => Some(path.as_path()),
            FileChange::Added { .. } | FileChange::Modified { .. } => None,
        })
        .collect();
    deleted.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    deleted
}

fn resolve_write_target_perms(
    is_modified: bool,
    explicit_mode: Option<u32>,
    prev: &PrevState,
) -> Option<fs::Permissions> {
    let fallback_perms = if is_modified {
        match prev {
            PrevState::Existed { perms, .. } => perms.clone(),
            PrevState::Absent => None,
        }
    } else {
        None
    };
    explicit_mode
        .and_then(mode_to_permissions)
        .or(fallback_perms)
        .or_else(default_regular_permissions)
}

#[cfg(unix)]
fn apply_delete_phase_at(
    root_fd: std::os::fd::BorrowedFd<'_>,
    diff: &WorkspaceDiff,
    rollback_log: &mut Vec<RollbackOp>,
    fail_hook: FaultHook<'_>,
    op_idx: &mut usize,
) -> Result<()> {
    for rel in sorted_deleted_paths(diff) {
        let (parent, leaf) = dirfd::open_existing_parents(root_fd, rel)
            .with_context(|| format!("opening parent for pre-delete {}", rel.display()))?;
        let entry = dirfd::inspect_entry_at(parent.as_fd(), &leaf)
            .with_context(|| format!("reading pre-delete state for {}", rel.display()))?;
        let (meta, prev_bytes) = match entry {
            dirfd::EntryAt::Regular { meta, bytes } => (meta, bytes),
            _ => bail!("refusing non-regular file at \"{}\"", rel.display()),
        };
        let prev = PrevState::Existed {
            bytes: prev_bytes,
            perms: masked_regular_permissions(&meta),
        };

        if let Some(hook) = fail_hook {
            hook(*op_idx, rel)?;
        }
        *op_idx += 1;

        dirfd::unlink_file_at(parent.as_fd(), &leaf)
            .with_context(|| format!("removing deleted file {}", rel.display()))?;
        rollback_log.push(RollbackOp::File {
            rel: rel.to_path_buf(),
            prev,
        });
        prune_empty_parents_at(root_fd, rel)?;
    }
    Ok(())
}

#[cfg(unix)]
fn prepare_write_target_at(
    parent: std::os::fd::BorrowedFd<'_>,
    leaf: &std::ffi::CStr,
    rel: &Path,
) -> Result<PrevState> {
    match dirfd::inspect_entry_at(parent, leaf)
        .with_context(|| format!("inspecting destination {}", rel.display()))?
    {
        dirfd::EntryAt::NotFound => Ok(PrevState::Absent),
        dirfd::EntryAt::Regular { meta, bytes } => Ok(PrevState::Existed {
            bytes,
            perms: masked_regular_permissions(&meta),
        }),
        dirfd::EntryAt::Dir | dirfd::EntryAt::Symlink(_) | dirfd::EntryAt::Special => {
            bail!(
                "refusing to overwrite non-regular entry at \"{}\"",
                rel.display()
            )
        }
    }
}

#[cfg(unix)]
fn apply_write_phase_at(
    root_fd: std::os::fd::BorrowedFd<'_>,
    diff: &WorkspaceDiff,
    rollback_log: &mut Vec<RollbackOp>,
    fail_hook: FaultHook<'_>,
    op_idx: &mut usize,
) -> Result<()> {
    for change in &diff.changes {
        let (rel, bytes, explicit_mode) = match change {
            FileChange::Added { path, bytes, mode } => (path.as_path(), bytes.as_slice(), *mode),
            FileChange::Modified {
                path,
                new_bytes,
                new_mode,
                ..
            } => (path.as_path(), new_bytes.as_slice(), *new_mode),
            FileChange::Deleted { .. } => continue,
        };
        let is_modified = matches!(change, FileChange::Modified { .. });

        let (parent, leaf) = dirfd::open_or_create_parents(root_fd, rel, Some(rollback_log))?;
        let prev = prepare_write_target_at(parent.as_fd(), &leaf, rel)?;
        let target_perms = resolve_write_target_perms(is_modified, explicit_mode, &prev);

        if let Some(hook) = fail_hook {
            hook(*op_idx, rel)?;
        }
        *op_idx += 1;

        dirfd::write_file_atomic_at(parent.as_fd(), &leaf, bytes, target_perms)
            .with_context(|| format!("writing {}", rel.display()))?;
        rollback_log.push(RollbackOp::File {
            rel: rel.to_path_buf(),
            prev,
        });
    }
    Ok(())
}

#[cfg(unix)]
fn apply_diff_phases_at(
    root_fd: std::os::fd::BorrowedFd<'_>,
    diff: &WorkspaceDiff,
    rollback_log: &mut Vec<RollbackOp>,
    fail_hook: FaultHook<'_>,
) -> Result<()> {
    let mut op_idx = 0usize;
    apply_delete_phase_at(root_fd, diff, rollback_log, fail_hook, &mut op_idx)?;
    apply_write_phase_at(root_fd, diff, rollback_log, fail_hook, &mut op_idx)?;
    Ok(())
}

#[cfg(not(unix))]
fn prune_empty_parents_strictly_within(target: &Path, rel: &Path) -> Result<()> {
    let mut cur_rel = rel.parent();
    while let Some(dir_rel) = cur_rel {
        if dir_rel.as_os_str().is_empty() {
            break;
        }
        ensure_no_symlink_in_path(target, dir_rel)?;
        let dir = target.join(dir_rel);
        match fs::symlink_metadata(&dir) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
                if fs::read_dir(&dir)
                    .with_context(|| format!("reading parent dir {}", dir.display()))?
                    .next()
                    .is_some()
                {
                    break;
                }
                match fs::remove_dir(&dir) {
                    Ok(()) => cur_rel = dir_rel.parent(),
                    Err(e) if e.kind() == ErrorKind::DirectoryNotEmpty => break,
                    Err(e) => {
                        return Err(e)
                            .with_context(|| format!("pruning empty dir {}", dir.display()));
                    }
                }
            }
            Ok(m) if m.file_type().is_symlink() => {
                bail!("refusing to prune symlink directory {}", dir.display());
            }
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting parent dir {}", dir.display()));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn rollback_dir_created(target: &Path, rel: &Path) -> Result<()> {
    ensure_no_symlink_in_path(target, rel)?;
    let dir = target.join(rel);
    match fs::symlink_metadata(&dir) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
            if let Err(e) = fs::remove_dir(&dir)
                && e.kind() != ErrorKind::NotFound
            {
                return Err(e).with_context(|| format!("removing created dir {}", dir.display()));
            }
            Ok(())
        }
        Ok(_) => bail!(
            "refusing to remove non-directory during rollback at {}",
            dir.display()
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting created dir {}", dir.display())),
    }
}

#[cfg(not(unix))]
fn rollback_absent_file(target: &Path, rel: &Path) -> Result<()> {
    ensure_no_symlink_in_path(target, rel)?;
    let dest = target.join(rel);
    match fs::symlink_metadata(&dest) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {
            if let Err(e) = fs::remove_file(&dest)
                && e.kind() != ErrorKind::NotFound
            {
                return Err(e).with_context(|| format!("removing added file {}", dest.display()));
            }
            Ok(())
        }
        Ok(_) => bail!(
            "refusing to remove non-regular file during rollback at {}",
            dest.display()
        ),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => {
            Err(e).with_context(|| format!("inspecting added file {} during rollback", dest.display()))
        }
    }
}

#[cfg(not(unix))]
fn rollback_existed_file(
    target: &Path,
    rel: &Path,
    bytes: &[u8],
    perms: Option<fs::Permissions>,
) -> Result<()> {
    ensure_no_symlink_in_path(target, rel)?;
    create_parents_safe(target, rel, None)
        .with_context(|| format!("recreating parents for {}", rel.display()))?;
    let dest = target.join(rel);
    match fs::symlink_metadata(&dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
        Ok(_) => bail!(
            "refusing to restore over non-regular entry at {}",
            dest.display()
        ),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("inspecting rollback destination {}", dest.display()));
        }
    }
    write_file_atomic(&dest, bytes, perms).with_context(|| format!("restoring {}", dest.display()))
}

#[cfg(not(unix))]
fn rollback_operations(target: &Path, rollback_log: Vec<RollbackOp>) -> Vec<String> {
    let mut errors = Vec::new();
    for op in rollback_log.into_iter().rev() {
        let res = match op {
            RollbackOp::DirCreated(rel) => validate_strict_relative_path(&rel)
                .map(|_| ())
                .and_then(|()| rollback_dir_created(target, &rel)),
            RollbackOp::File { rel, prev } => validate_strict_relative_path(&rel)
                .map(|_| ())
                .and_then(|()| match prev {
                    PrevState::Absent => rollback_absent_file(target, &rel),
                    PrevState::Existed { bytes, perms } => {
                        rollback_existed_file(target, &rel, &bytes, perms)
                    }
                }),
        };
        if let Err(e) = res {
            errors.push(format!("{e:#}"));
        }
    }
    errors
}

#[cfg(not(unix))]
fn apply_delete_phase(
    target: &Path,
    diff: &WorkspaceDiff,
    rollback_log: &mut Vec<RollbackOp>,
    fail_hook: FaultHook<'_>,
    op_idx: &mut usize,
) -> Result<()> {
    for rel in sorted_deleted_paths(diff) {
        ensure_no_symlink_in_path(target, rel)?;
        let dest = target.join(rel);
        let (meta, prev_bytes) = read_regular_file_strict(&dest)
            .with_context(|| format!("reading pre-delete state for {}", dest.display()))?;
        let prev = PrevState::Existed {
            bytes: prev_bytes,
            perms: masked_regular_permissions(&meta),
        };

        if let Some(hook) = fail_hook {
            hook(*op_idx, rel)?;
        }
        *op_idx += 1;

        fs::remove_file(&dest)
            .with_context(|| format!("removing deleted file {}", dest.display()))?;
        rollback_log.push(RollbackOp::File {
            rel: rel.to_path_buf(),
            prev,
        });
        prune_empty_parents_strictly_within(target, rel)?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn prepare_write_target(
    target: &Path,
    rel: &Path,
    rollback_log: &mut Vec<RollbackOp>,
) -> Result<PrevState> {
    ensure_no_symlink_in_path(target, rel)?;
    create_parents_safe(target, rel, Some(rollback_log))?;

    let dest = target.join(rel);
    match fs::symlink_metadata(&dest) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(PrevState::Absent),
        Ok(m) if m.is_file() => {
            let (fd_meta, prev_bytes) = read_regular_file_strict(&dest)
                .with_context(|| format!("reading pre-mutation state {}", dest.display()))?;
            Ok(PrevState::Existed {
                bytes: prev_bytes,
                perms: masked_regular_permissions(&fd_meta),
            })
        }
        Ok(_) => bail!(
            "refusing to overwrite non-regular entry at \"{}\"",
            dest.display()
        ),
        Err(e) => Err(e).with_context(|| format!("inspecting destination {}", dest.display())),
    }
}

#[cfg(not(unix))]
fn apply_write_phase(
    target: &Path,
    diff: &WorkspaceDiff,
    rollback_log: &mut Vec<RollbackOp>,
    fail_hook: FaultHook<'_>,
    op_idx: &mut usize,
) -> Result<()> {
    for change in &diff.changes {
        let (rel, bytes, explicit_mode) = match change {
            FileChange::Added { path, bytes, mode } => (path.as_path(), bytes.as_slice(), *mode),
            FileChange::Modified {
                path,
                new_bytes,
                new_mode,
                ..
            } => (path.as_path(), new_bytes.as_slice(), *new_mode),
            FileChange::Deleted { .. } => continue,
        };
        let is_modified = matches!(change, FileChange::Modified { .. });

        let prev = prepare_write_target(target, rel, rollback_log)?;
        let target_perms = resolve_write_target_perms(is_modified, explicit_mode, &prev);

        if let Some(hook) = fail_hook {
            hook(*op_idx, rel)?;
        }
        *op_idx += 1;

        let dest = target.join(rel);
        write_file_atomic(&dest, bytes, target_perms)?;
        rollback_log.push(RollbackOp::File {
            rel: rel.to_path_buf(),
            prev,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn apply_diff_phases(
    target: &Path,
    diff: &WorkspaceDiff,
    rollback_log: &mut Vec<RollbackOp>,
    fail_hook: FaultHook<'_>,
) -> Result<()> {
    let mut op_idx = 0usize;
    apply_delete_phase(target, diff, rollback_log, fail_hook, &mut op_idx)?;
    apply_write_phase(target, diff, rollback_log, fail_hook, &mut op_idx)?;
    Ok(())
}

fn apply_diff_atomic_inner(
    target: &Path,
    diff: &WorkspaceDiff,
    expected_base_hash: &str,
    allow_law_files: bool,
    protect: &[PathBuf],
    current_hash_fn: impl Fn(&Path) -> Result<String>,
    fail_hook: FaultHook<'_>,
) -> Result<()> {
    validate_diff(diff, allow_law_files, protect)?;

    let actual_hash = current_hash_fn(target)?;
    if actual_hash != expected_base_hash {
        bail!(
            "collapse aborted: workspace changed concurrently during relaxation (expected {expected_base_hash}, found {actual_hash})"
        );
    }

    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let root_fd = dirfd::open_root_dir(target)?;
        for change in &diff.changes {
            dirfd::ensure_no_symlink_in_path_at(root_fd.as_fd(), target, change.path())?;
        }

        let mut rollback_log = Vec::new();
        if let Err(apply_err) =
            apply_diff_phases_at(root_fd.as_fd(), diff, &mut rollback_log, fail_hook)
        {
            let rollback_errors = rollback_operations_at(root_fd.as_fd(), rollback_log);
            if rollback_errors.is_empty() {
                return Err(apply_err);
            }
            bail!(
                "apply failed: {apply_err:#}; rollback errors: {}",
                rollback_errors.join("; ")
            );
        }
    }

    #[cfg(not(unix))]
    {
        for change in &diff.changes {
            ensure_no_symlink_in_path(target, change.path())?;
        }

        let mut rollback_log = Vec::new();
        if let Err(apply_err) = apply_diff_phases(target, diff, &mut rollback_log, fail_hook) {
            let rollback_errors = rollback_operations(target, rollback_log);
            if rollback_errors.is_empty() {
                return Err(apply_err);
            }
            bail!(
                "apply failed: {apply_err:#}; rollback errors: {}",
                rollback_errors.join("; ")
            );
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::world::merkle_hash;
    use tempfile::TempDir;

    fn list_all_files(root: &Path) -> Result<BTreeSet<PathBuf>> {
        let mut set = BTreeSet::new();
        fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<PathBuf>) -> Result<()> {
            for entry in fs::read_dir(cur)? {
                let entry = entry?;
                let p = entry.path();
                let meta = fs::symlink_metadata(&p)?;
                if meta.is_dir() {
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

    #[test]
    fn test_encoded_bytes_serde_roundtrip_and_malformed_hex_rejection() {
        let diff = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("utf8.txt"),
                    bytes: b"hello world\n".to_vec(),
                    mode: Some(0o644),
                },
                FileChange::Modified {
                    path: PathBuf::from("prefixed.txt"),
                    old_bytes: b"hex:not-actually-hex".to_vec(),
                    new_bytes: b"hex:deadbeef".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o755),
                },
                FileChange::Deleted {
                    path: PathBuf::from("raw.bin"),
                    bytes: vec![0x00, 0xff, 0xfe, 0x80],
                    mode: None,
                },
            ],
            changed_lines: 3,
        };

        let json = serde_json::to_string(&diff).unwrap();
        assert!(json.contains(r#"{"utf8":"hello world\n"}"#));
        assert!(json.contains(r#"{"utf8":"hex:deadbeef"}"#));
        assert!(json.contains(r#"{"hex":"00fffe80"}"#));

        let roundtrip: WorkspaceDiff = serde_json::from_str(&json).unwrap();
        assert_eq!(roundtrip, diff);

        let bad_chars = r#"{"changes":[{"Added":{"path":"a.bin","bytes":{"hex":"zz"},"mode":null}}],"changed_lines":1}"#;
        assert!(serde_json::from_str::<WorkspaceDiff>(bad_chars).is_err());

        let odd_len = r#"{"changes":[{"Added":{"path":"a.bin","bytes":{"hex":"abc"},"mode":null}}],"changed_lines":1}"#;
        assert!(serde_json::from_str::<WorkspaceDiff>(odd_len).is_err());
    }

    #[test]
    fn test_workspace_diff_invert_is_exact_involution() {
        let diff = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("a.sh"),
                    bytes: b"#!/bin/sh\n".to_vec(),
                    mode: Some(0o755),
                },
                FileChange::Modified {
                    path: PathBuf::from("m.txt"),
                    old_bytes: b"old\n".to_vec(),
                    new_bytes: b"new\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o755),
                },
                FileChange::Deleted {
                    path: PathBuf::from("d.bin"),
                    bytes: vec![0xff, 0x00],
                    mode: Some(0o600),
                },
            ],
            changed_lines: 4,
        };

        let inv = diff.invert();
        assert_eq!(inv.changed_lines, 4);
        assert_eq!(
            inv.changes,
            vec![
                FileChange::Deleted {
                    path: PathBuf::from("a.sh"),
                    bytes: b"#!/bin/sh\n".to_vec(),
                    mode: Some(0o755),
                },
                FileChange::Modified {
                    path: PathBuf::from("m.txt"),
                    old_bytes: b"new\n".to_vec(),
                    new_bytes: b"old\n".to_vec(),
                    old_mode: Some(0o755),
                    new_mode: Some(0o644),
                },
                FileChange::Added {
                    path: PathBuf::from("d.bin"),
                    bytes: vec![0xff, 0x00],
                    mode: Some(0o600),
                },
            ]
        );
        assert_eq!(inv.invert(), diff);
    }

    #[test]
    fn test_validate_diff_and_patch_path_reject_traversal_special_bits_duplicates_and_law() {
        let protect = vec![PathBuf::from("tests")];

        let bad_paths = [
            "",
            "/abs",
            "a/",
            "a//b",
            ".",
            "./x",
            "a/./b",
            "..",
            "../x",
            "a/../b",
            "a\\b",
            "a\0b",
            ".git/hooks/pre-commit",
            ".rusteron/HEAD",
            "sub/.git/config",
            "sub/.rusteron/obj",
        ];

        for raw in bad_paths {
            assert!(
                validate_patch_path(raw).is_err(),
                "validate_patch_path must reject {raw:?}"
            );
            let d = WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from(raw),
                    bytes: b"x".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            };
            assert!(
                validate_diff(&d, true, &protect).is_err(),
                "validate_diff must reject {raw:?} even when allow_law_files=true"
            );
        }

        // Duplicate paths rejected even with allow_law_files=true
        let dup = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("dup.txt"),
                    bytes: b"a".to_vec(),
                    mode: None,
                },
                FileChange::Deleted {
                    path: PathBuf::from("dup.txt"),
                    bytes: b"b".to_vec(),
                    mode: None,
                },
            ],
            changed_lines: 2,
        };
        assert!(validate_diff(&dup, true, &[]).is_err());

        // Special permission bits rejected across Added / Deleted / Modified (both old_mode and new_mode)
        for bad_mode in [0o4755, 0o2755, 0o1755] {
            let d_add = WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from("ok.txt"),
                    bytes: b"x".to_vec(),
                    mode: Some(bad_mode),
                }],
                changed_lines: 1,
            };
            assert!(validate_diff(&d_add, true, &[]).is_err());

            let d_mod_new = WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from("ok.txt"),
                    old_bytes: b"x".to_vec(),
                    new_bytes: b"y".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(bad_mode),
                }],
                changed_lines: 1,
            };
            assert!(validate_diff(&d_mod_new, true, &[]).is_err());

            let d_mod_old = WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from("ok.txt"),
                    old_bytes: b"x".to_vec(),
                    new_bytes: b"y".to_vec(),
                    old_mode: Some(bad_mode),
                    new_mode: Some(0o644),
                }],
                changed_lines: 1,
            };
            assert!(validate_diff(&d_mod_old, true, &[]).is_err());

            let d_del = WorkspaceDiff {
                changes: vec![FileChange::Deleted {
                    path: PathBuf::from("ok.txt"),
                    bytes: b"x".to_vec(),
                    mode: Some(bad_mode),
                }],
                changed_lines: 1,
            };
            assert!(validate_diff(&d_del, true, &[]).is_err());
        }

        // Law and protected paths: rejected when allow_law_files=false, allowed when true
        for law_path in [
            "rusteron.toml",
            ".gitignore",
            "sub/.gitignore",
            "tests/a.rs",
        ] {
            assert!(
                validate_patch_path(law_path).is_err() || law_path == "tests/a.rs",
                "validate_patch_path check for {law_path}"
            );
            let d = WorkspaceDiff {
                changes: vec![FileChange::Modified {
                    path: PathBuf::from(law_path),
                    old_bytes: b"a\n".to_vec(),
                    new_bytes: b"b\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                }],
                changed_lines: 2,
            };
            assert!(
                validate_diff(&d, false, &protect).is_err(),
                "allow_law_files=false must reject {law_path}"
            );
            assert!(
                validate_diff(&d, true, &protect).is_ok(),
                "allow_law_files=true must allow {law_path}"
            );
        }

        // Nested rusteron.toml is still rejected by validate_patch_path
        assert!(validate_patch_path("sub/rusteron.toml").is_err());

        // Non-law path is allowed when allow_law_files=false
        let ok = WorkspaceDiff {
            changes: vec![FileChange::Added {
                path: PathBuf::from("src/lib.rs"),
                bytes: b"pub fn ok() {}\n".to_vec(),
                mode: Some(0o644),
            }],
            changed_lines: 1,
        };
        assert!(validate_diff(&ok, false, &protect).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_validate_diff_rejects_non_utf8_path() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = PathBuf::from(OsStr::from_bytes(b"bad_\xff.txt"));
        let diff = WorkspaceDiff {
            changes: vec![FileChange::Added {
                path: bad,
                bytes: b"x".to_vec(),
                mode: Some(0o644),
            }],
            changed_lines: 1,
        };
        assert!(validate_diff(&diff, true, &[]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_compute_diff_modes_symlinks_fifos_gitignore_and_swaps() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::Command;

        // 1. Mode-only chmod +x detected as Modified with changed_lines == 0 & clean render
        let b1 = TempDir::new().unwrap();
        let c1 = TempDir::new().unwrap();
        fs::write(b1.path().join("rusteron.toml"), "[field]\n").unwrap();
        fs::write(c1.path().join("rusteron.toml"), "[field]\n").unwrap();
        fs::set_permissions(b1.path().join("rusteron.toml"), fs::Permissions::from_mode(0o644))
            .unwrap();
        fs::set_permissions(c1.path().join("rusteron.toml"), fs::Permissions::from_mode(0o755))
            .unwrap();

        let d1 = compute_diff(b1.path(), c1.path(), list_all_files).unwrap();
        assert_eq!(d1.changed_lines, 0);
        assert_eq!(
            d1.changes,
            vec![FileChange::Modified {
                path: PathBuf::from("rusteron.toml"),
                old_bytes: b"[field]\n".to_vec(),
                new_bytes: b"[field]\n".to_vec(),
                old_mode: Some(0o644),
                new_mode: Some(0o755),
            }]
        );
        let rendered = render_unified_diff(&d1);
        assert!(rendered.contains("old mode 100644"));
        assert!(rendered.contains("new mode 100755"));
        assert!(!rendered.contains("Binary files differ"));

        // Mode-only binary file change also has changed_lines == 0 and omits "Binary files differ"
        let b_bin = TempDir::new().unwrap();
        let c_bin = TempDir::new().unwrap();
        fs::write(b_bin.path().join("b.bin"), [0xff, 0x00, 0xfe]).unwrap();
        fs::write(c_bin.path().join("b.bin"), [0xff, 0x00, 0xfe]).unwrap();
        fs::set_permissions(b_bin.path().join("b.bin"), fs::Permissions::from_mode(0o644))
            .unwrap();
        fs::set_permissions(c_bin.path().join("b.bin"), fs::Permissions::from_mode(0o755))
            .unwrap();
        let d_bin = compute_diff(b_bin.path(), c_bin.path(), list_all_files).unwrap();
        assert_eq!(d_bin.changed_lines, 0);
        assert!(!render_unified_diff(&d_bin).contains("Binary files differ"));

        // Mode headers on Added and Deleted
        let b_mode = TempDir::new().unwrap();
        let c_mode = TempDir::new().unwrap();
        fs::write(b_mode.path().join("gone.sh"), "echo bye\n").unwrap();
        fs::set_permissions(b_mode.path().join("gone.sh"), fs::Permissions::from_mode(0o755))
            .unwrap();
        fs::write(c_mode.path().join("new.sh"), "echo hi\n").unwrap();
        fs::set_permissions(c_mode.path().join("new.sh"), fs::Permissions::from_mode(0o750))
            .unwrap();
        let d_mode = compute_diff(b_mode.path(), c_mode.path(), list_all_files).unwrap();
        let r_mode = render_unified_diff(&d_mode);
        assert!(r_mode.contains("deleted file mode 100755"));
        assert!(r_mode.contains("new file mode 100750"));

        // 2. Unchanged identical symlink is skipped; added/modified/deleted symlink rejected
        let b_sym = TempDir::new().unwrap();
        let c_sym = TempDir::new().unwrap();
        symlink("target_a", b_sym.path().join("same_link")).unwrap();
        symlink("target_a", c_sym.path().join("same_link")).unwrap();
        let d_sym_same = compute_diff(b_sym.path(), c_sym.path(), list_all_files).unwrap();
        assert!(d_sym_same.is_empty());

        // Modified symlink target
        fs::remove_file(c_sym.path().join("same_link")).unwrap();
        symlink("target_b", c_sym.path().join("same_link")).unwrap();
        assert!(compute_diff(b_sym.path(), c_sym.path(), list_all_files).is_err());

        // Symlink replaced with regular file (or vice versa)
        fs::remove_file(c_sym.path().join("same_link")).unwrap();
        fs::write(c_sym.path().join("same_link"), "now regular\n").unwrap();
        assert!(compute_diff(b_sym.path(), c_sym.path(), list_all_files).is_err());

        // Added symlink
        let b_add_sym = TempDir::new().unwrap();
        let c_add_sym = TempDir::new().unwrap();
        symlink("/etc/passwd", c_add_sym.path().join("leak")).unwrap();
        assert!(compute_diff(b_add_sym.path(), c_add_sym.path(), list_all_files).is_err());

        // Deleted symlink
        let b_del_sym = TempDir::new().unwrap();
        let c_del_sym = TempDir::new().unwrap();
        symlink("old_target", b_del_sym.path().join("old_link")).unwrap();
        assert!(compute_diff(b_del_sym.path(), c_del_sym.path(), list_all_files).is_err());

        // Symlinked ancestor directory in candidate rejected even when file in base was deleted
        let b_anc_sym = TempDir::new().unwrap();
        let c_anc_sym = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        fs::create_dir_all(b_anc_sym.path().join("sub")).unwrap();
        fs::write(b_anc_sym.path().join("sub/file.txt"), "hi\n").unwrap();
        symlink(outside.path(), c_anc_sym.path().join("sub")).unwrap();
        assert!(
            compute_diff(b_anc_sym.path(), c_anc_sym.path(), |root| {
                if root == b_anc_sym.path() {
                    Ok(BTreeSet::from([PathBuf::from("sub/file.txt")]))
                } else {
                    Ok(BTreeSet::new())
                }
            })
            .is_err()
        );

        // 3. FIFO fails closed without hanging (added, modified, and candidate-side deleted replacement)
        let b_fifo = TempDir::new().unwrap();
        let c_fifo = TempDir::new().unwrap();
        let st = Command::new("mkfifo")
            .arg(c_fifo.path().join("pipe"))
            .status()
            .unwrap();
        assert!(st.success());
        assert!(compute_diff(b_fifo.path(), c_fifo.path(), list_all_files).is_err());

        let b_fifo_del = TempDir::new().unwrap();
        let c_fifo_del = TempDir::new().unwrap();
        fs::write(b_fifo_del.path().join("pipe"), "regular\n").unwrap();
        let st_del = Command::new("mkfifo")
            .arg(c_fifo_del.path().join("pipe"))
            .status()
            .unwrap();
        assert!(st_del.success());
        assert!(
            compute_diff(b_fifo_del.path(), c_fifo_del.path(), |root| {
                if root == b_fifo_del.path() {
                    Ok(BTreeSet::from([PathBuf::from("pipe")]))
                } else {
                    Ok(BTreeSet::new())
                }
            })
            .is_err()
        );

        // 4. Newly-gitignored kept regular file skipped
        let b_ign = TempDir::new().unwrap();
        let c_ign = TempDir::new().unwrap();
        fs::write(b_ign.path().join("keep.log"), "kept\n").unwrap();
        fs::write(c_ign.path().join("keep.log"), "kept\n").unwrap();
        let d_ign = compute_diff(b_ign.path(), c_ign.path(), |root| {
            if root == b_ign.path() {
                Ok(BTreeSet::from([PathBuf::from("keep.log")]))
            } else {
                Ok(BTreeSet::new())
            }
        })
        .unwrap();
        assert!(d_ign.is_empty());

        // 5. Bidirectional swaps: file -> dir/sub and dir/sub -> file
        let b_f2d = TempDir::new().unwrap();
        let c_f2d = TempDir::new().unwrap();
        fs::write(b_f2d.path().join("swap"), "was file\n").unwrap();
        fs::create_dir_all(c_f2d.path().join("swap")).unwrap();
        fs::write(c_f2d.path().join("swap/sub"), "now nested\n").unwrap();
        let d_f2d = compute_diff(b_f2d.path(), c_f2d.path(), list_all_files).unwrap();
        assert_eq!(d_f2d.changes.len(), 2);
        assert!(matches!(d_f2d.changes[0], FileChange::Deleted { .. }));
        assert!(matches!(d_f2d.changes[1], FileChange::Added { .. }));

        let d_d2f = compute_diff(c_f2d.path(), b_f2d.path(), list_all_files).unwrap();
        assert_eq!(d_d2f.changes.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_diff_atomic_bidirectional_swaps_and_revert_restore_merkle_and_modes() {
        use std::os::unix::fs::PermissionsExt;

        // file (0o755) -> dir/sub (0o640) -> revert back to file (0o755)
        let ws = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();
        fs::write(ws.path().join("swap"), b"#!/bin/sh\necho 1\n").unwrap();
        fs::set_permissions(ws.path().join("swap"), fs::Permissions::from_mode(0o755)).unwrap();

        fs::create_dir_all(cand.path().join("swap/inner")).unwrap();
        fs::write(cand.path().join("swap/inner/sub.txt"), b"nested\n").unwrap();
        fs::set_permissions(
            cand.path().join("swap/inner/sub.txt"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();

        let h_before = merkle_hash(ws.path()).unwrap();
        let h_cand = merkle_hash(cand.path()).unwrap();
        let diff = compute_diff(ws.path(), cand.path(), list_all_files).unwrap();

        apply_diff_atomic_checked(ws.path(), &diff, &h_before, false, &[], merkle_hash).unwrap();
        assert_eq!(merkle_hash(ws.path()).unwrap(), h_cand);

        let inv = diff.invert();
        apply_diff_atomic_checked(ws.path(), &inv, &h_cand, false, &[], merkle_hash).unwrap();
        assert_eq!(merkle_hash(ws.path()).unwrap(), h_before);
        let restored_mode = fs::symlink_metadata(ws.path().join("swap"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(restored_mode, 0o755);

        // dir/sub -> file -> revert back to dir/sub
        apply_diff_atomic_checked(ws.path(), &diff, &h_before, false, &[], merkle_hash).unwrap();
        assert_eq!(merkle_hash(ws.path()).unwrap(), h_cand);
        apply_diff_atomic_checked(ws.path(), &inv, &h_cand, false, &[], merkle_hash).unwrap();
        assert_eq!(merkle_hash(ws.path()).unwrap(), h_before);
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_diff_and_patch_reject_symlinks_and_fifos() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        // Symlink rejected on Added, Modified, Deleted
        for variant in ["added", "modified", "deleted"] {
            let ws = TempDir::new().unwrap();
            let outside = TempDir::new().unwrap();
            fs::write(outside.path().join("ext.txt"), "secret\n").unwrap();
            symlink(outside.path().join("ext.txt"), ws.path().join("target.txt")).unwrap();

            let change = match variant {
                "added" => FileChange::Added {
                    path: PathBuf::from("target.txt"),
                    bytes: b"pwn\n".to_vec(),
                    mode: Some(0o644),
                },
                "modified" => FileChange::Modified {
                    path: PathBuf::from("target.txt"),
                    old_bytes: b"secret\n".to_vec(),
                    new_bytes: b"pwn\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                },
                _ => FileChange::Deleted {
                    path: PathBuf::from("target.txt"),
                    bytes: b"secret\n".to_vec(),
                    mode: Some(0o644),
                },
            };
            let diff = WorkspaceDiff {
                changes: vec![change],
                changed_lines: 1,
            };
            assert!(
                apply_diff_atomic_checked(ws.path(), &diff, "h", false, &[], |_| Ok("h".into()))
                    .is_err(),
                "symlink must be rejected for {variant}"
            );
            assert_eq!(
                fs::read_to_string(outside.path().join("ext.txt")).unwrap(),
                "secret\n"
            );
        }

        // Pre-existing FIFO rejected on destination in both apply_diff_atomic and apply_patch_to_dir
        let ws_fifo = TempDir::new().unwrap();
        let st = Command::new("mkfifo")
            .arg(ws_fifo.path().join("pipe"))
            .status()
            .unwrap();
        assert!(st.success());
        let diff_fifo = WorkspaceDiff {
            changes: vec![FileChange::Added {
                path: PathBuf::from("pipe"),
                bytes: b"data".to_vec(),
                mode: Some(0o644),
            }],
            changed_lines: 1,
        };
        assert!(
            apply_diff_atomic_checked(ws_fifo.path(), &diff_fifo, "h", false, &[], |_| {
                Ok("h".into())
            })
            .is_err()
        );

        let patch_fifo_write = PatchPayload {
            ops: vec![PatchOp::Write {
                path: "pipe".into(),
                content: "data".into(),
            }],
        };
        assert!(apply_patch_to_dir(ws_fifo.path(), &patch_fifo_write).is_err());

        let patch_fifo_del = PatchPayload {
            ops: vec![PatchOp::Delete {
                path: "pipe".into(),
            }],
        };
        assert!(apply_patch_to_dir(ws_fifo.path(), &patch_fifo_del).is_err());

        // apply_patch_to_dir also creates nested dirs and deletes regular files safely
        let ws_patch = TempDir::new().unwrap();
        fs::write(ws_patch.path().join("remove.txt"), "bye").unwrap();
        let patch_ok = PatchPayload {
            ops: vec![
                PatchOp::Write {
                    path: "nested/sub/ok.txt".into(),
                    content: "hello\n".into(),
                },
                PatchOp::Delete {
                    path: "remove.txt".into(),
                },
            ],
        };
        apply_patch_to_dir(ws_patch.path(), &patch_ok).unwrap();
        assert_eq!(
            fs::read_to_string(ws_patch.path().join("nested/sub/ok.txt")).unwrap(),
            "hello\n"
        );
        assert!(!ws_patch.path().join("remove.txt").exists());

        // apply_patch_to_dir rejects symlinked parent dir and directory write/delete targets
        let ws_dir_target = TempDir::new().unwrap();
        fs::create_dir_all(ws_dir_target.path().join("real_dir")).unwrap();
        assert!(
            apply_patch_to_dir(
                ws_dir_target.path(),
                &PatchPayload {
                    ops: vec![PatchOp::Write {
                        path: "real_dir".into(),
                        content: "x".into(),
                    }],
                },
            )
            .is_err()
        );
        assert!(
            apply_patch_to_dir(
                ws_dir_target.path(),
                &PatchPayload {
                    ops: vec![PatchOp::Delete {
                        path: "real_dir".into(),
                    }],
                },
            )
            .is_err()
        );
        let outside_dir = TempDir::new().unwrap();
        symlink(outside_dir.path(), ws_dir_target.path().join("sym_dir")).unwrap();
        assert!(
            apply_patch_to_dir(
                ws_dir_target.path(),
                &PatchPayload {
                    ops: vec![PatchOp::Write {
                        path: "sym_dir/escape.txt".into(),
                        content: "pwn".into(),
                    }],
                },
            )
            .is_err()
        );
        assert!(!outside_dir.path().join("escape.txt").exists());

        // apply_diff_atomic_checked enforces protect & allow_law_files and rejects conflicting post-state paths
        let ws_law = TempDir::new().unwrap();
        fs::create_dir_all(ws_law.path().join("tests")).unwrap();
        fs::write(ws_law.path().join("tests/a.rs"), "old\n").unwrap();
        let h_law = merkle_hash(ws_law.path()).unwrap();
        let protect = vec![PathBuf::from("tests")];
        let law_diff = WorkspaceDiff {
            changes: vec![FileChange::Modified {
                path: PathBuf::from("tests/a.rs"),
                old_bytes: b"old\n".to_vec(),
                new_bytes: b"new\n".to_vec(),
                old_mode: Some(0o644),
                new_mode: Some(0o644),
            }],
            changed_lines: 2,
        };
        assert!(
            apply_diff_atomic_checked(ws_law.path(), &law_diff, &h_law, false, &protect, merkle_hash)
                .is_err()
        );
        assert_eq!(fs::read_to_string(ws_law.path().join("tests/a.rs")).unwrap(), "old\n");
        apply_diff_atomic_checked(ws_law.path(), &law_diff, &h_law, true, &protect, merkle_hash)
            .unwrap();
        assert_eq!(fs::read_to_string(ws_law.path().join("tests/a.rs")).unwrap(), "new\n");

        let conflict_diff = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("clash"),
                    bytes: b"file".to_vec(),
                    mode: Some(0o644),
                },
                FileChange::Added {
                    path: PathBuf::from("clash/sub.txt"),
                    bytes: b"nested".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 2,
        };
        assert!(
            apply_diff_atomic_checked(ws_law.path(), &conflict_diff, "h", false, &[], |_| {
                Ok("h".into())
            })
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_apply_diff_mid_batch_failure_rolls_back_bytes_modes_created_dirs_and_deleted_parents() {
        use std::os::unix::fs::PermissionsExt;

        // Case 1: Deleted nested file (prunes old_dir/sub and old_dir), Modified file #1 (0o755),
        // Added file #2 in new_dir/deep/add.txt -> fault on op #2 restores everything!
        let ws = TempDir::new().unwrap();
        fs::create_dir_all(ws.path().join("old_dir/sub")).unwrap();
        fs::write(ws.path().join("old_dir/sub/gone.txt"), "keep-me\n").unwrap();
        fs::set_permissions(
            ws.path().join("old_dir/sub/gone.txt"),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();

        fs::write(ws.path().join("f1.sh"), "orig-v1\n").unwrap();
        fs::set_permissions(ws.path().join("f1.sh"), fs::Permissions::from_mode(0o755)).unwrap();

        let hash_before = merkle_hash(ws.path()).unwrap();
        let diff = WorkspaceDiff {
            changes: vec![
                FileChange::Deleted {
                    path: PathBuf::from("old_dir/sub/gone.txt"),
                    bytes: b"keep-me\n".to_vec(),
                    mode: Some(0o640),
                },
                FileChange::Modified {
                    path: PathBuf::from("f1.sh"),
                    old_bytes: b"orig-v1\n".to_vec(),
                    new_bytes: b"mutated-v2\n".to_vec(),
                    old_mode: Some(0o755),
                    new_mode: Some(0o644),
                },
                FileChange::Added {
                    path: PathBuf::from("new_dir/deep/add.txt"),
                    bytes: b"new\n".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 4,
        };

        let hook = |idx: usize, _rel: &Path| -> Result<()> {
            if idx == 2 {
                bail!("simulated mid-batch I/O failure on 3rd op");
            }
            Ok(())
        };
        let err = apply_diff_atomic_inner(
            ws.path(),
            &diff,
            &hash_before,
            false,
            &[],
            merkle_hash,
            Some(&hook),
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated mid-batch"));

        assert_eq!(merkle_hash(ws.path()).unwrap(), hash_before);
        assert_eq!(fs::read_to_string(ws.path().join("f1.sh")).unwrap(), "orig-v1\n");
        assert_eq!(
            fs::symlink_metadata(ws.path().join("f1.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            fs::read_to_string(ws.path().join("old_dir/sub/gone.txt")).unwrap(),
            "keep-me\n"
        );
        assert_eq!(
            fs::symlink_metadata(ws.path().join("old_dir/sub/gone.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert!(!ws.path().join("new_dir").exists());

        // Case 1b: 2-file diff failing on 2nd op restores file #1 bytes & 0o755 mode and removes created dir
        let ws_2 = TempDir::new().unwrap();
        fs::write(ws_2.path().join("first.sh"), "v1\n").unwrap();
        fs::set_permissions(ws_2.path().join("first.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        let h_2 = merkle_hash(ws_2.path()).unwrap();
        let diff_2 = WorkspaceDiff {
            changes: vec![
                FileChange::Modified {
                    path: PathBuf::from("first.sh"),
                    old_bytes: b"v1\n".to_vec(),
                    new_bytes: b"v2\n".to_vec(),
                    old_mode: Some(0o755),
                    new_mode: Some(0o644),
                },
                FileChange::Added {
                    path: PathBuf::from("added_dir/second.txt"),
                    bytes: b"two\n".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 3,
        };
        let fail_2nd = |idx: usize, _rel: &Path| -> Result<()> {
            if idx == 1 {
                bail!("simulated write failure on 2nd op");
            }
            Ok(())
        };
        assert!(
            apply_diff_atomic_inner(
                ws_2.path(),
                &diff_2,
                &h_2,
                false,
                &[],
                merkle_hash,
                Some(&fail_2nd),
            )
            .is_err()
        );
        assert_eq!(merkle_hash(ws_2.path()).unwrap(), h_2);
        assert_eq!(fs::read_to_string(ws_2.path().join("first.sh")).unwrap(), "v1\n");
        assert_eq!(
            fs::symlink_metadata(ws_2.path().join("first.sh"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(!ws_2.path().join("added_dir").exists());

        // Case 2: Mid-swap rollback (dir/sub -> file AND file -> dir/sub failing on op #1)
        let ws_d2f = TempDir::new().unwrap();
        fs::create_dir_all(ws_d2f.path().join("swap/sub")).unwrap();
        fs::write(ws_d2f.path().join("swap/sub/item.txt"), "inside\n").unwrap();
        let h_d2f = merkle_hash(ws_d2f.path()).unwrap();
        let diff_d2f = WorkspaceDiff {
            changes: vec![
                FileChange::Deleted {
                    path: PathBuf::from("swap/sub/item.txt"),
                    bytes: b"inside\n".to_vec(),
                    mode: Some(0o644),
                },
                FileChange::Added {
                    path: PathBuf::from("swap"),
                    bytes: b"flat\n".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 2,
        };
        let fail_second = |idx: usize, _rel: &Path| -> Result<()> {
            if idx == 1 {
                bail!("fail on 2nd op");
            }
            Ok(())
        };
        assert!(
            apply_diff_atomic_inner(
                ws_d2f.path(),
                &diff_d2f,
                &h_d2f,
                false,
                &[],
                merkle_hash,
                Some(&fail_second),
            )
            .is_err()
        );
        assert_eq!(merkle_hash(ws_d2f.path()).unwrap(), h_d2f);

        let ws_f2d = TempDir::new().unwrap();
        fs::write(ws_f2d.path().join("swap"), "flat\n").unwrap();
        fs::set_permissions(ws_f2d.path().join("swap"), fs::Permissions::from_mode(0o755))
            .unwrap();
        let h_f2d = merkle_hash(ws_f2d.path()).unwrap();
        let diff_f2d = WorkspaceDiff {
            changes: vec![
                FileChange::Deleted {
                    path: PathBuf::from("swap"),
                    bytes: b"flat\n".to_vec(),
                    mode: Some(0o755),
                },
                FileChange::Added {
                    path: PathBuf::from("swap/sub/item.txt"),
                    bytes: b"inside\n".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 2,
        };
        assert!(
            apply_diff_atomic_inner(
                ws_f2d.path(),
                &diff_f2d,
                &h_f2d,
                false,
                &[],
                merkle_hash,
                Some(&fail_second),
            )
            .is_err()
        );
        assert_eq!(merkle_hash(ws_f2d.path()).unwrap(), h_f2d);
    }

    #[test]
    fn test_validate_diff_and_patch_path_case_insensitive_and_prefix_hardening() {
        let protect = vec![PathBuf::from("tests"), PathBuf::from("spec/unit")];

        // Internal git/rusteron paths rejected case-insensitively even with allow_law_files=true
        for raw in [
            ".GIT/hooks/pre-commit",
            ".Rusteron/HEAD",
            "sub/.Git/config",
            "sub/.RUSTERON/obj",
        ] {
            assert!(
                validate_patch_path(raw).is_err(),
                "validate_patch_path must reject internal path {raw:?}"
            );
            let d = WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from(raw),
                    bytes: b"x".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            };
            assert!(
                validate_diff(&d, true, &protect).is_err(),
                "validate_diff must reject internal path {raw:?} even when allow_law_files=true"
            );
        }

        // validate_patch_path rejects rusteron.toml (including prefixes) and .gitignore case-insensitively
        for raw in [
            "rusteron.toml",
            "Rusteron.toml",
            "rusteron.toml/sub",
            "Rusteron.toml/sub",
            "sub/Rusteron.toml",
            ".GitIgnore",
            "sub/.GITIGNORE",
        ] {
            assert!(
                validate_patch_path(raw).is_err(),
                "validate_patch_path must reject protected path {raw:?}"
            );
        }

        // validate_diff rejects law/gitignore/protected paths case-insensitively when allow_law_files=false
        for raw in [
            "rusteron.toml/sub",
            "Rusteron.toml",
            "Rusteron.toml/sub",
            ".GitIgnore",
            "sub/.GITIGNORE",
            "Tests/a.rs",
            "Spec/Unit/case.rs",
        ] {
            let d = WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from(raw),
                    bytes: b"x\n".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            };
            assert!(
                validate_diff(&d, false, &protect).is_err(),
                "validate_diff(allow_law_files=false) must reject {raw:?}"
            );
            assert!(
                validate_diff(&d, true, &protect).is_ok(),
                "validate_diff(allow_law_files=true) must allow {raw:?}"
            );
        }

        // Sibling prefixes that merely share characters (or shorter prefixes) remain allowed
        for allowed in ["tests_other/a.rs", "spec/other.rs", "rusteron.toml.bak"] {
            let d = WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from(allowed),
                    bytes: b"ok\n".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            };
            assert!(
                validate_diff(&d, false, &protect).is_ok(),
                "validate_diff should allow non-protected sibling {allowed:?}"
            );
        }

        // Case-colliding duplicates rejected even when allow_law_files=true
        let case_dup = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("src/a.rs"),
                    bytes: b"one\n".to_vec(),
                    mode: Some(0o644),
                },
                FileChange::Modified {
                    path: PathBuf::from("src/A.rs"),
                    old_bytes: b"x\n".to_vec(),
                    new_bytes: b"two\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                },
            ],
            changed_lines: 2,
        };
        assert!(validate_diff(&case_dup, false, &[]).is_err());
        assert!(validate_diff(&case_dup, true, &[]).is_err());

        // Case-colliding post-state ancestor collisions rejected in validate_diff and apply_diff_atomic_checked
        let case_anc = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("Foo"),
                    bytes: b"file\n".to_vec(),
                    mode: Some(0o644),
                },
                FileChange::Added {
                    path: PathBuf::from("foo/bar"),
                    bytes: b"nested\n".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 2,
        };
        assert!(validate_diff(&case_anc, false, &[]).is_err());
        assert!(validate_diff(&case_anc, true, &[]).is_err());
        let ws = TempDir::new().unwrap();
        assert!(
            apply_diff_atomic_checked(ws.path(), &case_anc, "h", false, &[], |_| Ok("h".into()))
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_sticky_special_bits_stripped_on_modified_none_patch_write_and_rollback() {
        use std::os::unix::fs::PermissionsExt;

        // 1. Modified { new_mode: None } replacing an existing sticky-bit (0o1644) file strips 0o7000
        let ws = TempDir::new().unwrap();
        let target_file = ws.path().join("sticky.txt");
        fs::write(&target_file, b"old\n").unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o1644)).unwrap();
        let pre_mode = fs::symlink_metadata(&target_file).unwrap().permissions().mode();
        assert_eq!(pre_mode & 0o7000, 0o1000);

        let diff = WorkspaceDiff {
            changes: vec![FileChange::Modified {
                path: PathBuf::from("sticky.txt"),
                old_bytes: b"old\n".to_vec(),
                new_bytes: b"new\n".to_vec(),
                old_mode: Some(0o644),
                new_mode: None,
            }],
            changed_lines: 2,
        };
        apply_diff_atomic_checked(ws.path(), &diff, "h", false, &[], |_| Ok("h".into())).unwrap();
        assert_eq!(fs::read_to_string(&target_file).unwrap(), "new\n");
        let post_mode = fs::symlink_metadata(&target_file).unwrap().permissions().mode();
        assert_eq!(post_mode & 0o7000, 0);
        assert_eq!(post_mode & 0o777, 0o644);

        // 2. apply_patch_to_dir replacing an existing sticky-bit (0o1644) file strips 0o7000
        let ws_patch = TempDir::new().unwrap();
        let patch_file = ws_patch.path().join("sticky_patch.txt");
        fs::write(&patch_file, b"before\n").unwrap();
        fs::set_permissions(&patch_file, fs::Permissions::from_mode(0o1644)).unwrap();
        apply_patch_to_dir(
            ws_patch.path(),
            &PatchPayload {
                ops: vec![PatchOp::Write {
                    path: "sticky_patch.txt".into(),
                    content: "after\n".into(),
                }],
            },
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&patch_file).unwrap(), "after\n");
        let patch_mode = fs::symlink_metadata(&patch_file).unwrap().permissions().mode();
        assert_eq!(patch_mode & 0o7000, 0);
        assert_eq!(patch_mode & 0o777, 0o644);

        // 3. Mid-batch rollback of a sticky-bit (0o1644) file never re-arms 0o7000 special bits
        let ws_rb = TempDir::new().unwrap();
        let rb_file = ws_rb.path().join("rb.txt");
        fs::write(&rb_file, b"orig\n").unwrap();
        fs::set_permissions(&rb_file, fs::Permissions::from_mode(0o1644)).unwrap();
        let rb_diff = WorkspaceDiff {
            changes: vec![
                FileChange::Modified {
                    path: PathBuf::from("rb.txt"),
                    old_bytes: b"orig\n".to_vec(),
                    new_bytes: b"mut\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o600),
                },
                FileChange::Added {
                    path: PathBuf::from("second.txt"),
                    bytes: b"two\n".to_vec(),
                    mode: Some(0o644),
                },
            ],
            changed_lines: 3,
        };
        let fail_2nd = |idx: usize, _rel: &Path| -> Result<()> {
            if idx == 1 {
                bail!("fault on 2nd op");
            }
            Ok(())
        };
        assert!(
            apply_diff_atomic_inner(
                ws_rb.path(),
                &rb_diff,
                "h",
                false,
                &[],
                |_| Ok("h".into()),
                Some(&fail_2nd),
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&rb_file).unwrap(), "orig\n");
        let rb_mode = fs::symlink_metadata(&rb_file).unwrap().permissions().mode();
        assert_eq!(rb_mode & 0o7000, 0);
        assert_eq!(rb_mode & 0o777, 0o644);
    }

    #[cfg(unix)]
    #[test]
    fn test_rollback_operations_and_prune_refuse_symlinks_non_regular_and_outside_paths() {
        use std::os::fd::AsFd;
        use std::os::unix::fs::symlink;

        let target = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();

        let outside_dir = outside.path().join("ext_dir");
        fs::create_dir(&outside_dir).unwrap();
        let outside_file = outside.path().join("ext_file.txt");
        fs::write(&outside_file, "keep\n").unwrap();

        let sym_dir_target = outside.path().join("real_dir");
        fs::create_dir(&sym_dir_target).unwrap();
        let sym_dir = target.path().join("sym_dir");
        symlink(&sym_dir_target, &sym_dir).unwrap();

        let sym_file = target.path().join("sym_file");
        symlink(&outside_file, &sym_file).unwrap();

        let non_reg_dir = target.path().join("became_dir");
        fs::create_dir(&non_reg_dir).unwrap();

        let removable_file = target.path().join("added.txt");
        fs::write(&removable_file, "tmp\n").unwrap();

        let ops = vec![
            RollbackOp::DirCreated(outside_dir.clone()),
            RollbackOp::DirCreated(PathBuf::from("../escape_dir")),
            RollbackOp::DirCreated(PathBuf::from("sym_dir")),
            RollbackOp::File {
                rel: outside_file.clone(),
                prev: PrevState::Absent,
            },
            RollbackOp::File {
                rel: PathBuf::from("sym_file"),
                prev: PrevState::Absent,
            },
            RollbackOp::File {
                rel: PathBuf::from("became_dir"),
                prev: PrevState::Absent,
            },
            RollbackOp::File {
                rel: PathBuf::from("already_gone.txt"),
                prev: PrevState::Absent,
            },
            RollbackOp::File {
                rel: PathBuf::from("added.txt"),
                prev: PrevState::Absent,
            },
        ];

        let root_fd = dirfd::open_root_dir(target.path()).unwrap();
        let errs = rollback_operations_at(root_fd.as_fd(), ops);
        assert_eq!(errs.len(), 6, "expected 6 rollback guard errors, got {errs:?}");
        assert!(outside_dir.is_dir());
        assert_eq!(fs::read_to_string(&outside_file).unwrap(), "keep\n");
        assert!(sym_dir_target.is_dir());
        assert!(fs::symlink_metadata(&sym_dir).unwrap().file_type().is_symlink());
        assert!(fs::symlink_metadata(&sym_file).unwrap().file_type().is_symlink());
        assert!(non_reg_dir.is_dir());
        assert!(!removable_file.exists());

        // prune_empty_parents_at refuses symlink directories
        assert!(prune_empty_parents_at(root_fd.as_fd(), Path::new("sym_dir/child.txt")).is_err());
        assert!(sym_dir_target.is_dir());
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_dirfd_constants_match_linux_x86_64() {
        assert_eq!(dirfd::O_RDONLY, 0);
        assert_eq!(dirfd::O_WRONLY, 1);
        assert_eq!(dirfd::O_CREAT, 0o100);
        assert_eq!(dirfd::O_EXCL, 0o200);
        assert_eq!(dirfd::O_NONBLOCK, 0o4000);
        assert_eq!(dirfd::O_CLOEXEC, 0o2_000_000);
        assert_eq!(dirfd::O_DIRECTORY, 0o200_000);
        assert_eq!(dirfd::O_NOFOLLOW, 0o400_000);
        assert_eq!(dirfd::AT_REMOVEDIR, 0x200);
    }

    #[cfg(unix)]
    #[test]
    fn test_s1_dirfd_rejects_symlink_intermediate_dirs_across_all_ops() {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("secret.txt"), "top-secret\n").unwrap();

        // 1. ensure_no_symlink_in_path rejects symlink intermediate dir (both live and dangling)
        //    and stops cleanly on ENOTDIR when an intermediate component is a regular file.
        let ws_chk = TempDir::new().unwrap();
        symlink(outside.path(), ws_chk.path().join("sub")).unwrap();
        assert!(ensure_no_symlink_in_path(ws_chk.path(), Path::new("sub/secret.txt")).is_err());
        assert!(ensure_no_symlink_in_path(ws_chk.path(), Path::new("sub/new/child.txt")).is_err());
        fs::write(ws_chk.path().join("reg_parent"), "not a dir\n").unwrap();
        assert!(ensure_no_symlink_in_path(ws_chk.path(), Path::new("reg_parent/child.txt")).is_ok());

        // 2. compute_diff rejects symlink intermediate dir in base and candidate (added, modified, deleted)
        let base_sym = TempDir::new().unwrap();
        let cand_sym = TempDir::new().unwrap();
        symlink(outside.path(), cand_sym.path().join("sub")).unwrap();
        assert!(
            compute_diff(base_sym.path(), cand_sym.path(), |root| {
                if root == cand_sym.path() {
                    Ok(BTreeSet::from([PathBuf::from("sub/secret.txt")]))
                } else {
                    Ok(BTreeSet::new())
                }
            })
            .is_err()
        );
        fs::create_dir_all(base_sym.path().join("sub")).unwrap();
        fs::write(base_sym.path().join("sub/secret.txt"), "base\n").unwrap();
        assert!(
            compute_diff(base_sym.path(), cand_sym.path(), |root| {
                if root == base_sym.path() || root == cand_sym.path() {
                    Ok(BTreeSet::from([PathBuf::from("sub/secret.txt")]))
                } else {
                    Ok(BTreeSet::new())
                }
            })
            .is_err()
        );

        // 3. apply_diff_atomic_checked rejects symlink intermediate dir on Added / Modified / Deleted
        for variant in ["added", "modified", "deleted"] {
            let ws = TempDir::new().unwrap();
            symlink(outside.path(), ws.path().join("sub")).unwrap();
            let change = match variant {
                "added" => FileChange::Added {
                    path: PathBuf::from("sub/secret.txt"),
                    bytes: b"pwned\n".to_vec(),
                    mode: Some(0o644),
                },
                "modified" => FileChange::Modified {
                    path: PathBuf::from("sub/secret.txt"),
                    old_bytes: b"top-secret\n".to_vec(),
                    new_bytes: b"pwned\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o644),
                },
                _ => FileChange::Deleted {
                    path: PathBuf::from("sub/secret.txt"),
                    bytes: b"top-secret\n".to_vec(),
                    mode: Some(0o644),
                },
            };
            let diff = WorkspaceDiff {
                changes: vec![change],
                changed_lines: 1,
            };
            assert!(
                apply_diff_atomic_checked(ws.path(), &diff, "h", false, &[], |_| Ok("h".into()))
                    .is_err(),
                "apply_diff_atomic_checked must reject symlink intermediate dir on {variant}"
            );
            assert_eq!(
                fs::read_to_string(outside.path().join("secret.txt")).unwrap(),
                "top-secret\n"
            );
        }

        // 4. apply_patch_to_dir rejects symlink intermediate dir on Write (including nested) and Delete,
        //    while Delete on a nonexistent intermediate dir remains a clean no-op.
        let ws_patch = TempDir::new().unwrap();
        symlink(outside.path(), ws_patch.path().join("sub")).unwrap();
        assert!(
            apply_patch_to_dir(
                ws_patch.path(),
                &PatchPayload {
                    ops: vec![PatchOp::Write {
                        path: "sub/secret.txt".into(),
                        content: "pwned\n".into(),
                    }],
                },
            )
            .is_err()
        );
        assert!(
            apply_patch_to_dir(
                ws_patch.path(),
                &PatchPayload {
                    ops: vec![PatchOp::Write {
                        path: "sub/new_dir/created.txt".into(),
                        content: "pwned\n".into(),
                    }],
                },
            )
            .is_err()
        );
        assert!(!outside.path().join("new_dir").exists());
        assert!(
            apply_patch_to_dir(
                ws_patch.path(),
                &PatchPayload {
                    ops: vec![PatchOp::Delete {
                        path: "sub/secret.txt".into(),
                    }],
                },
            )
            .is_err()
        );
        apply_patch_to_dir(
            ws_patch.path(),
            &PatchPayload {
                ops: vec![PatchOp::Delete {
                    path: "missing_dir/absent.txt".into(),
                }],
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(outside.path().join("secret.txt")).unwrap(),
            "top-secret\n"
        );
    }

    #[test]
    fn test_s2_control_chars_rejected_and_unified_diff_escapes_controls_and_unmasked_modes() {
        for bad in [
            "bad\npath.txt",
            "bad\rpath.txt",
            "bad\x1b[31m.txt",
            "bad\x7fpath.txt",
            "bad\u{9b}path.txt",
            "bad\tpath.txt",
        ] {
            assert!(
                validate_strict_relative_path(Path::new(bad)).is_err(),
                "validate_strict_relative_path must reject control char in {bad:?}"
            );
            assert!(
                validate_patch_path(bad).is_err(),
                "validate_patch_path must reject control char in {bad:?}"
            );
            let d = WorkspaceDiff {
                changes: vec![FileChange::Added {
                    path: PathBuf::from(bad),
                    bytes: b"x\n".to_vec(),
                    mode: Some(0o644),
                }],
                changed_lines: 1,
            };
            assert!(
                validate_diff(&d, true, &[]).is_err(),
                "validate_diff must reject control char in {bad:?}"
            );
        }

        let untrusted_diff = WorkspaceDiff {
            changes: vec![
                FileChange::Added {
                    path: PathBuf::from("a\x1b[31m\nfake\r\t.txt"),
                    bytes: "ok\tindented\n\x1b[31mred\r\x7f\u{9b}\n"
                        .as_bytes()
                        .to_vec(),
                    mode: Some(0o4755),
                },
                FileChange::Deleted {
                    path: PathBuf::from("del\rfile.txt"),
                    bytes: b"bye\x1b[0m\n".to_vec(),
                    mode: Some(0o2755),
                },
                FileChange::Modified {
                    path: PathBuf::from("mod.txt"),
                    old_bytes: b"old\n".to_vec(),
                    new_bytes: b"new\x1b[2J\r\n".to_vec(),
                    old_mode: Some(0o644),
                    new_mode: Some(0o1755),
                },
            ],
            changed_lines: 4,
        };
        let rendered = render_unified_diff(&untrusted_diff);
        assert!(
            !rendered.contains('\x1b')
                && !rendered.contains('\r')
                && !rendered.contains('\x7f')
                && !rendered.contains('\u{9b}'),
            "rendered diff must not contain raw control sequences: {rendered:?}"
        );
        assert!(rendered.contains("+++ b/a\\x1b[31m\\x0afake\\x0d\\x09.txt\n"));
        assert!(rendered.contains("+ok\tindented\n"));
        assert!(
            rendered.contains("+\\x1b[31mred\\x0d+\\x7f\\x9b\n"),
            "unexpected rendered output: {rendered:?}"
        );
        assert!(rendered.contains("+new\\x1b[2J\\x0d\n"));
        assert!(rendered.contains("new file mode 104755\n"));
        assert!(rendered.contains("deleted file mode 102755\n"));
        assert!(rendered.contains("old mode 100644\n"));
        assert!(rendered.contains("new mode 101755\n"));
    }

    #[test]
    fn test_s3_compute_diff_and_ensure_no_symlink_enforce_strict_relative_paths() {
        let base = TempDir::new().unwrap();
        let cand = TempDir::new().unwrap();

        for bad in ["..", "../escape.txt", "/abs/path.txt", ".GIT/config", "a\x1bb.txt"] {
            assert!(
                compute_diff(base.path(), cand.path(), |_| {
                    Ok(BTreeSet::from([PathBuf::from(bad)]))
                })
                .is_err(),
                "compute_diff must reject {bad:?} returned by filter_files"
            );
            assert!(
                ensure_no_symlink_in_path(base.path(), Path::new(bad)).is_err(),
                "ensure_no_symlink_in_path must reject {bad:?}"
            );
        }
        assert!(ensure_no_symlink_in_path(base.path(), Path::new(".")).is_err());
    }
}
