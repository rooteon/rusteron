use anyhow::{Context, Result, bail};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const CONFIG_FILE_NAME: &str = "rusteron.toml";
const GITIGNORE_FILE_NAME: &str = ".gitignore";

#[cfg(unix)]
pub(crate) mod unix_open_flags {
    use std::ffi::c_int;

    pub(crate) const O_RDONLY: c_int = 0;
    pub(crate) const O_WRONLY: c_int = 1;
    pub(crate) const ENXIO: c_int = 6;
    pub(crate) const ENODEV: c_int = 19;
    pub(crate) const EINVAL: c_int = 22;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        all(target_os = "android", target_pointer_width = "32")
    ))]
    pub(crate) type ModeT = u16;

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        all(target_os = "android", target_pointer_width = "32")
    )))]
    pub(crate) type ModeT = u32;

    macro_rules! unix_flags {
        ( $( $pred:meta => ($nofollow:expr, $nonblock:expr, $dir:expr, $cloexec:expr, $creat:expr, $excl:expr, $at_removedir:expr, $eloop:expr, $eopnotsupp:expr) ),+ $(,)? ) => {
            $(
                #[cfg($pred)]
                const FLAGS: (c_int, c_int, c_int, c_int, c_int, c_int, c_int, c_int, c_int) =
                    ($nofollow, $nonblock, $dir, $cloexec, $creat, $excl, $at_removedir, $eloop, $eopnotsupp);
            )+

            #[cfg(not(any( $( $pred ),+ )))]
            const FLAGS: (c_int, c_int, c_int, c_int, c_int, c_int, c_int, c_int, c_int) = {
                compile_error!("unsupported Unix target for unix_open_flags");
                (0, 0, 0, 0, 0, 0, 0, 0, 0)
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
                target_arch = "powerpc64",
                target_arch = "m68k"
            )
        ) => (0o100_000, 0o4_000, 0o40_000, 0o2_000_000, 0o100, 0o200, 0x200, 40, 95),
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "riscv64",
                target_arch = "riscv32",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "csky",
                target_arch = "hexagon"
            )
        ) => (0o400_000, 0o4_000, 0o200_000, 0o2_000_000, 0o100, 0o200, 0x200, 40, 95),
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "mips",
                target_arch = "mips32r6",
                target_arch = "mips64",
                target_arch = "mips64r6"
            )
        ) => (0o400_000, 0x80, 0o200_000, 0x80000, 0x100, 0x400, 0x200, 90, 122),
        all(
            target_os = "linux",
            any(target_arch = "sparc", target_arch = "sparc64")
        ) => (0o400_000, 0x4000, 0o200_000, 0x400000, 0x200, 0x800, 0x200, 62, 45),
        any(target_os = "macos", target_os = "ios") =>
            (0x0100, 0x0004, 0x100_000, 0x100_0000, 0x0200, 0x0800, 0x0080, 62, 102),
        target_os = "freebsd" =>
            (0x0100, 0x0004, 0x0002_0000, 0x0010_0000, 0x0200, 0x0800, 0x0800, 62, 45),
        target_os = "dragonfly" =>
            (0x0100, 0x0004, 0x0800_0000, 0x0002_0000, 0x0200, 0x0800, 2, 62, 45),
        target_os = "netbsd" =>
            (0x0100, 0x0004, 0x0020_0000, 0x0040_0000, 0x0200, 0x0800, 0x0800, 62, 45),
        target_os = "openbsd" =>
            (0x0100, 0x0004, 0x0002_0000, 0x0001_0000, 0x0200, 0x0800, 0x08, 62, 45),
        any(target_os = "illumos", target_os = "solaris") =>
            (0x20000, 0x0080, 0x100_0000, 0x80_0000, 0x100, 0x400, 0x1, 90, 122),
    );

    pub(crate) const O_NOFOLLOW: c_int = FLAGS.0;
    pub(crate) const O_NONBLOCK: c_int = FLAGS.1;
    pub(crate) const O_DIRECTORY: c_int = FLAGS.2;
    pub(crate) const O_CLOEXEC: c_int = FLAGS.3;
    pub(crate) const O_CREAT: c_int = FLAGS.4;
    pub(crate) const O_EXCL: c_int = FLAGS.5;
    pub(crate) const AT_REMOVEDIR: c_int = FLAGS.6;
    pub(crate) const ELOOP: c_int = FLAGS.7;
    pub(crate) const EOPNOTSUPP: c_int = FLAGS.8;
}

#[cfg(unix)]
pub(crate) fn current_uid() -> u32 {
    unsafe extern "C" {
        fn getuid() -> u32;
    }
    // SAFETY: `getuid(2)` takes no pointers, has no preconditions, and cannot fail.
    unsafe { getuid() }
}

#[cfg(not(unix))]
pub(crate) fn current_uid() -> u32 {
    0
}

pub(crate) fn verify_private_dir_meta(path: &Path, meta: &fs::Metadata, uid: u32) -> Result<()> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("refusing symlink or non-directory at {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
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
    #[cfg(not(unix))]
    let _ = uid;
    Ok(())
}

pub(crate) fn ensure_private_dir_0700(path: &Path, uid: u32) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating directory {}", path.display())),
    }
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting directory {}", path.display()))?;
    verify_private_dir_meta(path, &meta, uid)
}

pub(crate) fn sanitize_control_chars(s: &str, escape_tabs: bool) -> String {
    use std::fmt::Write as _;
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

fn os_eq_ascii_ci(name: &OsStr, expected: &str) -> bool {
    name.to_str().is_some_and(|s| s.eq_ignore_ascii_case(expected))
}

pub(crate) fn is_rusteron_dir_name(name: &OsStr) -> bool {
    os_eq_ascii_ci(name, ".rusteron")
}

pub(crate) fn is_internal_dir_name(name: &OsStr) -> bool {
    os_eq_ascii_ci(name, ".git") || os_eq_ascii_ci(name, ".rusteron")
}

pub(crate) fn is_config_file_name(name: &OsStr) -> bool {
    os_eq_ascii_ci(name, CONFIG_FILE_NAME)
}

pub(crate) fn is_gitignore_file_name(name: &OsStr) -> bool {
    os_eq_ascii_ci(name, GITIGNORE_FILE_NAME)
}

fn match_os_str_ci(a: &OsStr, b: &OsStr) -> bool {
    match (a.to_str(), b.to_str()) {
        (Some(sa), Some(sb)) => sa.eq_ignore_ascii_case(sb),
        _ => a == b,
    }
}

#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> u32 {
    0
}

#[cfg(unix)]
fn symlink_target_bytes(target: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    target.as_os_str().as_bytes().to_vec()
}

#[cfg(not(unix))]
fn symlink_target_bytes(target: &Path) -> Vec<u8> {
    target.to_string_lossy().as_bytes().to_vec()
}

/// Opens `path` without following symlinks and without blocking on FIFOs/devices,
/// and verifies on the opened file descriptor that it is a regular file.
pub(crate) fn open_regular_file_no_follow(path: &Path) -> Result<(fs::File, fs::Metadata)> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(unix_open_flags::O_NOFOLLOW | unix_open_flags::O_NONBLOCK)
            .open(path)
            .with_context(|| format!("opening regular file {}", path.display()))?
    };
    #[cfg(not(unix))]
    let file = {
        let lm = fs::symlink_metadata(path)
            .with_context(|| format!("reading metadata for {}", path.display()))?;
        if !lm.is_file() {
            bail!(
                "refusing non-regular file (directory, symlink, FIFO, socket, or device) at {}",
                path.display()
            );
        }
        fs::File::open(path).with_context(|| format!("opening regular file {}", path.display()))?
    };
    let meta = file
        .metadata()
        .with_context(|| format!("reading fd metadata for {}", path.display()))?;
    if !meta.is_file() {
        bail!(
            "refusing non-regular file (directory, symlink, FIFO, socket, or device) at {}",
            path.display()
        );
    }
    Ok((file, meta))
}

/// Opens `path` strictly via `open_regular_file_no_follow` and reads its bytes.
pub(crate) fn read_regular_file_strict(path: &Path) -> Result<(fs::Metadata, Vec<u8>)> {
    use std::io::Read;
    let (mut file, meta) = open_regular_file_no_follow(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("reading regular file {}", path.display()))?;
    Ok((meta, bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    Dir,
    FileOrSymlink,
}

fn classify_entry(path: &Path, meta: &fs::Metadata) -> Result<EntryKind> {
    if meta.is_dir() {
        Ok(EntryKind::Dir)
    } else if meta.is_file() || meta.file_type().is_symlink() {
        Ok(EntryKind::FileOrSymlink)
    } else {
        bail!(
            "unsupported non-regular file (FIFO/socket/device) at {}",
            path.display()
        );
    }
}

fn build_gitignore_matcher(dir: &Path, files: &[(PathBuf, Vec<u8>)]) -> Result<Gitignore> {
    let mut builder = GitignoreBuilder::new("");
    for (ign_path, bytes) in files {
        let text = std::str::from_utf8(bytes)
            .with_context(|| format!("non-UTF-8 {}", ign_path.display()))?;
        for (idx, raw_line) in text.lines().enumerate() {
            let line = if idx == 0 {
                raw_line.trim_start_matches('\u{feff}')
            } else {
                raw_line
            };
            builder.add_line(Some(dir.to_path_buf()), line).with_context(|| {
                format!(
                    "invalid gitignore pattern on line {} of {}",
                    idx + 1,
                    ign_path.display()
                )
            })?;
        }
    }
    builder
        .build()
        .with_context(|| format!("building gitignore matcher in {}", dir.display()))
}

fn is_ignored(ignore_stack: &[(PathBuf, Gitignore)], rel_entry: &Path, is_dir: bool) -> bool {
    for (matcher_rel_dir, matcher) in ignore_stack.iter().rev() {
        let rel_to_matcher = if matcher_rel_dir.as_os_str().is_empty() {
            rel_entry
        } else {
            let Ok(stripped) = rel_entry.strip_prefix(matcher_rel_dir) else {
                continue;
            };
            stripped
        };
        let mat = matcher.matched(rel_to_matcher, is_dir);
        if mat.is_ignore() {
            return true;
        }
        if mat.is_whitelist() {
            return false;
        }
    }
    false
}

struct WorkspaceCollection {
    tracked: BTreeSet<PathBuf>,
    gitignores: BTreeSet<PathBuf>,
    toml_paths: BTreeSet<PathBuf>,
    invalid_law_paths: BTreeSet<PathBuf>,
}

fn read_sorted_dir_entries(dir: &Path) -> Result<Vec<fs::DirEntry>> {
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?
    {
        entries.push(entry.with_context(|| format!("iterating directory {}", dir.display()))?);
    }
    entries.sort_by_key(|e| e.file_name());
    Ok(entries)
}

struct WalkEntry {
    name: std::ffi::OsString,
    path: PathBuf,
    meta: fs::Metadata,
}

struct PreparedDirWalk {
    entries: Vec<WalkEntry>,
    matcher: Option<(PathBuf, Gitignore)>,
}

fn prepare_dir_walk(
    dir: &Path,
    rel_dir: &Path,
    col: &mut WorkspaceCollection,
) -> Result<PreparedDirWalk> {
    let raw_entries = read_sorted_dir_entries(dir)?;
    let is_root = rel_dir.as_os_str().is_empty();
    let mut walk_entries = Vec::with_capacity(raw_entries.len());
    let mut regular_gitignores = Vec::new();

    for entry in raw_entries {
        let name = entry.file_name();
        if is_internal_dir_name(&name) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("reading metadata for {}", path.display()))?;

        if is_root && is_config_file_name(&name) {
            let rel = PathBuf::from(&name);
            col.toml_paths.insert(rel.clone());
            if classify_entry(&path, &meta)? == EntryKind::FileOrSymlink {
                col.tracked.insert(rel);
                continue;
            }
        } else if is_gitignore_file_name(&name) {
            let rel = rel_dir.join(&name);
            if meta.is_dir() {
                col.invalid_law_paths.insert(rel);
            } else {
                col.gitignores.insert(rel.clone());
                if classify_entry(&path, &meta)? == EntryKind::FileOrSymlink {
                    col.tracked.insert(rel);
                }
                if meta.is_file() {
                    let (_fd_meta, bytes) = read_regular_file_strict(&path)?;
                    regular_gitignores.push((path, bytes));
                }
                continue;
            }
        }

        walk_entries.push(WalkEntry { name, path, meta });
    }

    let matcher = if regular_gitignores.is_empty() {
        None
    } else {
        Some((
            rel_dir.to_path_buf(),
            build_gitignore_matcher(dir, &regular_gitignores)?,
        ))
    };

    Ok(PreparedDirWalk {
        entries: walk_entries,
        matcher,
    })
}

fn walk_dir_entries(
    entries: &[WalkEntry],
    rel_dir: &Path,
    ignore_stack: &mut Vec<(PathBuf, Gitignore)>,
    col: &mut WorkspaceCollection,
) -> Result<()> {
    for entry in entries {
        let rel_entry = rel_dir.join(&entry.name);
        if is_ignored(ignore_stack, &rel_entry, entry.meta.is_dir()) {
            continue;
        }
        if entry.name.to_str().is_none() {
            bail!("non-UTF-8 relative path: {}", rel_entry.display());
        }
        match classify_entry(&entry.path, &entry.meta)? {
            EntryKind::Dir => {
                walk_dir(&entry.path, &rel_entry, ignore_stack, col)?;
            }
            EntryKind::FileOrSymlink => {
                col.tracked.insert(rel_entry);
            }
        }
    }
    Ok(())
}

fn walk_dir(
    dir: &Path,
    rel_dir: &Path,
    ignore_stack: &mut Vec<(PathBuf, Gitignore)>,
    col: &mut WorkspaceCollection,
) -> Result<()> {
    let prepared = prepare_dir_walk(dir, rel_dir, col)?;
    if let Some(matcher) = prepared.matcher {
        ignore_stack.push(matcher);
        let res = walk_dir_entries(&prepared.entries, rel_dir, ignore_stack, col);
        ignore_stack.pop();
        res
    } else {
        walk_dir_entries(&prepared.entries, rel_dir, ignore_stack, col)
    }
}

fn collect_workspace(root: &Path) -> Result<WorkspaceCollection> {
    let mut col = WorkspaceCollection {
        tracked: BTreeSet::new(),
        gitignores: BTreeSet::new(),
        toml_paths: BTreeSet::new(),
        invalid_law_paths: BTreeSet::new(),
    };

    let mut ignore_stack = Vec::new();
    walk_dir(root, Path::new(""), &mut ignore_stack, &mut col)?;

    Ok(col)
}

/// Returns the sorted set of `.gitignore`-filtered relative file paths in `root`,
/// excluding ".git/" and ".rusteron/" internals (ASCII case-insensitively), while
/// force-including `rusteron.toml` and every `.gitignore` in `root` and non-ignored directories.
pub fn list_tracked_files(root: &Path) -> Result<BTreeSet<PathBuf>> {
    Ok(collect_workspace(root)?.tracked)
}

fn hash_entry_record(
    hasher: &mut blake3::Hasher,
    rel_bytes: &[u8],
    tag: Option<u8>,
    mode: u32,
    payload: &[u8],
) {
    hasher.update(&(rel_bytes.len() as u64).to_le_bytes());
    hasher.update(rel_bytes);
    if let Some(t) = tag {
        hasher.update(&[t]);
    }
    hasher.update(&mode.to_le_bytes());
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
}

/// Computes a deterministic, length-prefixed, mode-sensitive `blake3` Merkle/content hash
/// over all tracked files in `root`. Fails closed on FIFOs, sockets, devices, or directories.
pub fn merkle_hash(root: &Path) -> Result<String> {
    let files = list_tracked_files(root)?;
    let mut hasher = blake3::Hasher::new();

    for rel in files {
        let rel_str = rel
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("non-UTF-8 relative path: {}", rel.display()))?;
        let full = root.join(&rel);
        let meta = fs::symlink_metadata(&full)
            .with_context(|| format!("stat {}", full.display()))?;

        let (tag, mode, payload) = if meta.is_file() {
            let (fd_meta, bytes) = read_regular_file_strict(&full)?;
            (b'F', file_mode(&fd_meta), bytes)
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&full)
                .with_context(|| format!("read_link {}", full.display()))?;
            (b'L', 0u32, symlink_target_bytes(&target))
        } else {
            bail!(
                "unsupported non-regular, non-symlink file type at {}",
                full.display()
            );
        };

        hash_entry_record(&mut hasher, rel_str.as_bytes(), Some(tag), mode, &payload);
    }

    Ok(hasher.finalize().to_hex().to_string())
}

/// Normalizes and validates a `field.protect` prefix pattern.
/// Strips a single trailing `/` only and rejects empty paths, `//`, `.`, `..`, `\`, NUL,
/// absolute paths, and glob metacharacters (`*`, `?`, `[`, `{`).
pub fn normalize_protect_pattern(pat: &str) -> Result<PathBuf> {
    if pat.contains('\0') || pat.contains('\\') {
        bail!("invalid protect pattern `{pat}`: forbidden character (`\\` or NUL)");
    }
    if pat.chars().any(|c| matches!(c, '*' | '?' | '[' | '{')) {
        bail!(
            "invalid protect pattern `{pat}`: glob metacharacters are not supported (use path prefixes like \"tests/\")"
        );
    }
    let trimmed = pat.strip_suffix('/').unwrap_or(pat);
    if trimmed.is_empty() {
        bail!("invalid protect pattern `{pat}`: must be a non-empty relative path");
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid protect pattern `{pat}`: empty or `.`/`..` segment");
        }
    }
    let path = PathBuf::from(trimmed);
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            bail!("invalid protect pattern `{pat}`: non-normal path component");
        }
    }
    Ok(path)
}

/// Returns `true` iff `rel` matches any normalized component prefix in `protect`
/// (ASCII case-insensitively on UTF-8 components, matching exact bytes otherwise).
pub fn matches_protected_prefix(rel: &Path, protect: &[PathBuf]) -> bool {
    protect.iter().any(|p| {
        let mut p_iter = p.components();
        let Some(first) = p_iter.next() else {
            return false;
        };
        std::iter::once(first)
            .chain(p_iter)
            .zip(rel.components().map(Some).chain(std::iter::repeat(None)))
            .all(|(pc, rc)| match (pc, rc) {
                (Component::Normal(ps), Some(Component::Normal(rs))) => match_os_str_ci(ps, rs),
                _ => false,
            })
    })
}

fn verify_protected_components_ci(
    cur_dir: &Path,
    cur_rel: &Path,
    components: &[&OsStr],
    idx: usize,
    pat: &Path,
) -> Result<()> {
    let entries = read_sorted_dir_entries(cur_dir)?;
    let seg = components[idx];
    let last_idx = components.len() - 1;
    for entry in entries {
        let name = entry.file_name();
        if !match_os_str_ci(&name, seg) {
            continue;
        }
        let full = entry.path();
        let rel = cur_rel.join(&name);
        let meta = fs::symlink_metadata(&full).with_context(|| {
            format!(
                "reading metadata for protected path component {}",
                full.display()
            )
        })?;
        if idx < last_idx {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                bail!(
                    "protected path ancestor `{}` for `{}` must be a real directory (rejecting symlink, file, or special file)",
                    rel.display(),
                    pat.display()
                );
            }
            verify_protected_components_ci(&full, &rel, components, idx + 1, pat)?;
        } else if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
            bail!(
                "protected path `{}` must not be a symlink or special file",
                pat.display()
            );
        }
    }
    Ok(())
}

fn verify_protected_pattern_ancestors(root: &Path, pat: &Path) -> Result<()> {
    let mut components = Vec::new();
    for comp in pat.components() {
        match comp {
            Component::Normal(seg) => components.push(seg),
            _ => bail!("invalid non-normal component in protect pattern `{}`", pat.display()),
        }
    }
    if components.is_empty() {
        return Ok(());
    }
    verify_protected_components_ci(root, Path::new(""), &components, 0, pat)
}

fn hash_regular_law_entry(hasher: &mut blake3::Hasher, root: &Path, rel: &Path) -> Result<()> {
    let rel_str = rel
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("non-UTF-8 law path: {}", rel.display()))?;
    let full = root.join(rel);
    let (meta, bytes) = read_regular_file_strict(&full)?;
    hash_entry_record(hasher, rel_str.as_bytes(), None, file_mode(&meta), &bytes);
    Ok(())
}

/// Computes the deterministic domain-tagged `blake3` hash of the workspace's invariant law
/// (`TOML`: `rusteron.toml`, `IGN`: all active `.gitignore` files, `PROT`: tracked protected paths).
/// Fails closed if any law file or protected ancestor is a symlink, directory (where file expected),
/// FIFO, socket, or device.
pub fn law_hash(root: &Path, protect: &[PathBuf]) -> Result<String> {
    for pat in protect {
        verify_protected_pattern_ancestors(root, pat)?;
    }

    let col = collect_workspace(root)?;
    if let Some(bad) = col.invalid_law_paths.iter().next() {
        bail!(
            "refusing non-regular law entry (directory) at {}",
            root.join(bad).display()
        );
    }

    let mut hasher = blake3::Hasher::new();

    hasher.update(b"TOML");
    if col.toml_paths.is_empty() {
        hasher.update(b"MISSING");
    } else {
        hasher.update(b"PRESENT");
        hasher.update(&(col.toml_paths.len() as u64).to_le_bytes());
        for rel in &col.toml_paths {
            hash_regular_law_entry(&mut hasher, root, rel)?;
        }
    }

    hasher.update(b"IGN");
    hasher.update(&(col.gitignores.len() as u64).to_le_bytes());
    for rel in &col.gitignores {
        hash_regular_law_entry(&mut hasher, root, rel)?;
    }

    let prot_paths: BTreeSet<PathBuf> = col
        .tracked
        .into_iter()
        .filter(|rel| matches_protected_prefix(rel, protect))
        .collect();
    hasher.update(b"PROT");
    hasher.update(&(prot_paths.len() as u64).to_le_bytes());
    for rel in &prot_paths {
        hash_regular_law_entry(&mut hasher, root, rel)?;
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

    #[test]
    fn test_list_tracked_files_ignores_parent_gitignore_and_dot_ignore_and_includes_hidden() {
        let outer = TempDir::new().unwrap();
        fs::write(outer.path().join(".gitignore"), "*.rs\n").unwrap();

        let ws = outer.path().join("ws");
        fs::create_dir_all(ws.join(".git")).unwrap();
        fs::create_dir_all(ws.join(".rusteron")).unwrap();
        fs::write(ws.join(".git/HEAD"), "ref: main\n").unwrap();
        fs::write(ws.join(".rusteron/HEAD"), "abc\n").unwrap();
        fs::write(ws.join(".ignore"), "keep.txt\n").unwrap();
        fs::write(ws.join(".env"), "KEY=VAL\n").unwrap();
        fs::write(ws.join("keep.txt"), "kept\n").unwrap();
        fs::write(ws.join("main.rs"), "fn main() {}\n").unwrap();

        let tracked = list_tracked_files(&ws).unwrap();
        assert!(tracked.contains(Path::new("main.rs")));
        assert!(tracked.contains(Path::new("keep.txt")));
        assert!(tracked.contains(Path::new(".env")));
        assert!(tracked.contains(Path::new(".ignore")));
        assert!(!tracked.contains(Path::new(".git/HEAD")));
        assert!(!tracked.contains(Path::new(".rusteron/HEAD")));
    }

    #[test]
    fn test_list_tracked_files_force_includes_rusteron_toml_and_allowlist_gitignores() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();

        fs::write(ws.join(".gitignore"), "*\n!src/\n!src/*.rs\n").unwrap();
        fs::write(ws.join("rusteron.toml"), "[field]\n").unwrap();
        fs::write(ws.join("ignored_root.txt"), "skip\n").unwrap();

        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/.gitignore"), "*\n!lib.rs\n").unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join("src/ignored.txt"), "skip\n").unwrap();

        fs::create_dir_all(ws.join("sub_ignored")).unwrap();
        fs::write(ws.join("sub_ignored/.gitignore"), "*\n").unwrap();
        fs::write(ws.join("sub_ignored/secret.txt"), "skip\n").unwrap();

        let tracked = list_tracked_files(ws).unwrap();
        assert!(tracked.contains(Path::new("rusteron.toml")));
        assert!(tracked.contains(Path::new(".gitignore")));
        assert!(tracked.contains(Path::new("src/.gitignore")));
        assert!(tracked.contains(Path::new("src/lib.rs")));
        assert!(!tracked.contains(Path::new("ignored_root.txt")));
        assert!(!tracked.contains(Path::new("src/ignored.txt")));
        assert!(!tracked.contains(Path::new("sub_ignored/.gitignore")));
        assert!(!tracked.contains(Path::new("sub_ignored/secret.txt")));
    }

    #[cfg(unix)]
    #[test]
    fn test_list_tracked_files_dangling_rusteron_toml_symlink_and_dir_and_non_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        // Dangling symlink rusteron.toml under allowlist * must still be force-included
        let d1 = TempDir::new().unwrap();
        fs::write(d1.path().join(".gitignore"), "*\n").unwrap();
        symlink("/nonexistent/target", d1.path().join("rusteron.toml")).unwrap();
        let tracked1 = list_tracked_files(d1.path()).unwrap();
        assert!(tracked1.contains(Path::new("rusteron.toml")));
        assert!(tracked1.contains(Path::new(".gitignore")));

        // Directory named rusteron.toml must NOT be force-included as a file
        let d2 = TempDir::new().unwrap();
        fs::create_dir_all(d2.path().join("rusteron.toml")).unwrap();
        let tracked2 = list_tracked_files(d2.path()).unwrap();
        assert!(!tracked2.contains(Path::new("rusteron.toml")));

        // Non-UTF-8 relative path must fail explicitly
        let d3 = TempDir::new().unwrap();
        let bad_name = OsStr::from_bytes(b"bad_\xff_file.txt");
        fs::write(d3.path().join(bad_name), b"hi").unwrap();
        assert!(list_tracked_files(d3.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_merkle_hash_is_mode_sensitive_collision_free_and_fails_on_special_files() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        let dir = TempDir::new().unwrap();
        let file = dir.path().join("script.sh");
        fs::write(&file, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let h_644 = merkle_hash(dir.path()).unwrap();

        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        let h_755 = merkle_hash(dir.path()).unwrap();
        assert_ne!(h_644, h_755, "chmod +x must change merkle_hash");

        // Regular file vs symlink with identical payload bytes must not collide
        let d_file = TempDir::new().unwrap();
        fs::write(d_file.path().join("item"), b"target_name").unwrap();
        let d_link = TempDir::new().unwrap();
        symlink("target_name", d_link.path().join("item")).unwrap();
        assert_ne!(
            merkle_hash(d_file.path()).unwrap(),
            merkle_hash(d_link.path()).unwrap()
        );

        // NUL-delimiter structural collision (e.g. one file vs two files) must not collide
        let d_one = TempDir::new().unwrap();
        fs::write(d_one.path().join("a"), b"x\0b\0F:y").unwrap();
        let d_two = TempDir::new().unwrap();
        fs::write(d_two.path().join("a"), b"x").unwrap();
        fs::write(d_two.path().join("b"), b"y").unwrap();
        assert_ne!(
            merkle_hash(d_one.path()).unwrap(),
            merkle_hash(d_two.path()).unwrap()
        );

        // Changing dangling symlink target changes hash
        let h_link1 = merkle_hash(d_link.path()).unwrap();
        fs::remove_file(d_link.path().join("item")).unwrap();
        symlink("other_target", d_link.path().join("item")).unwrap();
        assert_ne!(h_link1, merkle_hash(d_link.path()).unwrap());

        // FIFO must fail closed (never block in fs::read)
        let d_fifo = TempDir::new().unwrap();
        let status = Command::new("mkfifo")
            .arg(d_fifo.path().join("pipe"))
            .status()
            .unwrap();
        assert!(status.success());
        assert!(merkle_hash(d_fifo.path()).is_err());

        // Unix domain socket must fail closed
        let d_sock = TempDir::new().unwrap();
        let _listener = UnixListener::bind(d_sock.path().join("sock")).unwrap();
        assert!(merkle_hash(d_sock.path()).is_err());
    }

    #[test]
    fn test_normalize_protect_pattern_and_prefix_matching() {
        assert_eq!(
            normalize_protect_pattern("tests/").unwrap(),
            PathBuf::from("tests")
        );
        assert_eq!(
            normalize_protect_pattern("tests").unwrap(),
            PathBuf::from("tests")
        );
        assert_eq!(
            normalize_protect_pattern("tests/unit/").unwrap(),
            PathBuf::from("tests/unit")
        );
        assert_eq!(
            normalize_protect_pattern("src/lib.rs").unwrap(),
            PathBuf::from("src/lib.rs")
        );

        for invalid in [
            "",
            "/",
            "///",
            "tests//",
            "tests//a",
            ".",
            "./tests/",
            "tests/.",
            "tests/./a",
            "..",
            "../x",
            "tests/..",
            "/abs",
            "tests\\a",
            "tests\0a",
            "tests/**",
            "tests/*.rs",
            "tests/?",
            "tests/[a]",
            "tests/{a,b}",
        ] {
            assert!(
                normalize_protect_pattern(invalid).is_err(),
                "expected `{invalid:?}` to be rejected"
            );
        }

        let protect = vec![
            normalize_protect_pattern("tests/").unwrap(),
            normalize_protect_pattern("src/lib.rs").unwrap(),
        ];
        assert!(matches_protected_prefix(Path::new("tests/a.rs"), &protect));
        assert!(matches_protected_prefix(Path::new("tests"), &protect));
        assert!(matches_protected_prefix(Path::new("src/lib.rs"), &protect));
        assert!(!matches_protected_prefix(
            Path::new("tests_other/a.rs"),
            &protect
        ));
        assert!(!matches_protected_prefix(
            Path::new("a/tests/b.rs"),
            &protect
        ));
        assert!(!matches_protected_prefix(
            Path::new("src/main.rs"),
            &protect
        ));
    }

    #[test]
    fn test_law_hash_domains_allowlist_modes_and_fail_closed() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();
        let protect = vec![normalize_protect_pattern("tests/").unwrap()];

        // Missing rusteron.toml still hashes cleanly
        let h_missing_toml = law_hash(ws, &protect).unwrap();

        // Empty rusteron.toml differs from missing rusteron.toml
        fs::write(ws.join("rusteron.toml"), "").unwrap();
        let h_empty_toml = law_hash(ws, &protect).unwrap();
        assert_ne!(h_missing_toml, h_empty_toml);

        // Editing unprotected file does NOT change law_hash
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();
        assert_eq!(law_hash(ws, &protect).unwrap(), h_empty_toml);

        // Editing protected file DOES change law_hash
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/a.rs"), "fn t() {}\n").unwrap();
        let h_with_test = law_hash(ws, &protect).unwrap();
        assert_ne!(h_with_test, h_empty_toml);

        // Allowlist .gitignore (*\n!src/\n) is hashed and rewriting it changes law_hash
        fs::write(ws.join(".gitignore"), "*\n!src/\n").unwrap();
        let h_allowlist1 = law_hash(ws, &protect).unwrap();
        fs::write(ws.join(".gitignore"), "*\n!src/\n!evil.rs\n").unwrap();
        let h_allowlist2 = law_hash(ws, &protect).unwrap();
        assert_ne!(h_allowlist1, h_allowlist2);

        // Nested .gitignore inside non-ignored dir is hashed even if it lists `*`
        fs::write(ws.join("src/.gitignore"), "*\n").unwrap();
        let h_nested1 = law_hash(ws, &protect).unwrap();
        fs::write(ws.join("src/.gitignore"), "*\n!evil2.rs\n").unwrap();
        let h_nested2 = law_hash(ws, &protect).unwrap();
        assert_ne!(h_nested1, h_nested2);
    }

    #[cfg(unix)]
    #[test]
    fn test_law_hash_mode_sensitivity_and_non_regular_rejection() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::process::Command;

        let dir = TempDir::new().unwrap();
        let ws = dir.path();
        let protect = vec![normalize_protect_pattern("tests/").unwrap()];

        fs::write(ws.join("rusteron.toml"), "[field]\n").unwrap();
        fs::write(ws.join(".gitignore"), "*\n!tests/\n!tests/**\n").unwrap();
        fs::create_dir_all(ws.join("tests")).unwrap();
        fs::write(ws.join("tests/a.rs"), "fn t() {}\n").unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();

        let base = law_hash(ws, &protect).unwrap();

        // chmod +x on rusteron.toml changes law_hash
        fs::set_permissions(ws.join("rusteron.toml"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(law_hash(ws, &protect).unwrap(), base);
        fs::set_permissions(ws.join("rusteron.toml"), fs::Permissions::from_mode(0o644)).unwrap();

        // chmod +x on .gitignore changes law_hash
        fs::set_permissions(ws.join(".gitignore"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(law_hash(ws, &protect).unwrap(), base);
        fs::set_permissions(ws.join(".gitignore"), fs::Permissions::from_mode(0o644)).unwrap();

        // chmod +x on protected file changes law_hash
        fs::set_permissions(ws.join("tests/a.rs"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_ne!(law_hash(ws, &protect).unwrap(), base);
        fs::set_permissions(ws.join("tests/a.rs"), fs::Permissions::from_mode(0o644)).unwrap();

        // Symlink in protected dir fails closed
        let d_sym_prot = TempDir::new().unwrap();
        fs::create_dir_all(d_sym_prot.path().join("tests")).unwrap();
        symlink("/etc/hostname", d_sym_prot.path().join("tests/link.rs")).unwrap();
        assert!(law_hash(d_sym_prot.path(), &protect).is_err());

        // Symlinked rusteron.toml fails closed
        let d_sym_toml = TempDir::new().unwrap();
        fs::write(d_sym_toml.path().join("real.toml"), "[field]\n").unwrap();
        symlink(
            d_sym_toml.path().join("real.toml"),
            d_sym_toml.path().join("rusteron.toml"),
        )
        .unwrap();
        assert!(law_hash(d_sym_toml.path(), &[]).is_err());

        // Symlinked .gitignore fails closed
        let d_sym_ign = TempDir::new().unwrap();
        fs::write(d_sym_ign.path().join("real.ign"), "*\n").unwrap();
        symlink(
            d_sym_ign.path().join("real.ign"),
            d_sym_ign.path().join(".gitignore"),
        )
        .unwrap();
        assert!(law_hash(d_sym_ign.path(), &[]).is_err());

        // Directory .gitignore fails closed
        let d_dir_ign = TempDir::new().unwrap();
        fs::create_dir_all(d_dir_ign.path().join(".gitignore")).unwrap();
        assert!(law_hash(d_dir_ign.path(), &[]).is_err());

        // Directory rusteron.toml fails closed
        let d_dir_toml = TempDir::new().unwrap();
        fs::create_dir_all(d_dir_toml.path().join("rusteron.toml")).unwrap();
        assert!(law_hash(d_dir_toml.path(), &[]).is_err());

        // FIFO in protected dir fails closed
        let d_fifo = TempDir::new().unwrap();
        fs::create_dir_all(d_fifo.path().join("tests")).unwrap();
        let st = Command::new("mkfifo")
            .arg(d_fifo.path().join("tests/pipe"))
            .status()
            .unwrap();
        assert!(st.success());
        assert!(law_hash(d_fifo.path(), &protect).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinked_and_special_gitignore_never_opened_or_applied() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        // 1. Root symlinked .gitignore -> external file must NEVER be opened or applied
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("outside.gitignore"), "secret_ignored.txt\n").unwrap();

        let ws = TempDir::new().unwrap();
        symlink(
            outside.path().join("outside.gitignore"),
            ws.path().join(".gitignore"),
        )
        .unwrap();
        fs::write(ws.path().join("secret_ignored.txt"), "must stay tracked\n").unwrap();

        let tracked = list_tracked_files(ws.path()).unwrap();
        assert!(tracked.contains(Path::new(".gitignore")));
        assert!(
            tracked.contains(Path::new("secret_ignored.txt")),
            "symlinked .gitignore must never be opened/read to hide files"
        );
        assert!(law_hash(ws.path(), &[]).is_err());

        // 2. Symlinked .gitignore -> /dev/zero at root and in non-ignored subdir: no OOM/hang
        let ws_zero = TempDir::new().unwrap();
        symlink("/dev/zero", ws_zero.path().join(".gitignore")).unwrap();
        fs::create_dir_all(ws_zero.path().join("sub")).unwrap();
        symlink("/dev/zero", ws_zero.path().join("sub/.gitignore")).unwrap();
        fs::write(ws_zero.path().join("sub/file.txt"), "ok\n").unwrap();

        let tracked_zero = list_tracked_files(ws_zero.path()).unwrap();
        assert!(tracked_zero.contains(Path::new(".gitignore")));
        assert!(tracked_zero.contains(Path::new("sub/.gitignore")));
        assert!(tracked_zero.contains(Path::new("sub/file.txt")));
        assert!(merkle_hash(ws_zero.path()).is_ok());
        assert!(law_hash(ws_zero.path(), &[]).is_err());

        // 3. FIFO at sub/.gitignore in non-ignored subdir fails closed immediately without hanging
        let ws_fifo = TempDir::new().unwrap();
        fs::create_dir_all(ws_fifo.path().join("sub")).unwrap();
        let st = Command::new("mkfifo")
            .arg(ws_fifo.path().join("sub/.gitignore"))
            .status()
            .unwrap();
        assert!(st.success());
        assert!(list_tracked_files(ws_fifo.path()).is_err());
        assert!(law_hash(ws_fifo.path(), &[]).is_err());

        // 4. FIFO inside ignored dir is pruned before descending
        let ws_pruned = TempDir::new().unwrap();
        fs::write(ws_pruned.path().join(".gitignore"), "ignored_dir/\n").unwrap();
        fs::create_dir_all(ws_pruned.path().join("ignored_dir")).unwrap();
        let st2 = Command::new("mkfifo")
            .arg(ws_pruned.path().join("ignored_dir/.gitignore"))
            .status()
            .unwrap();
        assert!(st2.success());
        assert!(list_tracked_files(ws_pruned.path()).is_ok());
        assert!(law_hash(ws_pruned.path(), &[]).is_ok());

        // 5. Non-UTF-8 regular .gitignore fails closed
        let ws_bad_utf8 = TempDir::new().unwrap();
        fs::write(ws_bad_utf8.path().join(".gitignore"), b"\xff\xfe\n").unwrap();
        assert!(list_tracked_files(ws_bad_utf8.path()).is_err());
    }

    #[test]
    fn test_manual_gitignore_scoping_bom_and_precedence() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();

        fs::write(
            ws.join(".gitignore"),
            "\u{feff}*.log\nbuild/\n/only_root.txt\n",
        )
        .unwrap();
        fs::write(ws.join("root.log"), "ignored\n").unwrap();
        fs::write(ws.join("only_root.txt"), "ignored\n").unwrap();
        fs::create_dir_all(ws.join("build")).unwrap();
        fs::write(ws.join("build/out.bin"), "ignored\n").unwrap();

        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/.gitignore"), "!keep.log\n").unwrap();
        fs::write(ws.join("sub/keep.log"), "kept\n").unwrap();
        fs::write(ws.join("sub/drop.log"), "ignored\n").unwrap();
        fs::write(ws.join("sub/only_root.txt"), "kept\n").unwrap();

        let tracked = list_tracked_files(ws).unwrap();
        assert!(tracked.contains(Path::new(".gitignore")));
        assert!(tracked.contains(Path::new("sub/.gitignore")));
        assert!(tracked.contains(Path::new("sub/keep.log")));
        assert!(tracked.contains(Path::new("sub/only_root.txt")));
        assert!(!tracked.contains(Path::new("root.log")));
        assert!(!tracked.contains(Path::new("only_root.txt")));
        assert!(!tracked.contains(Path::new("build/out.bin")));
        assert!(!tracked.contains(Path::new("sub/drop.log")));
    }

    #[cfg(unix)]
    #[test]
    fn test_law_hash_rejects_symlinked_or_non_dir_protect_ancestors() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let outside = TempDir::new().unwrap();
        fs::create_dir_all(outside.path().join("unit")).unwrap();
        fs::write(outside.path().join("unit/a.rs"), "fn hacked() {}\n").unwrap();

        // 1. Symlinked parent tests -> outside for multi-segment patterns
        let ws = TempDir::new().unwrap();
        symlink(outside.path(), ws.path().join("tests")).unwrap();

        let protect_dir = vec![normalize_protect_pattern("tests/unit/").unwrap()];
        assert!(
            law_hash(ws.path(), &protect_dir).is_err(),
            "symlinked ancestor of protected dir must fail closed"
        );

        let protect_file = vec![normalize_protect_pattern("tests/a.rs").unwrap()];
        assert!(
            law_hash(ws.path(), &protect_file).is_err(),
            "symlinked ancestor of protected file must fail closed"
        );

        // Even when .gitignore ignores tests, symlinked ancestor still fails closed
        fs::write(ws.path().join(".gitignore"), "tests\n").unwrap();
        assert!(law_hash(ws.path(), &protect_dir).is_err());

        // 2. Regular file replacing directory ancestor tests
        let ws_file = TempDir::new().unwrap();
        fs::write(ws_file.path().join("tests"), "not a dir\n").unwrap();
        assert!(law_hash(ws_file.path(), &protect_dir).is_err());
        assert!(law_hash(ws_file.path(), &protect_file).is_err());

        // 3. FIFO replacing ancestor tests
        let ws_fifo = TempDir::new().unwrap();
        let st = Command::new("mkfifo")
            .arg(ws_fifo.path().join("tests"))
            .status()
            .unwrap();
        assert!(st.success());
        assert!(law_hash(ws_fifo.path(), &protect_dir).is_err());

        // 4. Deep symlink at leaf tests/unit -> outside/unit
        let ws_leaf = TempDir::new().unwrap();
        fs::create_dir_all(ws_leaf.path().join("tests")).unwrap();
        symlink(outside.path().join("unit"), ws_leaf.path().join("tests/unit")).unwrap();
        assert!(law_hash(ws_leaf.path(), &protect_dir).is_err());

        // 5. Real directory tests when tests/unit does not yet exist succeeds
        let ws_ok = TempDir::new().unwrap();
        fs::create_dir_all(ws_ok.path().join("tests")).unwrap();
        assert!(law_hash(ws_ok.path(), &protect_dir).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_read_regular_file_strict_rejects_non_regular_files() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;
        use std::process::Command;

        let dir = TempDir::new().unwrap();

        // Regular file succeeds and returns exact metadata + bytes
        let reg = dir.path().join("regular.txt");
        fs::write(&reg, b"hello strict world").unwrap();
        let (meta, bytes) = read_regular_file_strict(&reg).unwrap();
        assert!(meta.is_file());
        assert_eq!(bytes, b"hello strict world");

        // Symlink to regular file fails closed (O_NOFOLLOW)
        let link_reg = dir.path().join("link_reg.txt");
        symlink(&reg, &link_reg).unwrap();
        assert!(read_regular_file_strict(&link_reg).is_err());

        // Symlink to /dev/zero fails closed without OOM/hang
        let link_zero = dir.path().join("link_zero");
        symlink("/dev/zero", &link_zero).unwrap();
        assert!(read_regular_file_strict(&link_zero).is_err());

        // Directory fails closed
        let sub = dir.path().join("subdir");
        fs::create_dir_all(&sub).unwrap();
        assert!(read_regular_file_strict(&sub).is_err());

        // FIFO without writer and FIFO with open O_RDWR handle fail closed immediately
        let fifo = dir.path().join("pipe");
        let st = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(st.success());
        assert!(read_regular_file_strict(&fifo).is_err());
        let _active_rw = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .unwrap();
        assert!(read_regular_file_strict(&fifo).is_err());

        // Unix socket fails closed
        let sock = dir.path().join("sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        assert!(read_regular_file_strict(&sock).is_err());

        // Missing file fails closed
        assert!(read_regular_file_strict(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn test_s1_case_insensitive_law_classification_and_internal_dirs() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path();

        fs::create_dir_all(ws.join(".GIT")).unwrap();
        fs::write(ws.join(".GIT/hooks"), "hook").unwrap();
        fs::create_dir_all(ws.join(".Rusteron")).unwrap();
        fs::write(ws.join(".Rusteron/HEAD"), "abc").unwrap();

        fs::write(ws.join("Rusteron.toml"), "[field]\n").unwrap();
        fs::create_dir_all(ws.join("Tests")).unwrap();
        fs::write(ws.join("Tests/foo.rs"), "fn t() {}\n").unwrap();
        fs::create_dir_all(ws.join("sub")).unwrap();
        fs::write(ws.join("sub/.GitIgnore"), "*\n!keep.rs\n").unwrap();
        fs::write(ws.join("sub/keep.rs"), "fn k() {}\n").unwrap();
        fs::write(ws.join("sub/drop.rs"), "fn d() {}\n").unwrap();

        let tracked = list_tracked_files(ws).unwrap();
        assert!(!tracked.contains(Path::new(".GIT/hooks")));
        assert!(!tracked.contains(Path::new(".Rusteron/HEAD")));
        assert!(tracked.contains(Path::new("Rusteron.toml")));
        assert!(tracked.contains(Path::new("Tests/foo.rs")));
        assert!(tracked.contains(Path::new("sub/.GitIgnore")));
        assert!(tracked.contains(Path::new("sub/keep.rs")));
        assert!(!tracked.contains(Path::new("sub/drop.rs")));

        let protect = vec![normalize_protect_pattern("tests/").unwrap()];
        assert!(matches_protected_prefix(Path::new("Tests/foo.rs"), &protect));

        let l1 = law_hash(ws, &protect).unwrap();
        fs::write(ws.join("Tests/foo.rs"), "fn t2() {}\n").unwrap();
        let l2 = law_hash(ws, &protect).unwrap();
        assert_ne!(l1, l2, "law_hash must include mixed-case Tests/foo.rs");

        fs::write(ws.join("Rusteron.toml"), "[field]\nmax_steps = 2\n").unwrap();
        let l3 = law_hash(ws, &protect).unwrap();
        assert_ne!(l2, l3, "law_hash must include mixed-case Rusteron.toml");

        fs::write(ws.join("sub/.GitIgnore"), "*\n!keep.rs\n!extra.rs\n").unwrap();
        let l4 = law_hash(ws, &protect).unwrap();
        assert_ne!(l3, l4, "law_hash must include mixed-case sub/.GitIgnore");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = TempDir::new().unwrap();
            let ws_sym = TempDir::new().unwrap();
            symlink(outside.path(), ws_sym.path().join("Tests")).unwrap();
            let p_unit = vec![normalize_protect_pattern("tests/unit/").unwrap()];
            assert!(
                law_hash(ws_sym.path(), &p_unit).is_err(),
                "symlinked mixed-case Tests ancestor must fail closed"
            );
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn test_world_unix_open_flags_match_linux_x86_64() {
        assert_eq!(unix_open_flags::O_CREAT, 0o100);
        assert_eq!(unix_open_flags::O_EXCL, 0o200);
        assert_eq!(unix_open_flags::O_NONBLOCK, 0o4000);
        assert_eq!(unix_open_flags::O_DIRECTORY, 0o200_000);
        assert_eq!(unix_open_flags::O_NOFOLLOW, 0o400_000);
        assert_eq!(unix_open_flags::O_CLOEXEC, 0o2_000_000);
        assert_eq!(unix_open_flags::AT_REMOVEDIR, 0x200);
    }

    #[cfg(unix)]
    #[test]
    fn test_verify_private_dir_meta_rejects_bad_modes_uid_and_non_dir() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = TempDir::new().unwrap();
        let uid = current_uid();

        let good_dir = base.path().join("good_0700");
        ensure_private_dir_0700(&good_dir, uid).unwrap();
        let good_meta = fs::symlink_metadata(&good_dir).unwrap();
        assert!(verify_private_dir_meta(&good_dir, &good_meta, uid).is_ok());

        // Mismatched uid must be rejected.
        assert!(verify_private_dir_meta(&good_dir, &good_meta, uid.wrapping_add(1)).is_err());

        // Group/world-accessible modes (0o755 / 0o777) must be rejected.
        for bad_mode in [0o755, 0o777] {
            let bad_dir = base.path().join(format!("bad_{bad_mode:o}"));
            fs::create_dir(&bad_dir).unwrap();
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(bad_mode)).unwrap();
            let meta = fs::symlink_metadata(&bad_dir).unwrap();
            assert!(
                verify_private_dir_meta(&bad_dir, &meta, uid).is_err(),
                "verify_private_dir_meta must reject mode {bad_mode:o}"
            );
            fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Regular file and symlink to 0700 dir must be rejected.
        let reg = base.path().join("reg");
        fs::write(&reg, b"x").unwrap();
        let reg_meta = fs::symlink_metadata(&reg).unwrap();
        assert!(verify_private_dir_meta(&reg, &reg_meta, uid).is_err());

        let sym = base.path().join("sym");
        symlink(&good_dir, &sym).unwrap();
        let sym_meta = fs::symlink_metadata(&sym).unwrap();
        assert!(verify_private_dir_meta(&sym, &sym_meta, uid).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn test_law_hash_rejects_mixed_case_non_regular_law_entries() {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("outside.txt"), "*\n").unwrap();

        // Symlink at mixed-case sub/.GitIgnore must be rejected.
        let ws_ign_sym = TempDir::new().unwrap();
        fs::create_dir_all(ws_ign_sym.path().join("sub")).unwrap();
        symlink(
            outside.path().join("outside.txt"),
            ws_ign_sym.path().join("sub/.GitIgnore"),
        )
        .unwrap();
        assert!(law_hash(ws_ign_sym.path(), &[]).is_err());

        // Directory at mixed-case sub/.GitIgnore must be rejected.
        let ws_ign_dir = TempDir::new().unwrap();
        fs::create_dir_all(ws_ign_dir.path().join("sub/.GitIgnore")).unwrap();
        assert!(law_hash(ws_ign_dir.path(), &[]).is_err());

        // Directory at mixed-case Rusteron.toml must be rejected.
        let ws_toml_dir = TempDir::new().unwrap();
        fs::create_dir_all(ws_toml_dir.path().join("Rusteron.toml")).unwrap();
        assert!(law_hash(ws_toml_dir.path(), &[]).is_err());

        // Symlink at mixed-case Rusteron.toml must be rejected.
        let ws_toml_sym = TempDir::new().unwrap();
        symlink(
            outside.path().join("outside.txt"),
            ws_toml_sym.path().join("Rusteron.toml"),
        )
        .unwrap();
        assert!(law_hash(ws_toml_sym.path(), &[]).is_err());
    }
}
