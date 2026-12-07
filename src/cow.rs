use crate::sys::{
    current_uid, ensure_private_dir_0700, verify_private_dir_meta,
};
#[cfg(any(target_os = "macos", target_os = "ios", not(unix)))]
use crate::sys::open_regular_file_no_follow;
#[cfg(unix)]
use crate::sys::{DirHandle, LeafStat};
use crate::world::is_rusteron_dir_name;
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

static NEXT_RUN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Generates a process-wide monotonically unique run identifier.
pub fn next_run_id() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = NEXT_RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("run-{}-{}-{}", std::process::id(), millis, seq)
}

/// RAII guard for an ephemeral Copy-on-Write superposition directory (`W'`).
/// Removes its directory, unlinks its branch lock file, and prunes empty parent
/// run/workspace buckets up to `runs_root` on drop.
#[derive(Debug)]
pub struct SuperpositionGuard {
    branch_dir: PathBuf,
    runs_root: PathBuf,
    lock_path: PathBuf,
    _lock: File,
}

impl SuperpositionGuard {
    pub fn path(&self) -> &Path {
        &self.branch_dir
    }
}

fn prune_empty_parents(leaf: &Path, stop_at: &Path) {
    let mut cur = leaf.parent();
    while let Some(p) = cur {
        if p == stop_at {
            break;
        }
        if fs::remove_dir(p).is_err() {
            break;
        }
        cur = p.parent();
    }
}

fn cleanup_branch_paths(
    branch_dir: &Path,
    lock_path: &Path,
    runs_root: &Path,
    lock: Option<File>,
    remove_branch: bool,
) {
    if remove_branch {
        let _ = fs::remove_dir_all(branch_dir);
    }
    let _ = fs::remove_file(lock_path);
    drop(lock);
    prune_empty_parents(branch_dir, runs_root);
}

impl Drop for SuperpositionGuard {
    fn drop(&mut self) {
        cleanup_branch_paths(&self.branch_dir, &self.lock_path, &self.runs_root, None, true);
    }
}

fn validate_segment(segment: &str, kind: &str) -> Result<()> {
    if segment.is_empty()
        || segment == "."
        || segment == ".."
        || segment.contains(['/', '\\', '\0'])
    {
        bail!("invalid {kind} segment: {segment:?}");
    }
    let mut comps = Path::new(segment).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(os)), None) if os == OsStr::new(segment) => Ok(()),
        _ => bail!("invalid {kind} segment: {segment:?}"),
    }
}

fn dir_builder_0700(recursive: bool) -> DirBuilder {
    let mut builder = DirBuilder::new();
    builder.recursive(recursive);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
}

fn is_safe_base_dir_meta(meta: &fs::Metadata, uid: u32) -> bool {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        let mode = meta.mode();
        let owner = meta.uid();
        let private_owned = owner == uid && (mode & 0o022) == 0;
        let sticky_trusted = (mode & 0o1000) != 0 && (owner == uid || owner == 0);
        if !private_owned && !sticky_trusted {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = uid;
    true
}

fn is_safe_ancestor_meta(meta: &fs::Metadata, uid: u32) -> bool {
    if !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        let mode = meta.mode();
        let owner = meta.uid();
        let trusted_owner = owner == uid || owner == 0;
        let safe_perms = (mode & 0o022) == 0 || (mode & 0o1000) != 0;
        if !trusted_owner || !safe_perms {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = uid;
    true
}

fn check_trusted_symlink_owner(link_meta: &fs::Metadata, path: &Path, uid: u32) -> Result<()> {
    #[cfg(unix)]
    if link_meta.file_type().is_symlink() && link_meta.uid() != uid && link_meta.uid() != 0 {
        bail!(
            "refusing untrusted symlink {} owned by uid {}",
            path.display(),
            link_meta.uid()
        );
    }
    #[cfg(not(unix))]
    let _ = (link_meta, path, uid);
    Ok(())
}

fn verify_existing_ancestors_safe(path: &Path, uid: u32) -> Result<()> {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(anc) {
            Ok(link_meta) => {
                if link_meta.file_type().is_symlink() {
                    resolve_symlink_hops_trusted(anc, uid)?;
                    let canon = fs::canonicalize(anc).with_context(|| {
                        format!("resolving symlink ancestor {}", anc.display())
                    })?;
                    for canon_anc in canon.ancestors() {
                        if canon_anc.as_os_str().is_empty() {
                            continue;
                        }
                        let m = fs::metadata(canon_anc).with_context(|| {
                            format!("inspecting ancestor {}", canon_anc.display())
                        })?;
                        if !is_safe_ancestor_meta(&m, uid) {
                            bail!("refusing unsafe ancestor directory {}", canon_anc.display());
                        }
                    }
                } else if !is_safe_ancestor_meta(&link_meta, uid) {
                    bail!("refusing unsafe ancestor directory {}", anc.display());
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", anc.display())),
        }
    }
    Ok(())
}

fn normalize_no_trailing_slash(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            _ => out.push(comp.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && path.components().any(|c| matches!(c, Component::CurDir)) {
        out.push(".");
    }
    out
}

fn check_existing_private_dir(path: &Path, uid: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => verify_private_dir_meta(path, &meta, uid),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn ensure_xdg_private_dir_0700(path: &Path, uid: u32) -> Result<bool> {
    match ensure_private_dir_0700(path, uid) {
        Ok(()) => Ok(true),
        Err(err) => {
            if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(err);
            }
            Ok(false)
        }
    }
}

fn is_clean_absolute_base(path: &Path) -> bool {
    path.is_absolute()
        && !path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

fn reject_if_existing_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing symlink in cache path {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("inspecting {}", path.display())),
    }
}

fn resolve_without_creating(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("cache candidate must be absolute: {}", path.display());
    }
    let mut resolved = PathBuf::new();
    let mut missing_depth: usize = 0;

    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                if missing_depth > 0 {
                    bail!("unexpected path component in {}", path.display());
                }
                resolved.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
                missing_depth = missing_depth.saturating_sub(1);
            }
            Component::Normal(seg) => {
                resolved.push(seg);
                if missing_depth == 0 {
                    match fs::symlink_metadata(&resolved) {
                        Ok(_) => {
                            resolved = fs::canonicalize(&resolved).with_context(|| {
                                format!("canonicalizing {}", resolved.display())
                            })?;
                        }
                        Err(e) if e.kind() == ErrorKind::NotFound => {
                            missing_depth = 1;
                        }
                        Err(e) => {
                            return Err(e)
                                .with_context(|| format!("inspecting {}", resolved.display()));
                        }
                    }
                } else {
                    missing_depth += 1;
                }
            }
        }
    }

    if resolved.as_os_str().is_empty() {
        bail!("unable to resolve cache candidate {}", path.display());
    }
    Ok(resolved)
}

fn xdg_cache_base() -> Option<PathBuf> {
    let xdg = std::env::var_os("XDG_CACHE_HOME");
    let home = std::env::var_os("HOME");
    xdg_cache_base_from(xdg.as_deref(), home.as_deref())
}

fn xdg_cache_base_from(xdg: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    xdg.map(PathBuf::from)
        .filter(|p| is_clean_absolute_base(p))
        .or_else(|| {
            home.map(PathBuf::from)
                .filter(|p| is_clean_absolute_base(p))
                .map(|h| h.join(".cache"))
        })
}

fn resolve_symlink_hops_trusted(path: &Path, uid: u32) -> Result<()> {
    const MAX_SYMLINK_HOPS: usize = 40;
    if !path.is_absolute() {
        bail!("temp cache base must be absolute: {}", path.display());
    }
    let mut pending: VecDeque<PathBuf> = path
        .components()
        .map(|c| PathBuf::from(c.as_os_str()))
        .collect();
    let mut resolved = PathBuf::new();
    let mut hops = 0usize;

    while let Some(comp_pb) = pending.pop_front() {
        let Some(comp) = comp_pb.components().next() else {
            continue;
        };
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                resolved.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(seg) => {
                let cand = resolved.join(seg);
                let meta = fs::symlink_metadata(&cand)
                    .with_context(|| format!("inspecting temp base path {}", cand.display()))?;
                if meta.file_type().is_symlink() {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        bail!("too many symlink hops resolving {}", path.display());
                    }
                    check_trusted_symlink_owner(&meta, &cand, uid)?;
                    let target = fs::read_link(&cand)
                        .with_context(|| format!("reading symlink {}", cand.display()))?;
                    let mut target_comps: Vec<PathBuf> = target
                        .components()
                        .map(|c| PathBuf::from(c.as_os_str()))
                        .collect();
                    if target.is_absolute() {
                        resolved.clear();
                    }
                    while let Some(tc) = target_comps.pop() {
                        pending.push_front(tc);
                    }
                } else {
                    if !pending.is_empty() && !is_safe_ancestor_meta(&meta, uid) {
                        bail!("refusing unsafe ancestor directory {}", cand.display());
                    }
                    resolved = cand;
                }
            }
        }
    }
    Ok(())
}

fn create_dir_chain_safe(path: &Path, uid: u32, require_private_leaf: bool) -> Result<()> {
    verify_existing_ancestors_safe(path, uid)?;
    let resolved = resolve_without_creating(path)?;
    let components: Vec<_> = resolved.components().collect();
    let Some(last_idx) = components.len().checked_sub(1) else {
        bail!("refusing empty directory path {}", path.display());
    };

    let mut cur = PathBuf::new();
    for (idx, comp) in components.into_iter().enumerate() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir | Component::CurDir) {
            continue;
        }
        let is_leaf = idx == last_idx;
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match dir_builder_0700(false).create(&cur) {
                    Ok(()) => {}
                    Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {}
                    Err(ce) => {
                        return Err(ce).with_context(|| format!("creating {}", cur.display()));
                    }
                }
                fs::symlink_metadata(&cur)
                    .with_context(|| format!("inspecting {}", cur.display()))?
            }
            Err(e) => {
                return Err(e).with_context(|| format!("inspecting {}", cur.display()));
            }
        };

        if meta.file_type().is_symlink() || !meta.is_dir() {
            bail!("refusing symlink or non-directory at {}", cur.display());
        }
        if is_leaf {
            if require_private_leaf {
                verify_private_dir_meta(&cur, &meta, uid)?;
            } else if !is_safe_base_dir_meta(&meta, uid) {
                bail!("refusing unsafe directory {}", cur.display());
            }
        } else if !is_safe_ancestor_meta(&meta, uid) {
            bail!("refusing unsafe ancestor directory {}", cur.display());
        }
    }

    verify_existing_ancestors_safe(path, uid)?;
    let leaf_meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {}", path.display()))?;
    if require_private_leaf {
        verify_private_dir_meta(path, &leaf_meta, uid)?;
    } else if !is_safe_base_dir_meta(&leaf_meta, uid) {
        bail!("refusing unsafe directory {}", path.display());
    }
    Ok(())
}

fn verify_temp_base_if_exists(norm_temp: &Path, display_path: &Path, uid: u32) -> Result<bool> {
    match fs::symlink_metadata(norm_temp) {
        Ok(lm) => {
            check_trusted_symlink_owner(&lm, display_path, uid)?;
            let target_meta = if lm.file_type().is_symlink() {
                resolve_symlink_hops_trusted(norm_temp, uid)?;
                let canon = fs::canonicalize(norm_temp).with_context(|| {
                    format!("canonicalizing temp base {}", display_path.display())
                })?;
                verify_existing_ancestors_safe(&canon, uid)?;
                fs::symlink_metadata(&canon)
                    .with_context(|| format!("inspecting temp base {}", canon.display()))?
            } else {
                lm
            };
            if !is_safe_base_dir_meta(&target_meta, uid) {
                bail!("refusing unsafe temp cache base {}", display_path.display());
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspecting temp base {}", display_path.display())),
    }
}

fn try_xdg_cache_dir(
    canonical_source: &Path,
    subdir: &str,
    base: &Path,
) -> Result<Option<PathBuf>> {
    if !is_clean_absolute_base(base) {
        return Ok(None);
    }
    let norm_base = normalize_no_trailing_slash(base);
    let uid = current_uid();
    if verify_existing_ancestors_safe(&norm_base, uid).is_err() {
        return Ok(None);
    }
    match fs::symlink_metadata(&norm_base) {
        Ok(meta) if !is_safe_base_dir_meta(&meta, uid) => return Ok(None),
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(_) => return Ok(None),
    }

    let rusteron_dir = norm_base.join("rusteron");
    let candidate = rusteron_dir.join(subdir);

    // Reject symlinks along rusteron and subdir before touching disk.
    reject_if_existing_symlink(&rusteron_dir)?;
    reject_if_existing_symlink(&candidate)?;

    // Check containment without creating any directories.
    let Ok(resolved) = resolve_without_creating(&candidate) else {
        return Ok(None);
    };
    if resolved.starts_with(canonical_source) {
        return Ok(None);
    }

    let base_meta = match fs::symlink_metadata(&norm_base) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if create_dir_chain_safe(&norm_base, uid, false).is_err() {
                return Ok(None);
            }
            let Ok(m) = fs::symlink_metadata(&norm_base) else {
                return Ok(None);
            };
            m
        }
        Err(_) => return Ok(None),
    };
    if !is_safe_base_dir_meta(&base_meta, uid)
        || verify_existing_ancestors_safe(&norm_base, uid).is_err()
    {
        return Ok(None);
    }

    if !ensure_xdg_private_dir_0700(&rusteron_dir, uid)?
        || !ensure_xdg_private_dir_0700(&candidate, uid)?
    {
        return Ok(None);
    }

    let Ok(canon_cand) = fs::canonicalize(&candidate) else {
        return Ok(None);
    };
    if canon_cand.starts_with(canonical_source) {
        return Ok(None);
    }

    #[cfg(unix)]
    {
        let src_meta = fs::metadata(canonical_source)
            .with_context(|| format!("stat {}", canonical_source.display()))?;
        let cand_meta = fs::symlink_metadata(&candidate)
            .with_context(|| format!("stat {}", candidate.display()))?;
        if src_meta.dev() != cand_meta.dev() {
            return Ok(None);
        }
    }

    Ok(Some(candidate))
}

fn try_temp_cache_dir(
    canonical_source: &Path,
    subdir: &str,
    temp_base: &Path,
) -> Result<PathBuf> {
    if !is_clean_absolute_base(temp_base) {
        bail!(
            "temp cache base must be a clean absolute path: {}",
            temp_base.display()
        );
    }
    let norm_temp = normalize_no_trailing_slash(temp_base);
    let uid = current_uid();
    verify_existing_ancestors_safe(&norm_temp, uid)?;
    let temp_exists = verify_temp_base_if_exists(&norm_temp, temp_base, uid)?;

    let fallback_root = norm_temp.join(format!("rusteron-{uid}"));
    let fallback = fallback_root.join(subdir);

    check_existing_private_dir(&fallback_root, uid)?;
    check_existing_private_dir(&fallback, uid)?;
    let resolved_fb = resolve_without_creating(&fallback)?;
    if resolved_fb.starts_with(canonical_source) {
        bail!(
            "refusing temp cache directory {} inside source workspace {}",
            resolved_fb.display(),
            canonical_source.display()
        );
    }

    if !temp_exists {
        create_dir_chain_safe(&norm_temp, uid, false)
            .with_context(|| format!("creating temp base {}", temp_base.display()))?;
        if !verify_temp_base_if_exists(&norm_temp, temp_base, uid)? {
            bail!("missing temp cache base {} after creation", temp_base.display());
        }
    }
    verify_existing_ancestors_safe(&norm_temp, uid)?;

    ensure_private_dir_0700(&fallback_root, uid)?;
    ensure_private_dir_0700(&fallback, uid)?;

    let canon_fb = fs::canonicalize(&fallback)
        .with_context(|| format!("canonicalizing temp cache dir {}", fallback.display()))?;
    if canon_fb.starts_with(canonical_source) {
        bail!(
            "refusing temp cache directory {} inside source workspace {}",
            canon_fb.display(),
            canonical_source.display()
        );
    }

    Ok(fallback)
}

/// Resolves and validates the `rusteron` `subdir` cache directory for `source`,
/// preferring `XDG_CACHE_HOME` (or `.cache` under `HOME`) when absolute, external to
/// `source`, writable, and on the same `st_dev`, otherwise falling back to a private
/// `0700` per-UID directory under `std::env::temp_dir()`.
pub fn resolve_cache_dir(source: &Path, subdir: &str) -> Result<PathBuf> {
    let xdg_base = xdg_cache_base();
    let temp_base = std::env::temp_dir();
    resolve_cache_dir_with_bases(source, subdir, xdg_base.as_deref(), &temp_base)
}

fn resolve_cache_dir_with_bases(
    source: &Path,
    subdir: &str,
    xdg_base: Option<&Path>,
    temp_base: &Path,
) -> Result<PathBuf> {
    validate_segment(subdir, "cache subdir")?;
    let canonical_source = fs::canonicalize(source)
        .with_context(|| format!("canonicalizing source workspace {}", source.display()))?;

    if let Some(base) = xdg_base
        && let Some(candidate) = try_xdg_cache_dir(&canonical_source, subdir, base)?
    {
        return Ok(candidate);
    }

    try_temp_cache_dir(&canonical_source, subdir, temp_base)
}

fn is_valid_private_dir(path: &Path, uid: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| verify_private_dir_meta(path, &m, uid).is_ok())
}

/// Returns all existing, validated cache roots for `subdir` (both XDG and temp fallback)
/// without creating any directories.
pub fn all_cache_roots(subdir: &str) -> Result<Vec<PathBuf>> {
    let xdg_base = xdg_cache_base();
    let temp_base = std::env::temp_dir();
    all_cache_roots_with_bases(subdir, xdg_base.as_deref(), &temp_base)
}

fn all_cache_roots_with_bases(
    subdir: &str,
    xdg_base: Option<&Path>,
    temp_base: &Path,
) -> Result<Vec<PathBuf>> {
    validate_segment(subdir, "cache subdir")?;

    let uid = current_uid();
    let mut roots = Vec::new();
    let mut seen_canonical = HashSet::new();

    if let Some(base) = xdg_base
        && is_clean_absolute_base(base)
    {
        let norm_base = normalize_no_trailing_slash(base);
        if verify_existing_ancestors_safe(&norm_base, uid).is_ok()
            && fs::symlink_metadata(&norm_base).is_ok_and(|m| is_safe_base_dir_meta(&m, uid))
        {
            let rusteron_dir = norm_base.join("rusteron");
            let cand = rusteron_dir.join(subdir);
            if is_valid_private_dir(&rusteron_dir, uid)
                && is_valid_private_dir(&cand, uid)
                && let Ok(canon) = fs::canonicalize(&cand)
                && seen_canonical.insert(canon)
            {
                roots.push(cand);
            }
        }
    }

    if is_clean_absolute_base(temp_base) {
        let norm_temp = normalize_no_trailing_slash(temp_base);
        if verify_existing_ancestors_safe(&norm_temp, uid).is_ok()
            && verify_temp_base_if_exists(&norm_temp, temp_base, uid).unwrap_or(false)
        {
            let fb_root = norm_temp.join(format!("rusteron-{uid}"));
            let fb = fb_root.join(subdir);
            if is_valid_private_dir(&fb_root, uid)
                && is_valid_private_dir(&fb, uid)
                && let Ok(canon) = fs::canonicalize(&fb)
                && seen_canonical.insert(canon)
            {
                roots.push(fb);
            }
        }
    }

    Ok(roots)
}

fn ensure_dst_absent(dst_path: &Path) -> Result<()> {
    match fs::symlink_metadata(dst_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Ok(_) => bail!(
            "refusing to overwrite existing destination {}",
            dst_path.display()
        ),
        Err(e) => Err(e).with_context(|| format!("inspecting {}", dst_path.display())),
    }
}

fn open_new_dst_file(dst_path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        opts.mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32);
    }
    opts.open(dst_path)
        .with_context(|| format!("creating clone destination {}", dst_path.display()))
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
static REFLINK_SUPPORT: OnceLock<Mutex<BTreeMap<(u64, u64), bool>>> = OnceLock::new();

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn should_try_reflink(src_dev: u64, dst_dev: u64) -> bool {
    let cache = REFLINK_SUPPORT.get_or_init(|| Mutex::new(BTreeMap::new()));
    cache
        .lock()
        .ok()
        .and_then(|map| map.get(&(src_dev, dst_dev)).copied())
        .unwrap_or(true)
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(target_arch = "sparc", target_arch = "sparc64"))
))]
fn record_reflink_outcome(src_dev: u64, dst_dev: u64, err: Option<&std::io::Error>) {
    let Some(err) = err else {
        let cache = REFLINK_SUPPORT.get_or_init(|| Mutex::new(BTreeMap::new()));
        if let Ok(mut map) = cache.lock() {
            map.insert((src_dev, dst_dev), true);
        }
        return;
    };
    let unsupported = matches!(err.kind(), ErrorKind::Unsupported)
        || err.raw_os_error().is_some_and(|code| {
            matches!(
                rustix::io::Errno::from_raw_os_error(code),
                rustix::io::Errno::OPNOTSUPP
                    | rustix::io::Errno::XDEV
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::INVAL
            )
        });
    if unsupported {
        let cache = REFLINK_SUPPORT.get_or_init(|| Mutex::new(BTreeMap::new()));
        if let Ok(mut map) = cache.lock() {
            map.insert((src_dev, dst_dev), false);
        }
    }
}

fn clone_regular_file_fd(
    src_file: &mut File,
    src_dev: u64,
    src_path: &Path,
    dst_path: &Path,
    perms: fs::Permissions,
    modified: Option<SystemTime>,
) -> Result<()> {
    #[cfg(not(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    )))]
    let _ = src_dev;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        match reflink_copy::reflink_file_to_path(src_file, dst_path) {
            Ok(()) => {
                let res = (|| -> Result<()> {
                    let (dst_file, _) = open_regular_file_no_follow(dst_path)?;
                    if let Some(mtime) = modified {
                        let _ = dst_file.set_modified(mtime);
                    }
                    dst_file
                        .set_permissions(perms)
                        .with_context(|| format!("setting permissions on {}", dst_path.display()))
                })();
                if res.is_err() {
                    let _ = fs::remove_file(dst_path);
                }
                return res;
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::AlreadyExists | ErrorKind::PermissionDenied
                ) =>
            {
                return Err(err).with_context(|| {
                    format!("reflink {} -> {}", src_path.display(), dst_path.display())
                });
            }
            Err(_) => {}
        }
    }

    let mut dst_file = open_new_dst_file(dst_path)?;
    let write_res = (|| -> Result<()> {
        #[cfg(all(
            any(target_os = "linux", target_os = "android"),
            not(any(target_arch = "sparc", target_arch = "sparc64"))
        ))]
        let reflinked = {
            let dst_dev = dst_file.metadata().map(|m| m.dev()).unwrap_or(u64::MAX);
            if should_try_reflink(src_dev, dst_dev) {
                match reflink_copy::reflink_file(src_file, &dst_file) {
                    Ok(()) => {
                        record_reflink_outcome(src_dev, dst_dev, None);
                        true
                    }
                    Err(e) => {
                        record_reflink_outcome(src_dev, dst_dev, Some(&e));
                        false
                    }
                }
            } else {
                false
            }
        };
        #[cfg(not(all(
            any(target_os = "linux", target_os = "android"),
            not(any(target_arch = "sparc", target_arch = "sparc64"))
        )))]
        let reflinked = false;

        if !reflinked {
            std::io::copy(src_file, &mut dst_file).with_context(|| {
                format!("copying {} -> {}", src_path.display(), dst_path.display())
            })?;
        }
        if let Some(mtime) = modified {
            let _ = dst_file.set_modified(mtime);
        }
        dst_file
            .set_permissions(perms)
            .with_context(|| format!("setting permissions on {}", dst_path.display()))?;
        Ok(())
    })();
    if write_res.is_err() {
        drop(dst_file);
        let _ = fs::remove_file(dst_path);
    }
    write_res
}

/// Pure-Rust recursive CoW clone using fd-pinned `reflink_file`/`reflink_file_to_path`
/// with automatic byte-copy fallback elsewhere; zero shell subprocesses.
/// Skips ".rusteron" entries (ASCII case-insensitively), clones symlinks non-dereferencing,
/// and safely skips special files without opening them.
pub fn clone_tree_cow(src: &Path, dst: &Path) -> Result<()> {
    if dst.as_os_str().is_empty() {
        bail!("clone destination must not be empty");
    }
    if dst.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("refusing parent traversal in clone destination {}", dst.display());
    }

    let canonical_src = fs::canonicalize(src)
        .with_context(|| format!("canonicalizing clone source {}", src.display()))?;
    #[cfg(unix)]
    let src_root = DirHandle::open_root(&canonical_src)?;
    #[cfg(not(unix))]
    if !fs::metadata(&canonical_src)
        .with_context(|| format!("inspecting clone source {}", canonical_src.display()))?
        .is_dir()
    {
        bail!("clone source {} is not a directory", src.display());
    }

    let abs_dst = if dst.is_absolute() {
        dst.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolving current working directory")?
            .join(dst)
    };
    if abs_dst.components().any(|c| matches!(c, Component::ParentDir)) {
        bail!("refusing parent traversal in clone destination {}", dst.display());
    }
    let norm_dst = normalize_no_trailing_slash(&abs_dst);

    if let Ok(m) = fs::symlink_metadata(&norm_dst)
        && (m.file_type().is_symlink() || !m.is_dir())
    {
        bail!("refusing non-directory clone destination {}", dst.display());
    }

    let resolved_dst = resolve_without_creating(&norm_dst)?;
    if resolved_dst.starts_with(&canonical_src) || canonical_src.starts_with(&resolved_dst) {
        bail!(
            "refusing overlapping clone destination {} and source {}",
            resolved_dst.display(),
            canonical_src.display()
        );
    }

    let uid = current_uid();
    create_dir_chain_safe(&norm_dst, uid, true)?;

    let canonical_dst = fs::canonicalize(&norm_dst)
        .with_context(|| format!("canonicalizing clone destination {}", dst.display()))?;
    if canonical_dst.starts_with(&canonical_src) || canonical_src.starts_with(&canonical_dst) {
        bail!(
            "refusing overlapping clone destination {} and source {}",
            canonical_dst.display(),
            canonical_src.display()
        );
    }
    let dst_meta = fs::symlink_metadata(&canonical_dst)
        .with_context(|| format!("inspecting clone destination {}", canonical_dst.display()))?;
    verify_private_dir_meta(&canonical_dst, &dst_meta, uid)?;

    #[cfg(unix)]
    {
        clone_tree_cow_inner(&src_root, &canonical_src, &canonical_dst, uid)
    }
    #[cfg(not(unix))]
    {
        clone_tree_cow_inner(&canonical_src, &canonical_dst, uid)
    }
}

#[cfg(unix)]
fn clone_tree_cow_inner(
    src_dir: &DirHandle,
    src_display: &Path,
    dst: &Path,
    uid: u32,
) -> Result<()> {
    let names = src_dir
        .read_dir_names()
        .with_context(|| format!("reading pinned directory {}", src_display.display()))?;

    for name in names {
        if is_rusteron_dir_name(&name) {
            continue;
        }
        let src_path = src_display.join(&name);
        let dst_path = dst.join(&name);

        match src_dir.stat_leaf(&name)? {
            LeafStat::Symlink => {
                let target = src_dir.readlink_leaf(&name)?;
                ensure_dst_absent(&dst_path)?;
                std::os::unix::fs::symlink(&target, &dst_path).with_context(|| {
                    format!(
                        "creating symlink {} -> {}",
                        dst_path.display(),
                        target.display()
                    )
                })?;
            }
            LeafStat::Dir { .. } => {
                let child_dir = src_dir
                    .open_subdir(&name)
                    .with_context(|| format!("opening source directory {}", src_path.display()))?;
                ensure_private_dir_0700(&dst_path, uid)?;
                clone_tree_cow_inner(&child_dir, &src_path, &dst_path, uid)?;
            }
            LeafStat::RegularFile { .. } => {
                let (mut src_file, fd_meta) = src_dir.open_regular_leaf(&name)?;
                ensure_dst_absent(&dst_path)?;
                let perms = fs::Permissions::from_mode(fd_meta.mode() & 0o777);
                let modified = fd_meta.modified().ok();
                let src_dev = fd_meta.dev();
                clone_regular_file_fd(&mut src_file, src_dev, &src_path, &dst_path, perms, modified)?;
            }
            LeafStat::Special => {
                // Special files (FIFOs, sockets, devices) are safely skipped without opening.
            }
            LeafStat::NotFound => {
                bail!("source entry {} vanished during clone", src_path.display());
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn clone_tree_cow_inner(src: &Path, dst: &Path, uid: u32) -> Result<()> {
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        if is_rusteron_dir_name(&entry.file_name()) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("stat {}", src_path.display()))?;

        if meta.file_type().is_symlink() {
            let _ = dst_path;
            bail!("symlink cloning requires Unix");
        } else if meta.is_dir() {
            ensure_private_dir_0700(&dst_path, uid)?;
            clone_tree_cow_inner(&src_path, &dst_path, uid)?;
        } else if meta.is_file() {
            ensure_dst_absent(&dst_path)?;
            let (mut src_file, fd_meta) = open_regular_file_no_follow(&src_path)?;
            let perms = fd_meta.permissions();
            let modified = fd_meta.modified().ok();
            clone_regular_file_fd(&mut src_file, 0, &src_path, &dst_path, perms, modified)?;
        }
    }
    Ok(())
}

const MAX_BRANCH_LOCK_ATTEMPTS: usize = 256;

fn is_not_found_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| io_err.kind() == ErrorKind::NotFound)
    })
}

fn open_and_lock_branch(lock_path: &Path) -> Result<Option<File>> {
    match fs::symlink_metadata(lock_path) {
        Ok(m) if !m.is_file() => {
            bail!(
                "refusing non-regular branch lock file {}",
                lock_path.display()
            );
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", lock_path.display())),
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        opts.mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }

    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("opening branch lock {}", lock_path.display()));
        }
    };
    let fd_meta = file
        .metadata()
        .with_context(|| format!("stat branch lock {}", lock_path.display()))?;
    if !fd_meta.is_file() {
        bail!(
            "opened branch lock {} is not a regular file",
            lock_path.display()
        );
    }
    file.lock()
        .with_context(|| format!("acquiring branch lock {}", lock_path.display()))?;

    let path_meta = match fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("verifying branch lock {}", lock_path.display()));
        }
    };
    if !path_meta.is_file() {
        bail!(
            "refusing non-regular branch lock file {}",
            lock_path.display()
        );
    }
    #[cfg(unix)]
    if path_meta.dev() != fd_meta.dev() || path_meta.ino() != fd_meta.ino() {
        return Ok(None);
    }

    Ok(Some(file))
}

fn acquire_branch_lock(
    short_dir: &Path,
    run_dir: &Path,
    branch_dir: &Path,
    lock_path: &Path,
    runs_root: &Path,
    uid: u32,
) -> Result<File> {
    for attempt in 0..MAX_BRANCH_LOCK_ATTEMPTS {
        let has_more_attempts = attempt + 1 < MAX_BRANCH_LOCK_ATTEMPTS;
        let dir_res = ensure_private_dir_0700(short_dir, uid)
            .and_then(|_| ensure_private_dir_0700(run_dir, uid));
        if let Err(err) = dir_res {
            if is_not_found_error(&err) && has_more_attempts {
                if attempt >= 8 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                } else {
                    std::thread::yield_now();
                }
                continue;
            }
            return Err(err);
        }

        match open_and_lock_branch(lock_path) {
            Ok(Some(f)) => return Ok(f),
            Ok(None) if has_more_attempts => {
                if attempt >= 8 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                } else {
                    std::thread::yield_now();
                }
                continue;
            }
            Ok(None) => {
                prune_empty_parents(branch_dir, runs_root);
                bail!(
                    "exhausted {MAX_BRANCH_LOCK_ATTEMPTS} attempts acquiring branch lock {}",
                    lock_path.display()
                );
            }
            Err(err) if is_not_found_error(&err) && has_more_attempts => {
                if attempt >= 8 {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                } else {
                    std::thread::yield_now();
                }
                continue;
            }
            Err(err) => {
                prune_empty_parents(branch_dir, runs_root);
                return Err(err);
            }
        }
    }
    unreachable!("loop always returns within MAX_BRANCH_LOCK_ATTEMPTS")
}

/// Clones `source` into an isolated superposition directory using pure-Rust `reflink_or_copy`
/// while holding an exclusive per-branch file lock.
pub fn create_superposition(
    source: &Path,
    ws_hash: &str,
    run_id: &str,
    label: &str,
) -> Result<SuperpositionGuard> {
    validate_segment(ws_hash, "ws_hash")?;
    let short_hash: String = ws_hash.chars().take(12).collect();
    validate_segment(run_id, "run_id")?;
    validate_segment(label, "label")?;

    let canonical_source = fs::canonicalize(source)
        .with_context(|| format!("canonicalizing source workspace {}", source.display()))?;
    let runs_root = resolve_cache_dir(&canonical_source, "runs")?;
    let uid = current_uid();

    let short_dir = runs_root.join(&short_hash);
    let run_dir = short_dir.join(run_id);
    let branch_dir = run_dir.join(label);
    let lock_path = run_dir.join(format!("{label}.lock"));
    let lock = acquire_branch_lock(
        &short_dir,
        &run_dir,
        &branch_dir,
        &lock_path,
        &runs_root,
        uid,
    )?;

    let resolved_branch = match resolve_without_creating(&branch_dir) {
        Ok(p) => p,
        Err(err) => {
            cleanup_branch_paths(&branch_dir, &lock_path, &runs_root, Some(lock), false);
            return Err(err);
        }
    };
    let canon_existing_branch = fs::symlink_metadata(&branch_dir)
        .ok()
        .filter(|m| !m.file_type().is_symlink() && m.is_dir())
        .and_then(|_| fs::canonicalize(&branch_dir).ok());
    let overlaps = branch_dir.starts_with(&canonical_source)
        || canonical_source.starts_with(&branch_dir)
        || resolved_branch.starts_with(&canonical_source)
        || canonical_source.starts_with(&resolved_branch)
        || canon_existing_branch
            .as_ref()
            .is_some_and(|c| c.starts_with(&canonical_source) || canonical_source.starts_with(c));
    if overlaps {
        cleanup_branch_paths(&branch_dir, &lock_path, &runs_root, Some(lock), false);
        bail!(
            "refusing overlapping branch directory {} and source {}",
            resolved_branch.display(),
            canonical_source.display()
        );
    }

    match fs::symlink_metadata(&branch_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                cleanup_branch_paths(&branch_dir, &lock_path, &runs_root, Some(lock), false);
                bail!(
                    "refusing symlink or non-directory at branch path {}",
                    branch_dir.display()
                );
            }
            if let Err(err) = fs::remove_dir_all(&branch_dir) {
                cleanup_branch_paths(&branch_dir, &lock_path, &runs_root, Some(lock), false);
                return Err(err)
                    .with_context(|| format!("removing stale branch {}", branch_dir.display()));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            cleanup_branch_paths(&branch_dir, &lock_path, &runs_root, Some(lock), false);
            return Err(e).with_context(|| format!("stat {}", branch_dir.display()));
        }
    }

    if let Err(err) = clone_tree_cow(&canonical_source, &branch_dir) {
        cleanup_branch_paths(&branch_dir, &lock_path, &runs_root, Some(lock), true);
        return Err(err);
    }

    Ok(SuperpositionGuard {
        branch_dir,
        runs_root,
        lock_path,
        _lock: lock,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::TryLockError;
    use tempfile::TempDir;

    fn private_temp_dir() -> TempDir {
        let dir = TempDir::new().unwrap();
        #[cfg(unix)]
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        unsafe extern "C" {
            fn mkfifo(pathname: *const std::ffi::c_char, mode: u32) -> i32;
        }
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path buffer.
        let rc = unsafe { mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed for {}", path.display());
    }

    #[test]
    fn test_superposition_isolates_writes_and_cleans_up_on_drop() {
        let ws = private_temp_dir();
        fs::write(ws.path().join("hello.txt"), "world\n").unwrap();

        let branch_path: PathBuf;
        let lock_path: PathBuf;
        {
            let guard = create_superposition(ws.path(), "abcdef123456", "run1", "b1").unwrap();
            branch_path = guard.path().to_path_buf();
            lock_path = branch_path.parent().unwrap().join("b1.lock");
            assert!(branch_path.join("hello.txt").exists());
            assert!(lock_path.is_file());

            fs::write(branch_path.join("hello.txt"), "mutated\n").unwrap();
            assert_eq!(
                fs::read_to_string(ws.path().join("hello.txt")).unwrap(),
                "world\n"
            );
        }
        assert!(
            !branch_path.exists(),
            "superposition dir must be deleted on drop"
        );
        assert!(!lock_path.exists(), "branch lock file must be unlinked on drop");
    }

    #[test]
    fn test_same_dev_prefers_xdg_cache_root() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let cache = base.path().join("cache");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&cache).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();

        let resolved =
            resolve_cache_dir_with_bases(&src, "runs", Some(&cache), &fallback).unwrap();
        assert_eq!(resolved, cache.join("rusteron").join("runs"));
        #[cfg(unix)]
        {
            let root_meta = fs::symlink_metadata(cache.join("rusteron")).unwrap();
            let sub_meta = fs::symlink_metadata(&resolved).unwrap();
            assert_eq!(root_meta.mode() & 0o777, 0o700);
            assert_eq!(sub_meta.mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn test_next_run_id_is_monotonic_and_unique_across_threads() {
        let handles: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(|| (0..50).map(|_| next_run_id()).collect::<Vec<_>>()))
            .collect();
        let mut seen = HashSet::new();
        let prefix = format!("run-{}-", std::process::id());
        for h in handles {
            for id in h.join().unwrap() {
                assert!(id.starts_with(&prefix), "unexpected prefix in {id}");
                assert!(validate_segment(&id, "run_id").is_ok(), "invalid run_id {id}");
                assert!(seen.insert(id), "duplicate run_id generated");
            }
        }
        assert_eq!(seen.len(), 200);
    }

    #[test]
    fn test_validate_segment_rejects_traversal_and_invalid_components() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "/abs", "../escape", "sub/.."] {
            assert!(
                validate_segment(bad, "test").is_err(),
                "expected segment {bad:?} to be rejected"
            );
        }
        for good in ["runs", "sessions", "step-1-branch-1", "abcdef123456", "b1.v2"] {
            assert!(
                validate_segment(good, "test").is_ok(),
                "expected segment {good:?} to be accepted"
            );
        }
    }

    #[test]
    fn test_resolve_cache_dir_rejects_invalid_subdir() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let cache = base.path().join("cache");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&cache).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();

        for bad in ["", ".", "..", "../runs", "a/b", "a\\b", "a\0b"] {
            assert!(
                resolve_cache_dir_with_bases(&src, bad, Some(&cache), &fallback).is_err(),
                "expected subdir {bad:?} to fail"
            );
        }
    }

    #[test]
    fn test_resolve_cache_dir_skips_relative_and_contained_xdg_without_creating_dirs() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();

        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");

        // Relative XDG base must be skipped cleanly
        let rel = Path::new("relative_xdg_cache");
        let res_rel = resolve_cache_dir_with_bases(&src, "runs", Some(rel), &fallback).unwrap();
        assert_eq!(res_rel, expected_fb);

        // XDG inside source workspace must be skipped BEFORE creating any directory
        let nested_xdg = src.join("nested_cache");
        let res_nested =
            resolve_cache_dir_with_bases(&src, "runs", Some(&nested_xdg), &fallback).unwrap();
        assert_eq!(res_nested, expected_fb);
        assert!(
            !nested_xdg.exists(),
            "contained XDG candidate must be skipped without creating directories"
        );

        // XDG with parent traversal back into source must be skipped BEFORE creating dirs
        let traversal_xdg = src.join("nonexistent_sub").join("..").join("trav_cache");
        let res_trav =
            resolve_cache_dir_with_bases(&src, "runs", Some(&traversal_xdg), &fallback).unwrap();
        assert_eq!(res_trav, expected_fb);
        assert!(!src.join("nonexistent_sub").exists());
        assert!(!src.join("trav_cache").exists());

        // XDG equal to source workspace must be skipped BEFORE creating rusteron dir
        let res_eq = resolve_cache_dir_with_bases(&src, "runs", Some(&src), &fallback).unwrap();
        assert_eq!(res_eq, expected_fb);
        assert!(!src.join("rusteron").exists());

        // Symlinked XDG base pointing inside source must be skipped BEFORE creating dirs
        #[cfg(unix)]
        {
            let inner = src.join("inner_target");
            fs::create_dir_all(&inner).unwrap();
            let link_xdg = base.path().join("xdg_link_into_src");
            std::os::unix::fs::symlink(&inner, &link_xdg).unwrap();
            let res_link =
                resolve_cache_dir_with_bases(&src, "runs", Some(&link_xdg), &fallback).unwrap();
            assert_eq!(res_link, expected_fb);
            assert!(!inner.join("rusteron").exists());
        }
    }

    #[test]
    fn test_resolve_cache_dir_falls_back_when_xdg_none_or_unwritable() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();

        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("sessions");

        let res_none = resolve_cache_dir_with_bases(&src, "sessions", None, &fallback).unwrap();
        assert_eq!(res_none, expected_fb);

        // XDG base beneath a regular file is unwritable/non-directory -> clean fallback
        let blocker_file = base.path().join("not_a_dir");
        fs::write(&blocker_file, b"x").unwrap();
        let bad_xdg = blocker_file.join("cache");
        let res_file =
            resolve_cache_dir_with_bases(&src, "sessions", Some(&bad_xdg), &fallback).unwrap();
        assert_eq!(res_file, expected_fb);

        #[cfg(unix)]
        if current_uid() != 0 {
            let ro_xdg = base.path().join("ro_xdg");
            dir_builder_0700(true).create(&ro_xdg).unwrap();
            fs::set_permissions(&ro_xdg, fs::Permissions::from_mode(0o500)).unwrap();
            let res_ro =
                resolve_cache_dir_with_bases(&src, "sessions", Some(&ro_xdg), &fallback).unwrap();
            assert_eq!(res_ro, expected_fb);
            fs::set_permissions(&ro_xdg, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_resolve_cache_dir_fails_closed_on_symlinks_and_insecure_temp() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let xdg = base.path().join("xdg");
        let fallback = base.path().join("fallback");
        let target = base.path().join("target");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&xdg).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();
        dir_builder_0700(true).create(&target).unwrap();

        // Symlinked XDG rusteron dir must fail closed (never fail open or bypass)
        std::os::unix::fs::symlink(&target, xdg.join("rusteron")).unwrap();
        assert!(resolve_cache_dir_with_bases(&src, "runs", Some(&xdg), &fallback).is_err());
        fs::remove_file(xdg.join("rusteron")).unwrap();

        // Dangling symlink at XDG subdir must fail closed
        dir_builder_0700(true).create(xdg.join("rusteron")).unwrap();
        std::os::unix::fs::symlink(base.path().join("missing"), xdg.join("rusteron/runs")).unwrap();
        assert!(resolve_cache_dir_with_bases(&src, "runs", Some(&xdg), &fallback).is_err());

        // Symlinked temp rusteron-{uid} must fail closed
        let uid_dir = fallback.join(format!("rusteron-{}", current_uid()));
        std::os::unix::fs::symlink(&target, &uid_dir).unwrap();
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &fallback).is_err());
        fs::remove_file(&uid_dir).unwrap();

        // Group/world-accessible temp rusteron-{uid} (0755) must fail closed
        fs::create_dir_all(&uid_dir).unwrap();
        fs::set_permissions(&uid_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &fallback).is_err());

        // Fix uid_dir to 0700, make subdir a dangling symlink -> must fail closed
        fs::set_permissions(&uid_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sub_dir = uid_dir.join("runs");
        std::os::unix::fs::symlink(base.path().join("missing"), &sub_dir).unwrap();
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &fallback).is_err());
        fs::remove_file(&sub_dir).unwrap();

        // Make subdir 0755 -> must still fail closed
        fs::create_dir_all(&sub_dir).unwrap();
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &fallback).is_err());

        // Temp fallback inside source workspace must fail closed without creating dirs
        let temp_inside = src.join("tmp");
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &temp_inside).is_err());
        assert!(!temp_inside.exists());
    }

    #[test]
    fn test_all_cache_roots_filters_invalid_and_does_not_create() {
        let base = private_temp_dir();
        let xdg = base.path().join("xdg");
        let temp = base.path().join("temp");
        dir_builder_0700(true).create(&xdg).unwrap();
        dir_builder_0700(true).create(&temp).unwrap();

        assert!(all_cache_roots_with_bases("../bad", Some(&xdg), &temp).is_err());

        // Non-existent dirs: returns empty and creates nothing
        let empty = all_cache_roots_with_bases("runs", Some(&xdg), &temp).unwrap();
        assert!(empty.is_empty());
        assert!(!xdg.join("rusteron").exists());
        assert!(!temp.join(format!("rusteron-{}", current_uid())).exists());

        // Create valid XDG (0700) and insecure temp -> only XDG returned
        let xdg_rusteron = xdg.join("rusteron");
        let xdg_runs = xdg_rusteron.join("runs");
        dir_builder_0700(true).create(&xdg_runs).unwrap();

        let uid_dir = temp.join(format!("rusteron-{}", current_uid()));
        let fb_runs = uid_dir.join("runs");
        dir_builder_0700(true).create(&fb_runs).unwrap();

        #[cfg(unix)]
        {
            fs::set_permissions(&xdg_rusteron, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&xdg_runs, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&uid_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let only_xdg = all_cache_roots_with_bases("runs", Some(&xdg), &temp).unwrap();
            assert_eq!(only_xdg, vec![xdg_runs.clone()]);

            // Fix temp perms to 0700 -> both returned
            fs::set_permissions(&uid_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&fb_runs, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let both = all_cache_roots_with_bases("runs", Some(&xdg), &temp).unwrap();
        assert_eq!(both, vec![xdg_runs.clone(), fb_runs.clone()]);

        // Relative XDG base is ignored
        let rel_only_fb =
            all_cache_roots_with_bases("runs", Some(Path::new("rel/cache")), &temp).unwrap();
        assert_eq!(rel_only_fb.len(), 1);

        // Symlinked XDG subdir is excluded
        #[cfg(unix)]
        {
            let link_xdg = base.path().join("link_xdg");
            dir_builder_0700(true)
                .create(link_xdg.join("rusteron"))
                .unwrap();
            std::os::unix::fs::symlink(&xdg_runs, link_xdg.join("rusteron").join("runs")).unwrap();
            let filtered = all_cache_roots_with_bases("runs", Some(&link_xdg), &temp).unwrap();
            assert_eq!(filtered, vec![fb_runs]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_clone_tree_cow_skips_rusteron_preserves_symlinks_modes_and_skips_fifo() {
        let base = private_temp_dir();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        fs::create_dir_all(src.join(".rusteron/objects")).unwrap();
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join(".rusteron/objects/secret.json"), "{}").unwrap();
        fs::write(src.join("nested/script.sh"), "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(src.join("nested/script.sh"), fs::Permissions::from_mode(0o755))
            .unwrap();
        std::os::unix::fs::symlink("script.sh", src.join("nested/link.sh")).unwrap();
        std::os::unix::fs::symlink("missing_target", src.join("dangling")).unwrap();
        make_fifo(&src.join("pipe.fifo"));

        clone_tree_cow(&src, &dst).unwrap();

        assert!(!dst.join(".rusteron").exists(), ".rusteron must be skipped");
        assert!(!dst.join("pipe.fifo").exists(), "FIFO must be skipped");

        let copied_script = dst.join("nested/script.sh");
        assert_eq!(
            fs::symlink_metadata(&copied_script).unwrap().mode() & 0o777,
            0o755
        );
        let link_meta = fs::symlink_metadata(dst.join("nested/link.sh")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(dst.join("nested/link.sh")).unwrap(),
            PathBuf::from("script.sh")
        );
        let dangling_meta = fs::symlink_metadata(dst.join("dangling")).unwrap();
        assert!(dangling_meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(dst.join("dangling")).unwrap(),
            PathBuf::from("missing_target")
        );
    }

    #[test]
    fn test_clone_tree_cow_skips_mixed_case_rusteron_dir() {
        let base = private_temp_dir();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        fs::create_dir_all(src.join(".Rusteron/objects")).unwrap();
        fs::create_dir_all(src.join(".RUSTERON")).unwrap();
        fs::write(src.join(".Rusteron/objects/secret.json"), "{}").unwrap();
        fs::write(src.join(".RUSTERON/HEAD"), "deadbeef\n").unwrap();
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/main.rs"), "pub fn ok() {}\n").unwrap();

        clone_tree_cow(&src, &dst).unwrap();

        assert!(!dst.join(".Rusteron").exists());
        assert!(!dst.join(".RUSTERON").exists());
        assert_eq!(
            fs::read_to_string(dst.join("sub/main.rs")).unwrap(),
            "pub fn ok() {}\n"
        );
    }

    #[test]
    fn test_create_superposition_validates_segments_holds_lock_and_prunes_parents() {
        let base = private_temp_dir();
        let ws = base.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "hello\n").unwrap();

        // Reject traversal in ws_hash, run_id, and label
        assert!(create_superposition(&ws, "../evil", "run1", "b1").is_err());
        assert!(create_superposition(&ws, "abcdef123456", "../evil", "b1").is_err());
        assert!(create_superposition(&ws, "abcdef123456", "run1", "../evil").is_err());
        assert!(create_superposition(&ws, "abcdef123456", "run1", "").is_err());
        assert!(create_superposition(&ws, "abcdef123456/../../x", "run1", "b1").is_err());

        let run_id = next_run_id();
        let branch_dir: PathBuf;
        let run_dir: PathBuf;
        let short_dir: PathBuf;
        let lock_path: PathBuf;
        {
            let guard = create_superposition(&ws, "deadbeef12345678", &run_id, "b1").unwrap();
            branch_dir = guard.path().to_path_buf();
            run_dir = branch_dir.parent().unwrap().to_path_buf();
            short_dir = run_dir.parent().unwrap().to_path_buf();
            lock_path = run_dir.join("b1.lock");

            assert!(branch_dir.join("a.txt").exists());
            assert!(lock_path.is_file());

            // Lock must be exclusively held while SuperpositionGuard is alive
            let probe = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            assert!(matches!(probe.try_lock(), Err(TryLockError::WouldBlock)));
        }

        assert!(!branch_dir.exists());
        assert!(!lock_path.exists());
        assert!(!run_dir.exists(), "empty run_dir must be pruned on drop");
        assert!(!short_dir.exists(), "empty short_dir must be pruned on drop");
    }

    #[cfg(unix)]
    #[test]
    fn test_create_superposition_rejects_symlink_lock_and_cleans_up_on_clone_failure() {
        let base = private_temp_dir();
        let ws = base.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("a.txt"), "ok\n").unwrap();

        let canonical_ws = fs::canonicalize(&ws).unwrap();
        let runs_root = resolve_cache_dir(&canonical_ws, "runs").unwrap();
        let ws_hash = "cafe12345678";
        let run_id = next_run_id();
        let run_dir = runs_root.join(ws_hash).join(&run_id);
        dir_builder_0700(true).create(&run_dir).unwrap();

        // Pre-plant a symlink at lock path -> must fail closed
        let lock_path = run_dir.join("b1.lock");
        std::os::unix::fs::symlink(ws.join("a.txt"), &lock_path).unwrap();
        assert!(create_superposition(&ws, ws_hash, &run_id, "b1").is_err());
        fs::remove_file(&lock_path).unwrap();

        // Pre-plant stale branch_dir -> replaced cleanly under lock
        let branch_dir = run_dir.join("b1");
        fs::create_dir_all(&branch_dir).unwrap();
        fs::write(branch_dir.join("stale.txt"), "stale").unwrap();
        {
            let guard = create_superposition(&ws, ws_hash, &run_id, "b1").unwrap();
            assert!(!guard.path().join("stale.txt").exists());
            assert!(guard.path().join("a.txt").exists());
        }
        assert!(!run_dir.exists());

        // Clone failure cleans up partial branch_dir and lock_path
        if current_uid() != 0 {
            let run_id_fail = next_run_id();
            let unreadable = ws.join("secret.txt");
            fs::write(&unreadable, "secret").unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            let err_res = create_superposition(&ws, ws_hash, &run_id_fail, "b_fail");
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(err_res.is_err());
            let fail_run_dir = runs_root.join(ws_hash).join(&run_id_fail);
            assert!(!fail_run_dir.join("b_fail").exists());
            assert!(!fail_run_dir.join("b_fail.lock").exists());
            assert!(!fail_run_dir.exists());
        }
    }

    #[test]
    fn test_xdg_cache_base_from_handles_relative_parent_dir_and_home_fallback() {
        assert_eq!(
            xdg_cache_base_from(Some(OsStr::new("rel/cache")), Some(OsStr::new("/home/alice"))),
            Some(PathBuf::from("/home/alice/.cache"))
        );
        assert_eq!(
            xdg_cache_base_from(Some(OsStr::new("")), Some(OsStr::new("/home/alice"))),
            Some(PathBuf::from("/home/alice/.cache"))
        );
        assert_eq!(
            xdg_cache_base_from(
                Some(OsStr::new("/tmp/../bad")),
                Some(OsStr::new("/home/alice"))
            ),
            Some(PathBuf::from("/home/alice/.cache"))
        );
        assert_eq!(
            xdg_cache_base_from(None, Some(OsStr::new("rel/home"))),
            None
        );
        assert_eq!(
            xdg_cache_base_from(None, Some(OsStr::new("/home/../alice"))),
            None
        );
        assert_eq!(
            xdg_cache_base_from(
                Some(OsStr::new("/var/cache/custom")),
                Some(OsStr::new("/home/alice"))
            ),
            Some(PathBuf::from("/var/cache/custom"))
        );
    }

    #[test]
    fn test_resolve_cache_dir_rejects_parent_traversal_and_symlink_escape() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        let outside = base.path().join("outside");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();
        let canonical_src = fs::canonicalize(&src).unwrap();
        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");

        // XDG escaping source via missing dir + parent traversal must skip without creating inside source
        let trav_outside = src.join("nonexistent").join("..").join("..").join("outside");
        let res_xdg =
            resolve_cache_dir_with_bases(&src, "runs", Some(&trav_outside), &fallback).unwrap();
        assert_eq!(res_xdg, expected_fb);
        assert!(
            !src.join("nonexistent").exists(),
            "parent traversal XDG must create zero dirs inside source"
        );
        assert!(!outside.exists());

        // Temp fallback containing parent traversal must fail closed without creating inside source
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &trav_outside).is_err());
        assert!(
            !src.join("nonexistent").exists(),
            "parent traversal temp base must create zero dirs inside source"
        );
        assert!(!outside.exists());

        // all_cache_roots_with_bases must skip bases containing parent traversal
        dir_builder_0700(true)
            .create(outside.join("rusteron").join("runs"))
            .unwrap();
        let trav_temp = fallback.join("nonexistent").join("..").join("fallback");
        let roots = all_cache_roots_with_bases("runs", Some(&trav_outside), &trav_temp).unwrap();
        assert!(
            roots.is_empty(),
            "all_cache_roots_with_bases must skip parent-traversal XDG and temp bases"
        );

        let canon_base = fs::canonicalize(base.path()).unwrap();
        assert_eq!(
            resolve_without_creating(&trav_outside).unwrap(),
            canon_base.join("outside")
        );

        #[cfg(unix)]
        {
            let inner = src.join("inner_target");
            fs::create_dir_all(&inner).unwrap();
            let tmp_parent = base.path().join("tmp_parent");
            dir_builder_0700(true).create(&tmp_parent).unwrap();
            let link_into_src = tmp_parent.join("xdg_link_into_src");
            std::os::unix::fs::symlink(&inner, &link_into_src).unwrap();

            let trav_link = tmp_parent
                .join("nonexistent")
                .join("..")
                .join("xdg_link_into_src");
            let resolved = resolve_without_creating(&trav_link.join("rusteron").join("runs"))
                .expect("resolve_without_creating should resolve symlink after missing/..");
            assert!(
                resolved.starts_with(&canonical_src),
                "resolved path {} must detect containment inside {}",
                resolved.display(),
                canonical_src.display()
            );

            let res_link =
                resolve_cache_dir_with_bases(&src, "runs", Some(&trav_link), &fallback).unwrap();
            assert_eq!(res_link, expected_fb);
            assert!(!tmp_parent.join("nonexistent").exists());
            assert!(
                !inner.join("rusteron").exists(),
                "symlink escape must create zero dirs inside source"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_xdg_rejects_non_private_rusteron_and_subdir_modes() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();
        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");

        assert_ne!(rustix::fs::OFlags::NOFOLLOW.bits(), 0);
        assert_ne!(rustix::fs::OFlags::NONBLOCK.bits(), 0);

        // 0755 or 0777 XDG rusteron dir must be rejected and fall back to 0700 temp
        for bad_mode in [0o755, 0o777] {
            let xdg = base.path().join(format!("xdg_{bad_mode:o}"));
            let rusteron_dir = xdg.join("rusteron");
            let sub = rusteron_dir.join("runs");
            dir_builder_0700(true).create(&sub).unwrap();
            fs::set_permissions(&rusteron_dir, fs::Permissions::from_mode(bad_mode)).unwrap();

            let resolved =
                resolve_cache_dir_with_bases(&src, "runs", Some(&xdg), &fallback).unwrap();
            assert_eq!(
                resolved, expected_fb,
                "XDG rusteron dir with mode {bad_mode:o} must fall back to temp"
            );
            assert_eq!(
                fs::symlink_metadata(resolved.parent().unwrap())
                    .unwrap()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::symlink_metadata(&resolved).unwrap().mode() & 0o777,
                0o700
            );

            let roots = all_cache_roots_with_bases("runs", Some(&xdg), &fallback).unwrap();
            assert!(
                !roots.contains(&sub),
                "all_cache_roots_with_bases must skip XDG root with {bad_mode:o} rusteron dir"
            );
            fs::set_permissions(&rusteron_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // 0700 XDG rusteron dir with 0755 or 0777 subdir must fall back to temp
        for bad_mode in [0o755, 0o777] {
            let xdg = base.path().join(format!("xdg_sub_{bad_mode:o}"));
            let sub = xdg.join("rusteron").join("runs");
            dir_builder_0700(true).create(&sub).unwrap();
            fs::set_permissions(&sub, fs::Permissions::from_mode(bad_mode)).unwrap();

            let resolved =
                resolve_cache_dir_with_bases(&src, "runs", Some(&xdg), &fallback).unwrap();
            assert_eq!(resolved, expected_fb);

            let roots = all_cache_roots_with_bases("runs", Some(&xdg), &fallback).unwrap();
            assert!(
                !roots.contains(&sub),
                "all_cache_roots_with_bases must skip {bad_mode:o} XDG subdir"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_xdg_rejects_open_base_and_handles_sticky_base() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();
        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");

        // Non-sticky world-writable XDG base must be rejected cleanly and fall back
        let open_base = base.path().join("open_base");
        let open_sub = open_base.join("rusteron").join("runs");
        dir_builder_0700(true).create(&open_sub).unwrap();
        fs::set_permissions(&open_base, fs::Permissions::from_mode(0o777)).unwrap();
        let resolved_open =
            resolve_cache_dir_with_bases(&src, "runs", Some(&open_base), &fallback).unwrap();
        assert_eq!(resolved_open, expected_fb);
        let open_roots = all_cache_roots_with_bases("runs", Some(&open_base), &fallback).unwrap();
        assert!(!open_roots.contains(&open_sub));
        fs::set_permissions(&open_base, fs::Permissions::from_mode(0o700)).unwrap();

        // Sticky 1777 XDG base is accepted when rusteron and runs are 0700,
        // and falls back if attacker pre-planted 0777 rusteron dir inside it
        let sticky_base = base.path().join("sticky_base");
        dir_builder_0700(true).create(&sticky_base).unwrap();
        fs::set_permissions(&sticky_base, fs::Permissions::from_mode(0o1777)).unwrap();
        let attacker_rusteron = sticky_base.join("rusteron");
        dir_builder_0700(true).create(&attacker_rusteron).unwrap();
        fs::set_permissions(&attacker_rusteron, fs::Permissions::from_mode(0o777)).unwrap();
        let resolved_sticky_bad =
            resolve_cache_dir_with_bases(&src, "runs", Some(&sticky_base), &fallback).unwrap();
        assert_eq!(resolved_sticky_bad, expected_fb);
        fs::remove_dir(&attacker_rusteron).unwrap();

        let resolved_sticky_ok =
            resolve_cache_dir_with_bases(&src, "runs", Some(&sticky_base), &fallback).unwrap();
        assert_eq!(resolved_sticky_ok, sticky_base.join("rusteron").join("runs"));
        fs::set_permissions(&sticky_base, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_create_superposition_rejects_insecure_bucket_modes() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("file.txt"), "ok\n").unwrap();

        let canonical_src = fs::canonicalize(&src).unwrap();
        let runs_root = resolve_cache_dir(&canonical_src, "runs").unwrap();
        let ws_hash = "badd12345678";
        let short_dir = runs_root.join(ws_hash);
        dir_builder_0700(true).create(&short_dir).unwrap();
        fs::set_permissions(&short_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(create_superposition(&src, ws_hash, "run_bad", "b1").is_err());

        fs::set_permissions(&short_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let run_dir = short_dir.join("run_bad");
        dir_builder_0700(false).create(&run_dir).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(create_superposition(&src, ws_hash, "run_bad", "b1").is_err());
        fs::remove_dir_all(&short_dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_clone_tree_cow_rejects_self_containment_and_preexisting_destination() {
        let base = private_temp_dir();
        let src = base.path().join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("hello.txt"), "from_src\n").unwrap();
        fs::write(src.join("sub/nested.txt"), "nested\n").unwrap();
        std::os::unix::fs::symlink("hello.txt", src.join("link.txt")).unwrap();

        // Destination inside source must be rejected before creating anything
        let nested_dst = src.join("nested_dst");
        assert!(clone_tree_cow(&src, &nested_dst).is_err());
        assert!(!nested_dst.exists());

        // Destination equal to source must be rejected
        assert!(clone_tree_cow(&src, &src).is_err());

        // Destination traversing via symlink into source must be rejected
        let link_into_src = base.path().join("link_into_src");
        std::os::unix::fs::symlink(src.join("sub"), &link_into_src).unwrap();
        assert!(clone_tree_cow(&src, &link_into_src.join("escape_dst")).is_err());
        assert!(!src.join("sub").join("escape_dst").exists());

        // Symlink as top-level destination must fail closed
        let outside_dir = base.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let symlink_dst = base.path().join("symlink_dst");
        std::os::unix::fs::symlink(&outside_dir, &symlink_dst).unwrap();
        assert!(clone_tree_cow(&src, &symlink_dst).is_err());
        assert!(!outside_dir.join("hello.txt").exists());

        // Pre-existing symlink at destination file path must fail closed without touching target
        let secret = base.path().join("secret.txt");
        fs::write(&secret, "ORIGINAL\n").unwrap();
        let dst_symlink_file = base.path().join("dst_symlink_file");
        fs::create_dir_all(&dst_symlink_file).unwrap();
        std::os::unix::fs::symlink(&secret, dst_symlink_file.join("hello.txt")).unwrap();
        assert!(clone_tree_cow(&src, &dst_symlink_file).is_err());
        assert_eq!(fs::read_to_string(&secret).unwrap(), "ORIGINAL\n");

        // Pre-existing regular file at destination file path must fail closed
        let dst_existing_file = base.path().join("dst_existing_file");
        fs::create_dir_all(&dst_existing_file).unwrap();
        fs::write(dst_existing_file.join("hello.txt"), "EXISTING\n").unwrap();
        assert!(clone_tree_cow(&src, &dst_existing_file).is_err());
        assert_eq!(
            fs::read_to_string(dst_existing_file.join("hello.txt")).unwrap(),
            "EXISTING\n"
        );

        // Pre-existing directory at destination file path must fail closed
        let dst_existing_dir_at_file = base.path().join("dst_existing_dir_at_file");
        fs::create_dir_all(dst_existing_dir_at_file.join("hello.txt")).unwrap();
        assert!(clone_tree_cow(&src, &dst_existing_dir_at_file).is_err());

        // Pre-existing symlink at destination symlink path must fail closed
        let dst_symlink_at_link = base.path().join("dst_symlink_at_link");
        fs::create_dir_all(&dst_symlink_at_link).unwrap();
        std::os::unix::fs::symlink(&secret, dst_symlink_at_link.join("link.txt")).unwrap();
        assert!(clone_tree_cow(&src, &dst_symlink_at_link).is_err());

        // Pre-existing symlink at destination directory path must fail closed without traversing
        let dst_symlink_at_dir = base.path().join("dst_symlink_at_dir");
        fs::create_dir_all(&dst_symlink_at_dir).unwrap();
        std::os::unix::fs::symlink(&outside_dir, dst_symlink_at_dir.join("sub")).unwrap();
        assert!(clone_tree_cow(&src, &dst_symlink_at_dir).is_err());
        assert!(!outside_dir.join("nested.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_clone_tree_cow_rejects_trailing_slash_dot_traversal_symlink_and_parent_dst() {
        let base = private_temp_dir();
        let parent_dir = base.path().join("parent_dir");
        let src = parent_dir.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("hello.txt"), "from_src\n").unwrap();

        let outside_dir = base.path().join("outside_dir");
        fs::create_dir_all(&outside_dir).unwrap();
        let symlink_dst = base.path().join("symlink_dst");
        std::os::unix::fs::symlink(&outside_dir, &symlink_dst).unwrap();

        // Trailing slash on symlink destination must not bypass symlink check
        let symlink_with_slash = PathBuf::from(format!("{}/", symlink_dst.display()));
        assert!(
            clone_tree_cow(&src, &symlink_with_slash).is_err(),
            "trailing-slash symlink dst must fail closed"
        );
        assert!(!outside_dir.join("hello.txt").exists());

        // Trailing dot segment on symlink destination must not bypass symlink check
        let symlink_with_dot = symlink_dst.join(".");
        assert!(
            clone_tree_cow(&src, &symlink_with_dot).is_err(),
            "trailing-dot symlink dst must fail closed"
        );
        assert!(!outside_dir.join("hello.txt").exists());

        // Parent traversal through missing directory into symlink must fail closed
        let missing_parent_trav = base.path().join("missing").join("..").join("symlink_dst");
        assert!(
            clone_tree_cow(&src, &missing_parent_trav).is_err(),
            "parent traversal into symlink dst must fail closed"
        );
        assert!(!base.path().join("missing").exists());
        assert!(!outside_dir.join("hello.txt").exists());

        // Destination as ancestor/parent of source must fail closed
        assert!(
            clone_tree_cow(&src, &parent_dir).is_err(),
            "parent directory of source must be rejected as clone destination"
        );
        assert!(!parent_dir.join("hello.txt").exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_xdg_trailing_slash_symlink_is_rejected_without_creating_dirs() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let target_xdg = base.path().join("target_xdg");
        let fallback = base.path().join("fallback");
        dir_builder_0700(true).create(&src).unwrap();
        dir_builder_0700(true).create(&target_xdg).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();

        let symlink_xdg = base.path().join("symlink_xdg");
        std::os::unix::fs::symlink(&target_xdg, &symlink_xdg).unwrap();
        let symlink_xdg_slash = PathBuf::from(format!("{}/", symlink_xdg.display()));
        let symlink_xdg_dot = symlink_xdg.join(".");
        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");

        for bad_xdg in [&symlink_xdg_slash, &symlink_xdg_dot] {
            let resolved =
                resolve_cache_dir_with_bases(&src, "runs", Some(bad_xdg), &fallback).unwrap();
            assert_eq!(resolved, expected_fb);
            assert!(
                !target_xdg.join("rusteron").exists(),
                "trailing-slash/dot symlink XDG base must be skipped without creating dirs"
            );
        }

        let target_runs = target_xdg.join("rusteron").join("runs");
        dir_builder_0700(true).create(&target_runs).unwrap();
        let fb_runs = expected_fb;
        dir_builder_0700(true).create(&fb_runs).unwrap();

        for bad_xdg in [&symlink_xdg_slash, &symlink_xdg_dot] {
            let roots = all_cache_roots_with_bases("runs", Some(bad_xdg), &fallback).unwrap();
            assert_eq!(roots, vec![fb_runs.clone()]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_cache_bases_reject_world_writable_temp_and_ancestors() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        dir_builder_0700(true).create(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();
        let expected_fb = fallback
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");

        // Non-sticky world-writable temp_base must fail closed and be omitted by all_cache_roots
        let open_temp = base.path().join("open_temp");
        let open_temp_runs = open_temp
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");
        dir_builder_0700(true).create(&open_temp_runs).unwrap();
        fs::set_permissions(&open_temp, fs::Permissions::from_mode(0o777)).unwrap();

        assert!(
            resolve_cache_dir_with_bases(&src, "runs", None, &open_temp).is_err(),
            "non-sticky 0777 temp_base must fail closed"
        );
        let temp_roots = all_cache_roots_with_bases("runs", None, &open_temp).unwrap();
        assert!(
            temp_roots.is_empty(),
            "all_cache_roots_with_bases must reject non-sticky 0777 temp_base"
        );
        fs::set_permissions(&open_temp, fs::Permissions::from_mode(0o700)).unwrap();

        // Non-sticky world-writable ancestor above XDG and temp bases must be rejected
        let open_ancestor = base.path().join("open_ancestor");
        let xdg_under_open = open_ancestor.join("xdg");
        let xdg_under_open_runs = xdg_under_open.join("rusteron").join("runs");
        let temp_under_open = open_ancestor.join("temp");
        let temp_under_open_runs = temp_under_open
            .join(format!("rusteron-{}", current_uid()))
            .join("runs");
        dir_builder_0700(true).create(&xdg_under_open_runs).unwrap();
        dir_builder_0700(true).create(&temp_under_open_runs).unwrap();
        fs::set_permissions(&open_ancestor, fs::Permissions::from_mode(0o777)).unwrap();

        let resolved_xdg =
            resolve_cache_dir_with_bases(&src, "runs", Some(&xdg_under_open), &fallback).unwrap();
        assert_eq!(
            resolved_xdg, expected_fb,
            "XDG base under 0777 ancestor must fall back to temp"
        );
        assert!(
            resolve_cache_dir_with_bases(&src, "runs", None, &temp_under_open).is_err(),
            "temp_base under 0777 ancestor must fail closed"
        );
        let anc_roots =
            all_cache_roots_with_bases("runs", Some(&xdg_under_open), &temp_under_open).unwrap();
        assert!(
            anc_roots.is_empty(),
            "all_cache_roots_with_bases must reject XDG and temp bases under 0777 ancestor"
        );

        // Non-existent XDG/temp under 0777 ancestor must not create directories
        let new_xdg_under_open = open_ancestor.join("new_xdg");
        let new_temp_under_open = open_ancestor.join("new_temp");
        let resolved_new_xdg =
            resolve_cache_dir_with_bases(&src, "runs", Some(&new_xdg_under_open), &fallback)
                .unwrap();
        assert_eq!(resolved_new_xdg, expected_fb);
        assert!(!new_xdg_under_open.exists());
        assert!(resolve_cache_dir_with_bases(&src, "runs", None, &new_temp_under_open).is_err());
        assert!(!new_temp_under_open.exists());

        fs::set_permissions(&open_ancestor, fs::Permissions::from_mode(0o700)).unwrap();

        // Root-owned non-sticky dir is safe as an ancestor, not as a non-sticky base for non-root
        if current_uid() != 0 {
            let root_meta = fs::metadata("/").unwrap();
            assert!(!is_safe_base_dir_meta(&root_meta, current_uid()));
            assert!(is_safe_ancestor_meta(&root_meta, current_uid()));
            let tmp_meta = fs::metadata("/tmp").unwrap();
            assert!(is_safe_base_dir_meta(&tmp_meta, current_uid()));
            assert!(is_safe_ancestor_meta(&tmp_meta, current_uid()));
        }
    }

    #[test]
    fn test_create_superposition_concurrent_drop_and_lock_unlink_race() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::{Arc, Barrier};

        let base = private_temp_dir();
        let ws = base.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("seed.txt"), "seed\n").unwrap();

        let ws_hash = "face12345678";
        let run_id = next_run_id();
        let threads = 8usize;
        let iters = 25usize;
        let barrier = Arc::new(Barrier::new(threads));
        let active_shared = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let ws = ws.clone();
                let run_id = run_id.clone();
                let barrier = Arc::clone(&barrier);
                let active_shared = Arc::clone(&active_shared);
                std::thread::spawn(move || {
                    barrier.wait();
                    for i in 0..iters {
                        // Half the iterations contend on a shared label (triggering lock unlink
                        // + parent prune races); the other half use per-thread labels sharing
                        // ws_hash and run_id (triggering short_dir/run_dir pruning races).
                        let label = if i % 2 == 0 {
                            "shared".to_string()
                        } else {
                            format!("worker-{tid}")
                        };
                        let guard = create_superposition(&ws, ws_hash, &run_id, &label)
                            .unwrap_or_else(|e| {
                                panic!("thread {tid} iter {i} label {label} failed: {e:#}")
                            });
                        if label == "shared" {
                            assert_eq!(
                                active_shared.fetch_add(1, Ordering::SeqCst),
                                0,
                                "exclusive branch lock violated on shared label"
                            );
                        }
                        assert!(guard.path().join("seed.txt").is_file());
                        fs::write(guard.path().join("marker.txt"), format!("{tid}-{i}")).unwrap();
                        std::thread::yield_now();
                        if label == "shared" {
                            assert_eq!(active_shared.fetch_sub(1, Ordering::SeqCst), 1);
                        }
                        drop(guard);
                    }
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_s1_clone_tree_cow_rejects_insecure_preexisting_dst_and_fchmod() {
        let base = private_temp_dir();
        let src = base.path().join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("run.sh"), "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(src.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();

        for bad_mode in [0o755, 0o777] {
            let dst = base.path().join(format!("dst_{bad_mode:o}"));
            fs::create_dir(&dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                clone_tree_cow(&src, &dst).is_err(),
                "clone_tree_cow must reject pre-existing {bad_mode:o} dst"
            );
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o700)).unwrap();
        }

        let clean_dst = base.path().join("clean_dst");
        clone_tree_cow(&src, &clean_dst).unwrap();
        assert_eq!(
            fs::symlink_metadata(&clean_dst).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(clean_dst.join("run.sh"))
                .unwrap()
                .mode()
                & 0o777,
            0o755
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_s2_s4_s5_nonrecursive_cache_symlink_tmpdir_and_overlap_guard() {
        let base = private_temp_dir();
        let src = base.path().join("ws");
        let fallback = base.path().join("fallback");
        fs::create_dir_all(&src).unwrap();
        dir_builder_0700(true).create(&fallback).unwrap();

        // S2: nested missing XDG and temp bases created non-recursively with 0o700
        let nested_xdg = base.path().join("a/b/xdg");
        let resolved_xdg =
            resolve_cache_dir_with_bases(&src, "runs", Some(&nested_xdg), &fallback).unwrap();
        assert_eq!(resolved_xdg, nested_xdg.join("rusteron/runs"));
        assert_eq!(
            fs::symlink_metadata(base.path().join("a")).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&nested_xdg).unwrap().mode() & 0o777,
            0o700
        );

        let nested_temp = base.path().join("t1/t2/tmp");
        let resolved_temp =
            resolve_cache_dir_with_bases(&src, "runs", None, &nested_temp).unwrap();
        assert_eq!(
            resolved_temp,
            nested_temp.join(format!("rusteron-{}", current_uid())).join("runs")
        );

        // S4: symlinked TMPDIR pointing under non-sticky 0o777 ancestor must be rejected!
        let unsafe_anc = base.path().join("unsafe_0777");
        let safe_target = unsafe_anc.join("safe_target");
        dir_builder_0700(true).create(&safe_target).unwrap();
        fs::set_permissions(&unsafe_anc, fs::Permissions::from_mode(0o777)).unwrap();

        let sym_tmpdir = base.path().join("sym_tmpdir");
        std::os::unix::fs::symlink(&safe_target, &sym_tmpdir).unwrap();
        assert!(
            resolve_cache_dir_with_bases(&src, "runs", None, &sym_tmpdir).is_err(),
            "symlinked TMPDIR with 0o777 canonical ancestor must fail closed"
        );
        assert!(
            all_cache_roots_with_bases("runs", None, &sym_tmpdir)
                .unwrap()
                .is_empty(),
            "all_cache_roots_with_bases must reject symlinked TMPDIR with unsafe canonical ancestor"
        );
        fs::set_permissions(&unsafe_anc, fs::Permissions::from_mode(0o700)).unwrap();

        // S5: create_superposition refuses overlapping source inside branch_dir WITHOUT deleting source!
        let runs_root = resolve_cache_dir(&src, "runs").unwrap();
        let ws_hash = "deadcafe1234";
        let run_id = next_run_id();
        let label = "b_overlap";
        let branch_dir = runs_root.join(ws_hash).join(&run_id).join(label);
        let nested_src = branch_dir.join("nested_ws");
        dir_builder_0700(true).create(&nested_src).unwrap();
        let precious = nested_src.join("precious.txt");
        fs::write(&precious, "DO_NOT_DELETE\n").unwrap();

        let err = create_superposition(&nested_src, ws_hash, &run_id, label);
        assert!(err.is_err(), "overlapping branch_dir and source must fail");
        assert!(
            precious.exists(),
            "overlapping create_superposition must NEVER delete source workspace!"
        );
        assert_eq!(fs::read_to_string(&precious).unwrap(), "DO_NOT_DELETE\n");
        let _ = fs::remove_dir_all(runs_root.join(ws_hash));
    }

    #[cfg(unix)]
    #[test]
    fn test_s4_clone_tree_cow_and_verify_ancestors_reject_unsafe_symlink_chains() {
        let base = private_temp_dir();
        let src = base.path().join("src");
        dir_builder_0700(true).create(&src).unwrap();
        fs::write(src.join("ok.txt"), "hello\n").unwrap();

        let unsafe_dir = base.path().join("unsafe_dir");
        let safe_sub = unsafe_dir.join("sub");
        dir_builder_0700(true).create(&safe_sub).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();

        // 1. clone_tree_cow must inspect norm_dst symlink ancestors BEFORE canonicalizing
        let sym_ancestor = base.path().join("sym_ancestor");
        std::os::unix::fs::symlink(&safe_sub, &sym_ancestor).unwrap();
        let dst_through_symlink = sym_ancestor.join("new_dst");
        assert!(
            clone_tree_cow(&src, &dst_through_symlink).is_err(),
            "clone_tree_cow must reject destination routed through symlink with unsafe 0o777 ancestor"
        );
        assert!(!safe_sub.join("new_dst").exists());

        // 2a. verify_existing_ancestors_safe rejects multi-hop chain link1 -> link2 -> unsafe_dir sub
        let link2 = base.path().join("link2");
        let link1 = base.path().join("link1");
        std::os::unix::fs::symlink(&safe_sub, &link2).unwrap();
        std::os::unix::fs::symlink(&link2, &link1).unwrap();
        assert!(
            verify_existing_ancestors_safe(&link1.join("leaf"), current_uid()).is_err(),
            "verify_existing_ancestors_safe must reject multi-hop symlink chain into unsafe ancestor"
        );

        // 2b. verify_existing_ancestors_safe rejects intermediate unsafe dir in hop:
        // hop_entry -> unsafe_dir hop_mid -> safe_final
        let safe_final = base.path().join("safe_final");
        dir_builder_0700(true).create(&safe_final).unwrap();
        let hop_mid = unsafe_dir.join("hop_mid");
        let hop_entry = base.path().join("hop_entry");
        std::os::unix::fs::symlink(&safe_final, &hop_mid).unwrap();
        std::os::unix::fs::symlink(&hop_mid, &hop_entry).unwrap();
        assert!(
            verify_existing_ancestors_safe(&hop_entry.join("leaf"), current_uid()).is_err(),
            "verify_existing_ancestors_safe must reject symlink hop traversing intermediate 0o777 directory"
        );

        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_clone_tree_cow_preserves_mtime_including_readonly() {
        let base = private_temp_dir();
        let src = base.path().join("src");
        let dst = base.path().join("dst");
        dir_builder_0700(true).create(&src).unwrap();

        let past = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let normal = src.join("normal.txt");
        let ro = src.join("readonly.txt");
        fs::write(&normal, b"hello\n").unwrap();
        fs::write(&ro, b"frozen\n").unwrap();

        OpenOptions::new()
            .write(true)
            .open(&normal)
            .unwrap()
            .set_modified(past)
            .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&ro)
            .unwrap()
            .set_modified(past)
            .unwrap();
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o444)).unwrap();

        clone_tree_cow(&src, &dst).unwrap();

        assert_eq!(fs::metadata(dst.join("normal.txt")).unwrap().modified().unwrap(), past);
        assert_eq!(fs::metadata(dst.join("readonly.txt")).unwrap().modified().unwrap(), past);
        assert_eq!(
            fs::metadata(dst.join("readonly.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );
        fs::set_permissions(&ro, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(dst.join("readonly.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    }
}
