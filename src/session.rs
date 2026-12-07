use crate::collapse::is_valid_hash_64;
use crate::cow::{all_cache_roots, clone_tree_cow, resolve_cache_dir};
use crate::lattice::{
    LockOutcome, lock_existing_regular_file, lock_regular_file, lock_regular_file_mode,
};
use crate::sys::{read_regular_file_strict, write_atomic_fsync};
use crate::world::merkle_hash;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, File};
use std::io::ErrorKind;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionManifest {
    pub schema_version: u32,
    pub id: String,
    pub workspace: PathBuf,
    pub base_hash: String,
    pub created_ms: u128,
}

pub fn validate_session_id(id: &str) -> Result<()> {
    if !(16..=64).contains(&id.len())
        || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid session id {id:?}: expected 16..=64 lowercase hex characters");
    }
    Ok(())
}

pub fn validate_session_id_or_prefix(id: &str) -> Result<()> {
    if !(8..=64).contains(&id.len())
        || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid session id {id:?}: expected 8..=64 lowercase hex characters");
    }
    Ok(())
}

fn generate_session_id() -> Result<String> {
    #[cfg(unix)]
    let buf = {
        let mut f = File::open("/dev/urandom").context("opening /dev/urandom for session id")?;
        let mut buf = [0u8; 16];
        f.read_exact(&mut buf)
            .context("reading 16 random bytes from /dev/urandom")?;
        buf
    };
    #[cfg(not(unix))]
    let buf = {
        let mut hasher = blake3::Hasher::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        hasher.update(&now.to_le_bytes());
        hasher.update(&std::process::id().to_le_bytes());
        let stack_addr = (&now as *const u128) as usize;
        hasher.update(&stack_addr.to_le_bytes());
        let out = hasher.finalize();
        let mut buf = [0u8; 16];
        buf.copy_from_slice(&out.as_bytes()[..16]);
        buf
    };
    let mut hex = String::with_capacity(32);
    for b in buf {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn verify_real_dir(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting directory {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!("refusing symlink or non-directory at {}", path.display());
    }
    Ok(())
}

pub fn lock_session(session_dir: &Path) -> Result<File> {
    verify_real_dir(session_dir)?;
    lock_regular_file(&session_dir.join("session.lock"))
}

pub fn lock_existing_session(session_dir: &Path) -> Result<File> {
    verify_real_dir(session_dir)?;
    lock_existing_regular_file(&session_dir.join("session.lock"))
}

fn remove_session_contents_then_lock(session_dir: &Path, lock: Option<File>) -> Result<()> {
    match fs::symlink_metadata(session_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            drop(lock);
            return Ok(());
        }
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting {}", session_dir.display()));
        }
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            bail!(
                "refusing symlink or non-directory session path {}",
                session_dir.display()
            );
        }
        Ok(_) => {}
    }

    let work_dir = session_dir.join("work");
    match fs::symlink_metadata(&work_dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", work_dir.display())),
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
            fs::remove_dir_all(&work_dir)
                .with_context(|| format!("removing {}", work_dir.display()))?;
        }
        Ok(_) => bail!("refusing symlink or non-directory {}", work_dir.display()),
    }

    let manifest_path = session_dir.join("manifest.json");
    match fs::symlink_metadata(&manifest_path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", manifest_path.display())),
        Ok(m) if m.is_file() => match fs::remove_file(&manifest_path) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", manifest_path.display())),
        },
        Ok(_) => bail!("refusing non-regular manifest {}", manifest_path.display()),
    }

    let entries = match fs::read_dir(session_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            drop(lock);
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("listing {}", session_dir.display())),
    };
    for entry in entries.flatten() {
        if entry.file_name() == OsStr::new("session.lock") {
            continue;
        }
        let p = entry.path();
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", p.display())),
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {
                fs::remove_dir_all(&p)
                    .with_context(|| format!("removing {}", p.display()))?;
            }
            Ok(_) => match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("removing {}", p.display())),
            },
        }
    }

    if lock.is_some() {
        let lock_path = session_dir.join("session.lock");
        match fs::symlink_metadata(&lock_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("inspecting {}", lock_path.display())),
            Ok(m) if m.is_file() => {
                let _ = fs::remove_file(&lock_path);
            }
            Ok(_) => bail!("refusing non-regular session lock {}", lock_path.display()),
        }
    }

    drop(lock);
    match fs::remove_dir(session_dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing session dir {}", session_dir.display())),
    }
}

pub fn remove_locked(session_dir: &Path, lock: File) -> Result<()> {
    remove_session_contents_then_lock(session_dir, Some(lock))
}

pub fn open(ws: &Path) -> Result<(SessionManifest, PathBuf)> {
    let canonical_ws = fs::canonicalize(ws)
        .with_context(|| format!("canonicalizing workspace {}", ws.display()))?;
    let sessions_root = resolve_cache_dir(&canonical_ws, "sessions")?;
    let id = generate_session_id()?;
    let session_dir = sessions_root.join(&id);

    let mut builder = DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(&session_dir)
        .with_context(|| format!("creating session dir {}", session_dir.display()))?;

    let lock = match lock_session(&session_dir) {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_dir(&session_dir);
            return Err(e);
        }
    };

    let res = (|| -> Result<(SessionManifest, PathBuf)> {
        let work_dir = session_dir.join("work");
        clone_tree_cow(&canonical_ws, &work_dir)?;
        let base_hash = merkle_hash(&work_dir)?;
        let created_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let manifest = SessionManifest {
            schema_version: 1,
            id: id.clone(),
            workspace: canonical_ws.clone(),
            base_hash,
            created_ms,
        };
        let bytes = serde_json::to_vec_pretty(&manifest).context("serializing session manifest")?;
        write_atomic_fsync(&session_dir.join("manifest.json"), &bytes, 0o600)?;
        Ok((manifest, work_dir))
    })();

    match res {
        Ok(out) => {
            drop(lock);
            Ok(out)
        }
        Err(e) => {
            let _ = remove_locked(&session_dir, lock);
            Err(e)
        }
    }
}

fn read_verified_manifest(
    session_dir: &Path,
    expected_id: &str,
    canonical_ws: &Path,
) -> Result<(SessionManifest, PathBuf)> {
    verify_real_dir(session_dir)?;
    let manifest_path = session_dir.join("manifest.json");
    let (_meta, bytes) = read_regular_file_strict(&manifest_path)?;
    let manifest: SessionManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing session manifest {}", manifest_path.display()))?;
    if manifest.schema_version != 1 {
        bail!("unsupported session schema_version {}", manifest.schema_version);
    }
    if manifest.id != expected_id {
        bail!(
            "session manifest id {} does not match directory {expected_id}",
            manifest.id
        );
    }
    if manifest.workspace != canonical_ws {
        bail!(
            "session {expected_id} belongs to workspace {}, not {}",
            manifest.workspace.display(),
            canonical_ws.display()
        );
    }
    if !is_valid_hash_64(&manifest.base_hash) {
        bail!("invalid base_hash in session {expected_id}");
    }
    let work_dir = session_dir.join("work");
    verify_real_dir(&work_dir)?;
    Ok((manifest, work_dir))
}

pub(crate) fn resolve_session_dir(ws: &Path, id_or_prefix: &str) -> Result<(PathBuf, String, PathBuf)> {
    validate_session_id_or_prefix(id_or_prefix)?;
    let canonical_ws = fs::canonicalize(ws)
        .with_context(|| format!("canonicalizing workspace {}", ws.display()))?;

    let mut roots = Vec::new();
    let mut seen_roots = HashSet::new();
    if let Ok(primary) = resolve_cache_dir(&canonical_ws, "sessions") {
        let key = fs::canonicalize(&primary).unwrap_or_else(|_| primary.clone());
        if seen_roots.insert(key) {
            roots.push(primary);
        }
    }
    for r in all_cache_roots("sessions")? {
        let key = fs::canonicalize(&r).unwrap_or_else(|_| r.clone());
        if seen_roots.insert(key) {
            roots.push(r);
        }
    }

    if id_or_prefix.len() >= 16 {
        for root in &roots {
            let cand = root.join(id_or_prefix);
            if fs::symlink_metadata(&cand).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
            {
                return Ok((canonical_ws, id_or_prefix.to_string(), cand));
            }
        }
    }

    let mut matches = Vec::new();
    let mut seen_ids = HashSet::new();
    for root in &roots {
        for (file_name, session_dir, _meta) in list_non_symlink_subdirs(root) {
            let Some(id_str) = file_name.to_str() else {
                continue;
            };
            if validate_session_id(id_str).is_err() || !id_str.starts_with(id_or_prefix) {
                continue;
            }
            if let Ok((manifest, _)) = read_verified_manifest(&session_dir, id_str, &canonical_ws)
                && seen_ids.insert(manifest.id.clone())
            {
                matches.push((manifest.id, session_dir));
            }
        }
    }

    match matches.len() {
        0 => bail!("session {id_or_prefix:?} not found for workspace {}", canonical_ws.display()),
        1 => {
            let (full_id, dir) = matches.pop().expect("len == 1");
            Ok((canonical_ws, full_id, dir))
        }
        _ => bail!("ambiguous session id prefix {id_or_prefix:?}"),
    }
}

pub(crate) fn load_verified_under_lock(
    canonical_ws: &Path,
    id: &str,
    session_dir: &Path,
    _lock: &File,
) -> Result<(SessionManifest, PathBuf)> {
    read_verified_manifest(session_dir, id, canonical_ws)
}

pub fn load(ws: &Path, id: &str) -> Result<(SessionManifest, PathBuf)> {
    let (canonical_ws, full_id, session_dir) = resolve_session_dir(ws, id)?;
    read_verified_manifest(&session_dir, &full_id, &canonical_ws)
}

enum GcLockState {
    Acquired(File),
    Missing,
    BusyOrUnsafe,
}

fn try_acquire_existing_lock(lock_path: &Path) -> GcLockState {
    match lock_regular_file_mode(lock_path, false, false) {
        Ok(LockOutcome::Acquired(file)) => GcLockState::Acquired(file),
        Ok(LockOutcome::Missing) => GcLockState::Missing,
        Ok(LockOutcome::WouldBlock) | Err(_) => GcLockState::BusyOrUnsafe,
    }
}

fn list_non_symlink_subdirs(dir: &Path) -> Vec<(OsString, PathBuf, fs::Metadata)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_symlink() && meta.is_dir() {
            out.push((entry.file_name(), path, meta));
        }
    }
    out
}

pub fn list(ws: &Path) -> Result<Vec<(SessionManifest, PathBuf)>> {
    let canonical_ws = fs::canonicalize(ws)
        .with_context(|| format!("canonicalizing workspace {}", ws.display()))?;
    let roots = all_cache_roots("sessions")?;
    let mut seen_ids = HashSet::new();
    let mut out = Vec::new();

    for root in roots {
        for (file_name, session_dir, _meta) in list_non_symlink_subdirs(&root) {
            let Some(id_str) = file_name.to_str() else {
                continue;
            };
            if validate_session_id(id_str).is_err() {
                continue;
            }

            let manifest_path = session_dir.join("manifest.json");
            match fs::symlink_metadata(&manifest_path) {
                // In-flight open acquires session.lock before writing manifest.json
                // atomically, so missing manifests are skipped cleanly.
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Ok(m) if !m.is_file() => continue,
                Err(_) => continue,
                Ok(_) => {}
            }

            if let Ok((manifest, work_dir)) =
                read_verified_manifest(&session_dir, id_str, &canonical_ws)
                && seen_ids.insert(manifest.id.clone())
            {
                out.push((manifest, work_dir));
            }
        }
    }

    out.sort_by(|a, b| {
        a.0.created_ms
            .cmp(&b.0.created_ms)
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    Ok(out)
}

pub fn discard(ws: &Path, id: &str) -> Result<()> {
    let (canonical_ws, full_id, session_dir) = resolve_session_dir(ws, id)?;
    let lock = lock_existing_session(&session_dir)?;
    let (_manifest, _work_dir) =
        load_verified_under_lock(&canonical_ws, &full_id, &session_dir, &lock)?;
    remove_locked(&session_dir, lock)
}

fn latest_tree_mtime(dir: &Path) -> Option<SystemTime> {
    let meta = fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let mut latest = meta.modified().ok();
    if meta.is_dir()
        && let Ok(entries) = fs::read_dir(dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Some(child_t) = latest_tree_mtime(&p) {
                latest = Some(match latest {
                    Some(cur) if cur >= child_t => cur,
                    _ => child_t,
                });
            }
        }
    }
    latest
}

fn entry_age_secs(meta: &fs::Metadata, now: SystemTime) -> u64 {
    meta.modified()
        .ok()
        .and_then(|m| now.duration_since(m).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn reap_session_dir(session_dir: &Path, lock: Option<File>) -> bool {
    remove_session_contents_then_lock(session_dir, lock).is_ok()
}

fn gc_sessions_in_roots(roots: &[PathBuf], max_age_secs: u64, now: SystemTime) -> usize {
    let mut reaped = 0usize;
    let now_ms = now
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();

    for root in roots {
        for (_name, session_dir, meta) in list_non_symlink_subdirs(root) {
            let dir_age = entry_age_secs(&meta, now);

            let (lock_opt, lock_absent) =
                match try_acquire_existing_lock(&session_dir.join("session.lock")) {
                    GcLockState::BusyOrUnsafe => continue,
                    GcLockState::Acquired(f) => (Some(f), false),
                    GcLockState::Missing => (None, true),
                };

            let manifest_opt: Option<SessionManifest> =
                read_regular_file_strict(&session_dir.join("manifest.json"))
                    .ok()
                    .and_then(|(_, b)| serde_json::from_slice(&b).ok())
                    .filter(|m: &SessionManifest| {
                        m.schema_version == 1 && is_valid_hash_64(&m.base_hash)
                    });

            let should_reap = match (manifest_opt, lock_absent) {
                (Some(manifest), false) => {
                    let work_age = latest_tree_mtime(&session_dir.join("work"))
                        .and_then(|t| now.duration_since(t).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(dir_age);
                    let manifest_age = now_ms
                        .checked_sub(manifest.created_ms)
                        .map(|ms| (ms / 1000) as u64)
                        .unwrap_or(dir_age);
                    let effective_age = dir_age.min(work_age).min(manifest_age);
                    !manifest.workspace.exists() || effective_age >= max_age_secs
                }
                _ => dir_age >= max_age_secs.max(5),
            };

            if should_reap && reap_session_dir(&session_dir, lock_opt) {
                reaped += 1;
            }
        }
    }

    reaped
}

fn gc_run_dir(run_dir: &Path, max_age_secs: u64, now: SystemTime) -> usize {
    let mut reaped = 0usize;
    for (branch_name, branch_dir, branch_meta) in list_non_symlink_subdirs(run_dir) {
        let mut lock_name = branch_name;
        lock_name.push(".lock");
        let lock_path = run_dir.join(lock_name);

        let (lock_opt, lock_absent) = match try_acquire_existing_lock(&lock_path) {
            GcLockState::BusyOrUnsafe => continue,
            GcLockState::Acquired(f) => (Some(f), false),
            GcLockState::Missing => (None, true),
        };

        let effective_max_age = if lock_absent {
            max_age_secs.max(5)
        } else {
            max_age_secs
        };
        if entry_age_secs(&branch_meta, now) >= effective_max_age
            && fs::remove_dir_all(&branch_dir).is_ok()
        {
            if !lock_absent {
                let _ = fs::remove_file(&lock_path);
            }
            drop(lock_opt);
            reaped += 1;
        }
    }
    reaped
}

fn gc_runs_in_roots(roots: &[PathBuf], max_age_secs: u64, now: SystemTime) -> usize {
    let mut reaped = 0usize;

    for runs_root in roots {
        for (_short_name, short_dir, _short_meta) in list_non_symlink_subdirs(runs_root) {
            for (_run_name, run_dir, _run_meta) in list_non_symlink_subdirs(&short_dir) {
                reaped += gc_run_dir(&run_dir, max_age_secs, now);
                let _ = fs::remove_dir(&run_dir);
            }
            let _ = fs::remove_dir(&short_dir);
        }
    }

    reaped
}

pub fn gc(max_age_secs: u64) -> Result<usize> {
    let now = SystemTime::now();
    let session_roots = all_cache_roots("sessions")?;
    let run_roots = all_cache_roots("runs")?;
    let mut reaped = 0usize;
    reaped += gc_sessions_in_roots(&session_roots, max_age_secs, now);
    reaped += gc_runs_in_roots(&run_roots, max_age_secs, now);
    Ok(reaped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_validate_session_id_rejects_traversal_and_bad_formats() {
        assert!(validate_session_id("0123456789abcdef").is_ok());
        assert!(validate_session_id("0123456789abcdef0123456789abcdef").is_ok());

        for bad in [
            "",
            "short",
            "../../x",
            "0123456789ABCDEF",
            "0123456789abcdef/sub",
            "../0123456789abcdef",
            "0123456789abcdeg",
        ] {
            assert!(
                validate_session_id(bad).is_err(),
                "expected rejection for session id {bad:?}"
            );
        }
    }

    #[test]
    fn test_open_load_list_discard_and_inflight_skip() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("hello.txt"), "world\n").unwrap();

        let (manifest, work_dir) = open(&ws).unwrap();
        assert_eq!(manifest.schema_version, 1);
        assert_eq!(manifest.id.len(), 32);
        assert!(work_dir.join("hello.txt").is_file());

        let (loaded, loaded_work) = load(&ws, &manifest.id).unwrap();
        assert_eq!(loaded, manifest);
        assert_eq!(loaded_work, work_dir);

        let listed = list(&ws).unwrap();
        assert!(listed.iter().any(|(m, _)| m.id == manifest.id));

        // Simulate an in-flight session open (session.lock held, no manifest.json yet):
        // list() must skip it silently without erroring.
        let sessions_root = work_dir.parent().unwrap().parent().unwrap();
        let inflight_dir = sessions_root.join("fedcba9876543210fedcba9876543210");
        fs::create_dir_all(&inflight_dir).unwrap();
        let _inflight_lock = lock_session(&inflight_dir).unwrap();
        let listed2 = list(&ws).unwrap();
        assert!(listed2.iter().any(|(m, _)| m.id == manifest.id));
        drop(_inflight_lock);
        let _ = fs::remove_dir_all(&inflight_dir);

        discard(&ws, &manifest.id).unwrap();
        assert!(load(&ws, &manifest.id).is_err());

        // discard on a session missing session.lock must fail and NEVER recreate session.lock.
        let (m2, w2) = open(&ws).unwrap();
        let sess_dir2 = w2.parent().unwrap().to_path_buf();
        fs::remove_file(sess_dir2.join("session.lock")).unwrap();
        assert!(discard(&ws, &m2.id).is_err());
        assert!(!sess_dir2.join("session.lock").exists());
        let _ = fs::remove_dir_all(&sess_dir2);
    }

    #[test]
    fn test_gc_respects_locks_and_lockless_grace_period() {
        let dir = TempDir::new().unwrap();
        let sessions_root = dir.path().join("sessions");
        let runs_root = dir.path().join("runs");
        fs::create_dir_all(&sessions_root).unwrap();
        fs::create_dir_all(&runs_root).unwrap();

        let live_ws = dir.path().join("live_ws");
        fs::create_dir_all(&live_ws).unwrap();

        // 1. Fresh lockless session dir (missing session.lock & manifest.json):
        // gc(0) must respect 5s grace period and NOT reap it!
        let lockless_sess = sessions_root.join("00000000000000000000000000000001");
        fs::create_dir_all(&lockless_sess).unwrap();
        assert_eq!(gc_sessions_in_roots(std::slice::from_ref(&sessions_root), 0, SystemTime::now()), 0);
        assert!(lockless_sess.exists());

        // 2. Active locked session dir: gc(0) must NOT reap while lock is held!
        let active_sess = sessions_root.join("00000000000000000000000000000002");
        fs::create_dir_all(active_sess.join("work")).unwrap();
        let active_lock = lock_session(&active_sess).unwrap();
        let active_manifest = SessionManifest {
            schema_version: 1,
            id: "00000000000000000000000000000002".into(),
            workspace: fs::canonicalize(&live_ws).unwrap(),
            base_hash: "a".repeat(64),
            created_ms: 1,
        };
        write_atomic_fsync(
            &active_sess.join("manifest.json"),
            &serde_json::to_vec(&active_manifest).unwrap(),
            0o600,
        )
        .unwrap();
        assert_eq!(gc_sessions_in_roots(std::slice::from_ref(&sessions_root), 0, SystemTime::now()), 0);
        assert!(active_sess.exists());

        let wait_reap = |mut f: Box<dyn FnMut() -> usize>| -> usize {
            for _ in 0..50 {
                let n = f();
                if n > 0 {
                    return n;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            0
        };

        // Once lock is dropped, gc(0) reaps active_sess cleanly (allowing brief grace if a
        // parallel test's pre-exec fork() momentarily inherited the O_CLOEXEC fd).
        drop(active_lock);
        let reaped_active = wait_reap(Box::new(|| {
            gc_sessions_in_roots(std::slice::from_ref(&sessions_root), 0, SystemTime::now())
        }));
        assert_eq!(reaped_active, 1);
        assert!(!active_sess.exists());

        // 3. Stale unlocked run branch gets reaped and empty parents get pruned; active locked branch stays!
        let run_dir = runs_root.join("abcdef123456").join("run-1");
        let stale_branch = run_dir.join("branch-stale");
        let live_branch = run_dir.join("branch-live");
        fs::create_dir_all(&stale_branch).unwrap();
        fs::create_dir_all(&live_branch).unwrap();
        let stale_lock = lock_regular_file(&run_dir.join("branch-stale.lock")).unwrap();
        drop(stale_lock);
        let live_lock = lock_regular_file(&run_dir.join("branch-live.lock")).unwrap();

        let reaped_stale = wait_reap(Box::new(|| {
            gc_runs_in_roots(std::slice::from_ref(&runs_root), 0, SystemTime::now())
        }));
        assert_eq!(reaped_stale, 1);
        assert!(!stale_branch.exists());
        assert!(live_branch.exists());

        drop(live_lock);
        let reaped_live = wait_reap(Box::new(|| {
            gc_runs_in_roots(std::slice::from_ref(&runs_root), 0, SystemTime::now())
        }));
        assert_eq!(reaped_live, 1);
        assert!(!run_dir.exists());
        assert!(!runs_root.join("abcdef123456").exists());

        // 4. Session created in the past with recent edits inside work/ is NOT reaped by gc(60).
        let edited_sess = sessions_root.join("00000000000000000000000000000003");
        fs::create_dir_all(edited_sess.join("work")).unwrap();
        let edited_lock = lock_session(&edited_sess).unwrap();
        drop(edited_lock);
        let edited_manifest = SessionManifest {
            schema_version: 1,
            id: "00000000000000000000000000000003".into(),
            workspace: fs::canonicalize(&live_ws).unwrap(),
            base_hash: "b".repeat(64),
            created_ms: 1,
        };
        write_atomic_fsync(
            &edited_sess.join("manifest.json"),
            &serde_json::to_vec(&edited_manifest).unwrap(),
            0o600,
        )
        .unwrap();
        fs::write(edited_sess.join("work/active.txt"), b"just edited").unwrap();
        assert_eq!(
            gc_sessions_in_roots(std::slice::from_ref(&sessions_root), 60, SystemTime::now()),
            0
        );
        assert!(edited_sess.exists());
    }

    #[test]
    fn test_lock_existing_session_never_creates_and_reap_removes_contents_before_lock() {
        let dir = TempDir::new().unwrap();
        let sess_dir = dir.path().join("00000000000000000000000000000099");
        fs::create_dir_all(&sess_dir).unwrap();

        // 1. Missing session.lock must fail with NotFound and NEVER recreate session.lock.
        let err = lock_existing_session(&sess_dir).unwrap_err();
        let io_not_found = err
            .chain()
            .filter_map(|e| e.downcast_ref::<std::io::Error>())
            .any(|ioe| ioe.kind() == ErrorKind::NotFound);
        assert!(io_not_found, "expected NotFound error, got: {err:#}");
        assert!(!sess_dir.join("session.lock").exists());

        // 2. If work removal fails (non-dir work entry), manifest.json and session.lock stay intact.
        let lock1 = lock_session(&sess_dir).unwrap();
        fs::write(sess_dir.join("work"), b"not-a-dir").unwrap();
        fs::write(sess_dir.join("manifest.json"), b"{}").unwrap();
        assert!(!reap_session_dir(&sess_dir, Some(lock1)));
        assert!(sess_dir.join("manifest.json").exists());
        assert!(sess_dir.join("session.lock").exists());

        // 3. If work/ succeeds removal but manifest.json fails (directory instead of regular file),
        // work/ is already gone while session.lock STILL remains intact (lock unlinked AFTER contents!).
        fs::remove_file(sess_dir.join("work")).unwrap();
        fs::create_dir_all(sess_dir.join("work")).unwrap();
        fs::write(sess_dir.join("work/file.txt"), b"x").unwrap();
        fs::remove_file(sess_dir.join("manifest.json")).unwrap();
        fs::create_dir_all(sess_dir.join("manifest.json")).unwrap();
        let lock2 = lock_existing_session(&sess_dir).unwrap();
        assert!(!reap_session_dir(&sess_dir, Some(lock2)));
        assert!(!sess_dir.join("work").exists());
        assert!(sess_dir.join("session.lock").exists());

        // 4. Clean session directory + valid lock -> reap removes everything cleanly.
        fs::remove_dir_all(sess_dir.join("manifest.json")).unwrap();
        fs::create_dir_all(sess_dir.join("work")).unwrap();
        fs::write(sess_dir.join("manifest.json"), b"{}").unwrap();
        let lock3 = lock_existing_session(&sess_dir).unwrap();
        assert!(reap_session_dir(&sess_dir, Some(lock3)));
        assert!(!sess_dir.exists());
    }
}
