use anyhow::{Context, Result, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(crate) fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        rustix::process::getuid().as_raw()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

pub(crate) fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        if let Ok(raw) = i32::try_from(pid)
            && let Some(p) = rustix::process::Pid::from_raw(raw)
        {
            let _ = rustix::process::kill_process_group(p, rustix::process::Signal::KILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pid;
}

pub(crate) fn wait_with_timeout(child: &mut Child, timeout: Duration) -> Result<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().context("polling child process status")? {
            return Ok(status);
        }
        let now = Instant::now();
        if now >= deadline {
            kill_process_group(child.id());
            let _ = child.kill();
            let _ = child.wait();
            bail!("command timed out after {}s", timeout.as_secs());
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(15)));
    }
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
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating directory {}", path.display())),
    }
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting directory {}", path.display()))?;
    verify_private_dir_meta(path, &meta, uid)
}

/// Opens `path` without following symlinks and without blocking on FIFOs/devices,
/// verifying on the opened file descriptor that it is a regular file.
pub(crate) fn open_regular_file_no_follow(path: &Path) -> Result<(File, fs::Metadata)> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening regular file {}", path.display()))?;
        File::from(fd)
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
        File::open(path).with_context(|| format!("opening regular file {}", path.display()))?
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

pub(crate) fn read_regular_file_strict(path: &Path) -> Result<(fs::Metadata, Vec<u8>)> {
    let (mut file, meta) = open_regular_file_no_follow(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("reading regular file {}", path.display()))?;
    Ok((meta, bytes))
}

pub(crate) fn fsync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, fsync, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("opening directory {} for fsync", path.display()))?;
        fsync(&fd).with_context(|| format!("fsync directory {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn write_atomic_fsync(dest: &Path, bytes: &[u8], mode: u32) -> Result<()> {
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
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .with_context(|| format!("creating temp file {}", tmp_path.display()))?;

    let write_res = (|| -> Result<()> {
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, fchmod};
            fchmod(&file, Mode::from_bits_truncate((mode & 0o777) as _))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        file.sync_all()?;
        Ok(())
    })()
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
    fsync_dir(parent)?;
    Ok(())
}

#[cfg(unix)]
pub(crate) use unix_dir::{DirHandle, LeafStat};

#[cfg(unix)]
mod unix_dir {
    use super::TMP_SEQ;
    use anyhow::{Context, Result, bail};
    use rustix::fs::{
        AtFlags, Dir, FileType, Mode, OFlags, fchmod, fsync, mkdirat, open, openat, readlinkat,
        renameat, statat, unlinkat,
    };
    use rustix::io::Errno;
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum LeafStat {
        NotFound,
        RegularFile { mode: u32, len: u64 },
        Dir { mode: u32 },
        Symlink,
        Special,
    }

    #[derive(Debug)]
    pub(crate) struct DirHandle {
        fd: OwnedFd,
    }

    impl DirHandle {
        pub(crate) fn open_root(path: &Path) -> Result<Self> {
            let fd = open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("opening directory {}", path.display()))?;
            Ok(Self { fd })
        }

        pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd.as_fd()
        }

        pub(crate) fn open_subdir(&self, name: &OsStr) -> Result<Self> {
            let fd = openat(
                &self.fd,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("opening subdirectory {}", Path::new(name).display()))?;
            Ok(Self { fd })
        }

        pub(crate) fn stat_leaf(&self, name: &OsStr) -> Result<LeafStat> {
            match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => {
                    #[allow(clippy::unnecessary_cast)]
                    let mode = (st.st_mode as u32) & 0o777;
                    match FileType::from_raw_mode(st.st_mode as _) {
                        FileType::RegularFile => Ok(LeafStat::RegularFile {
                            mode,
                            len: u64::try_from(st.st_size).unwrap_or(0),
                        }),
                        FileType::Directory => Ok(LeafStat::Dir { mode }),
                        FileType::Symlink => Ok(LeafStat::Symlink),
                        _ => Ok(LeafStat::Special),
                    }
                }
                Err(Errno::NOENT) | Err(Errno::NOTDIR) => Ok(LeafStat::NotFound),
                Err(err) => Err(std::io::Error::from(err))
                    .with_context(|| format!("fstatat {}", Path::new(name).display())),
            }
        }

        pub(crate) fn open_regular_leaf(&self, name: &OsStr) -> Result<(File, fs::Metadata)> {
            let fd = openat(
                &self.fd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("opening regular file {}", Path::new(name).display()))?;
            let file = File::from(fd);
            let meta = file
                .metadata()
                .with_context(|| format!("reading fd metadata for {}", Path::new(name).display()))?;
            if !meta.is_file() {
                bail!(
                    "refusing non-regular entry at {}",
                    Path::new(name).display()
                );
            }
            Ok((file, meta))
        }

        pub(crate) fn read_regular_leaf(&self, name: &OsStr) -> Result<(u32, Vec<u8>)> {
            use std::os::unix::fs::PermissionsExt;
            let (mut file, meta) = self.open_regular_leaf(name)?;
            let mode = meta.permissions().mode() & 0o777;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .with_context(|| format!("reading {}", Path::new(name).display()))?;
            Ok((mode, bytes))
        }

        pub(crate) fn readlink_leaf(&self, name: &OsStr) -> Result<PathBuf> {
            let target = readlinkat(&self.fd, name, Vec::new())
                .with_context(|| format!("readlinkat {}", Path::new(name).display()))?;
            Ok(PathBuf::from(OsStr::from_bytes(target.as_bytes())))
        }

        pub(crate) fn mkdir_leaf(&self, name: &OsStr, mode: u32) -> Result<()> {
            mkdirat(
                &self.fd,
                name,
                Mode::from_bits_truncate((mode & 0o777) as _),
            )
            .with_context(|| format!("mkdirat {}", Path::new(name).display()))
        }

        pub(crate) fn unlink_leaf(&self, name: &OsStr) -> Result<()> {
            unlinkat(&self.fd, name, AtFlags::empty())
                .with_context(|| format!("unlinkat {}", Path::new(name).display()))
        }

        pub(crate) fn rmdir_leaf(&self, name: &OsStr) -> Result<()> {
            unlinkat(&self.fd, name, AtFlags::REMOVEDIR)
                .with_context(|| format!("rmdirat {}", Path::new(name).display()))
        }

        pub(crate) fn write_atomic_leaf(
            &self,
            name: &OsStr,
            bytes: &[u8],
            mode: Option<u32>,
        ) -> Result<()> {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = OsString::from(format!(".rusteron-tmp-{}-{seq}", std::process::id()));

            let fd = openat(
                &self.fd,
                &tmp_name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )
            .with_context(|| format!("creating temp leaf for {}", Path::new(name).display()))?;
            let mut file = File::from(fd);

            let res = (|| -> Result<()> {
                file.write_all(bytes)?;
                if let Some(m) = mode {
                    if m > 0o777 {
                        bail!("refusing special permission bits {:o}", m);
                    }
                    fchmod(&file, Mode::from_bits_truncate((m & 0o777) as _))?;
                }
                file.sync_all()?;
                Ok(())
            })()
            .with_context(|| format!("writing temp leaf for {}", Path::new(name).display()));
            drop(file);

            if let Err(err) = res {
                let _ = unlinkat(&self.fd, &tmp_name, AtFlags::empty());
                return Err(err);
            }

            if let Err(err) = renameat(&self.fd, &tmp_name, &self.fd, name) {
                let _ = unlinkat(&self.fd, &tmp_name, AtFlags::empty());
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("renaming temp leaf to {}", Path::new(name).display()));
            }
            fsync(&self.fd)
                .with_context(|| format!("fsync parent of {}", Path::new(name).display()))?;
            Ok(())
        }

        pub(crate) fn read_dir_names(&self) -> Result<Vec<OsString>> {
            let dup_fd = openat(
                &self.fd,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .context("opening directory iterator handle")?;
            let mut dir = Dir::read_from(&dup_fd).context("initializing Dir iterator")?;
            let mut names = Vec::new();
            for entry_res in &mut dir {
                let entry = entry_res.context("reading directory entry")?;
                let raw = entry.file_name().to_bytes();
                if raw == b"." || raw == b".." {
                    continue;
                }
                names.push(OsStr::from_bytes(raw).to_os_string());
            }
            Ok(names)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[cfg(unix)]
    #[test]
    fn test_dir_handle_stat_leaf_fifo_and_mode_000_and_read_dir() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let fifo = root.join("pipe.fifo");
        assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());

        let locked = root.join("locked.txt");
        fs::write(&locked, b"hidden").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let handle = DirHandle::open_root(root).unwrap();
        assert_eq!(
            handle.stat_leaf(std::ffi::OsStr::new("pipe.fifo")).unwrap(),
            LeafStat::Special
        );
        assert_eq!(
            handle.stat_leaf(std::ffi::OsStr::new("locked.txt")).unwrap(),
            LeafStat::RegularFile { mode: 0o000, len: 6 }
        );
        assert_eq!(
            handle.stat_leaf(std::ffi::OsStr::new("missing")).unwrap(),
            LeafStat::NotFound
        );

        let mut names: Vec<String> = handle
            .read_dir_names()
            .unwrap()
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["locked.txt", "pipe.fifo"]);

        handle
            .write_atomic_leaf(std::ffi::OsStr::new("new.bin"), b"abc", Some(0o755))
            .unwrap();
        assert_eq!(
            handle.stat_leaf(std::ffi::OsStr::new("new.bin")).unwrap(),
            LeafStat::RegularFile { mode: 0o755, len: 3 }
        );

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_wait_with_timeout_kills_process_group() {
        use std::os::unix::process::CommandExt;
        use std::process::Command;
        let mut child = Command::new("sh")
            .args(["-c", "sleep 30"])
            .process_group(0)
            .spawn()
            .unwrap();
        let res = wait_with_timeout(&mut child, Duration::from_millis(100));
        assert!(res.is_err());
    }
}
