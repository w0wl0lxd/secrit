//! The per-store write lock (PLAN section 8.1, step 4).
//!
//! The lock file is keyed by the store file's parent directory (device and
//! inode) and a hash of the file name. It is not keyed by the store file's
//! inode: every write renames a new inode over the file, so an inode key
//! would let two writers hold "the" lock at once.

use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{Dev, FileType, FlockOperation, Mode, OFlags, flock, fstat, mkdirat, openat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::config::Env;

const POLL: Duration = Duration::from_millis(25);

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[cfg(target_os = "macos")]
    #[error(
        "XDG_RUNTIME_DIR is not set to an absolute path (and no private $TMPDIR under /private/var/folders/ exists); set XDG_RUNTIME_DIR to a mode 0700 directory you own (secrit does not fall back to /tmp)"
    )]
    NoRuntimeDir,
    #[cfg(not(target_os = "macos"))]
    #[error(
        "XDG_RUNTIME_DIR is not set to an absolute path (and no private /run/user/<uid> directory exists); set XDG_RUNTIME_DIR to a mode 0700 directory you own (secrit does not fall back to /tmp)"
    )]
    NoRuntimeDir,
    #[error("refusing lock directory {}: {reason}", path.display())]
    UnsafeDir { path: PathBuf, reason: &'static str },
    #[error("lock {}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("timed out after {secs}s waiting for lock {}", path.display())]
    Timeout { path: PathBuf, secs: u64 },
    #[error("interrupted by a signal while waiting for the lock; nothing was written")]
    Interrupted,
}

/// The resolved runtime directory, or why none is usable. Stored in backends
/// and re-checked at lock acquisition so an unsafe fallback directory
/// propagates as [`LockError::UnsafeDir`] (exit 3) instead of becoming
/// [`LockError::NoRuntimeDir`] (exit 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeDir {
    /// `$XDG_RUNTIME_DIR` (absolute path).
    Explicit(PathBuf),
    /// Platform fallback directory (Linux `/run/user/<uid>`, macOS
    /// canonicalized `$TMPDIR` under `/private/var/folders/`), validated with
    /// `O_NOFOLLOW` + `fstat` both at resolution and when opening the lock.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    Fallback(PathBuf),
    /// No runtime directory is available.
    Missing,
    /// A fallback candidate exists but failed the ownership/mode/symlink check.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    Unsafe { path: PathBuf, reason: &'static str },
}

impl RuntimeDir {
    /// Check that the runtime directory is usable and return it, or return
    /// [`LockError::NoRuntimeDir`] / [`LockError::UnsafeDir`] without losing
    /// the error variant.
    pub fn as_path(&self) -> Result<&Path, LockError> {
        match self {
            Self::Explicit(p) | Self::Fallback(p) => Ok(p),
            Self::Missing => Err(LockError::NoRuntimeDir),
            Self::Unsafe { path, reason } => Err(LockError::UnsafeDir {
                path: path.clone(),
                reason,
            }),
        }
    }
}

/// The canonical macOS per-user temporary directory prefix (v0.2 plan 8.2).
#[cfg(target_os = "macos")]
const MACOS_TMPDIR_PREFIX: &str = "/private/var/folders";

/// macOS `/var` is a symlink to `private/var`; `$TMPDIR` typically starts with
/// `/var/folders/...` rather than `/private/var/folders/...`.
#[cfg(target_os = "macos")]
const MACOS_TMPDIR_VAR_ALIAS: &str = "/var/folders";

/// Resolve the base directory for lock files (v0.2 plan 8.2), returning a
/// cloneable [`RuntimeDir`] that preserves [`LockError::UnsafeDir`] until lock
/// acquisition time: `$XDG_RUNTIME_DIR` when it is set to an absolute path;
/// else on Linux, `/run/user/<uid>` when it exists, is not a symlink, is owned
/// by this uid and has exact mode 0700; else on macOS, `$TMPDIR` when it lies
/// strictly under `/private/var/folders/` (after rewriting a leading
/// `/var/folders/` alias), is not a symlink, is owned by this uid and has exact
/// mode 0700.
#[must_use]
pub fn resolve_runtime_dir(env: &Env) -> RuntimeDir {
    if let Some(dir) = env("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return RuntimeDir::Explicit(dir);
    }
    #[cfg(target_os = "linux")]
    {
        let uid = rustix::process::getuid().as_raw();
        let fallback = PathBuf::from(format!("/run/user/{uid}"));
        resolve_fallback_dir(&fallback, uid)
    }
    #[cfg(target_os = "macos")]
    {
        let uid = rustix::process::getuid().as_raw();
        let Some(tmpdir) = env("TMPDIR").map(PathBuf::from).filter(|p| p.is_absolute()) else {
            return RuntimeDir::Missing;
        };
        resolve_macos_tmpdir_fallback(
            &tmpdir,
            Path::new(MACOS_TMPDIR_VAR_ALIAS),
            Path::new(MACOS_TMPDIR_PREFIX),
            uid,
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        RuntimeDir::Missing
    }
}

/// Open and validate a candidate fallback runtime directory via
/// `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `fstat`: it
/// must exist, be a real directory (not a symlink), be owned by `uid`, and
/// have exact mode 0700 (v0.2 plan 8.2).
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn open_fallback_dir(dir: &Path, uid: u32) -> Result<OwnedFd, LockError> {
    let bad = |reason| LockError::UnsafeDir {
        path: dir.to_path_buf(),
        reason,
    };
    let fd = match openat(
        rustix::fs::CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Err(LockError::NoRuntimeDir),
        Err(Errno::LOOP | Errno::NOTDIR) => return Err(bad("not a directory (or a symlink)")),
        Err(e) => {
            return Err(LockError::Io {
                path: dir.to_path_buf(),
                source: e.into(),
            });
        }
    };
    let st = fstat(&fd).map_err(|e| LockError::Io {
        path: dir.to_path_buf(),
        source: e.into(),
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(bad("not a directory (or a symlink)"));
    }
    if st.st_uid != uid {
        return Err(bad("owned by another user"));
    }
    if st.st_mode & 0o777 != 0o700 {
        return Err(bad("mode must be 0700"));
    }
    Ok(fd)
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn resolve_fallback_dir(dir: &Path, uid: u32) -> RuntimeDir {
    match open_fallback_dir(dir, uid) {
        Ok(_fd) => RuntimeDir::Fallback(dir.to_path_buf()),
        Err(LockError::UnsafeDir { path, reason }) => RuntimeDir::Unsafe { path, reason },
        Err(
            LockError::NoRuntimeDir
            | LockError::Io { .. }
            | LockError::Timeout { .. }
            | LockError::Interrupted,
        ) => RuntimeDir::Missing,
    }
}

/// Strip trailing slashes from an absolute path (preserving `"/"`) so
/// `symlink_metadata` inspects the leaf entry itself instead of following a
/// trailing symlink.
#[cfg(any(target_os = "macos", test))]
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let trimmed = bytes.iter().rposition(|&b| b != b'/').map_or(
        if bytes.is_empty() {
            &bytes[..0]
        } else {
            &bytes[..1]
        },
        |last| &bytes[..=last],
    );
    PathBuf::from(OsStr::from_bytes(trimmed))
}

/// Resolve the macOS `$TMPDIR` fallback (v0.2 plan 8.2): strip trailing
/// slashes, reject `..` traversal components, rewrite only the known macOS
/// `/var/folders/...` -> `/private/var/folders/...` alias, require the path to
/// lie strictly under `allowed_prefix`, check `symlink_metadata` so a symlink
/// at the leaf `$TMPDIR` is rejected as [`RuntimeDir::Unsafe`] instead of
/// being dereferenced, and validate the directory with
/// `openat(O_NOFOLLOW | O_DIRECTORY)` + `fstat` for `uid` and mode `0700`.
#[cfg(any(target_os = "macos", test))]
fn resolve_macos_tmpdir_fallback(
    tmpdir: &Path,
    var_alias_prefix: &Path,
    allowed_prefix: &Path,
    uid: u32,
) -> RuntimeDir {
    let clean = strip_trailing_slashes(tmpdir);
    if clean
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return RuntimeDir::Missing;
    }
    let normalized = if let Ok(rest) = clean.strip_prefix(var_alias_prefix) {
        allowed_prefix.join(rest)
    } else {
        clean
    };
    if !normalized.starts_with(allowed_prefix) || normalized == allowed_prefix {
        return RuntimeDir::Missing;
    }
    match std::fs::symlink_metadata(&normalized) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return RuntimeDir::Unsafe {
                path: normalized,
                reason: "is a symlink",
            };
        }
        Ok(_) => {}
        Err(_) => return RuntimeDir::Missing,
    }
    resolve_fallback_dir(&normalized, uid)
}

/// A held lock. Dropping it closes the file, which releases the `flock`.
#[derive(Debug)]
pub struct StoreLock {
    _file: File,
}

/// Lower-case hex of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

/// The lock file path for `basename` in the directory `(dir_dev, dir_ino)`.
#[must_use]
pub fn lock_path(runtime_dir: &Path, dir_dev: Dev, dir_ino: u64, basename: &OsStr) -> PathBuf {
    let digest = Sha256::digest(basename.as_bytes());
    let short = hex(&digest[..8]);
    runtime_dir
        .join("secrit")
        .join(format!("{dir_dev:x}-{dir_ino:x}-{short}.lock"))
}

/// The lock file path of a store that is not a file (v0.2 plan 5.3): a
/// hash of the backend kind and the raw bytes of each part of the
/// location. Each part goes in with its length first, so two different
/// lists of parts never give the same input.
#[must_use]
pub fn keyed_lock_path(runtime_dir: &Path, kind: &str, parts: &[&[u8]]) -> PathBuf {
    let mut h = Sha256::new();
    for part in std::iter::once(kind.as_bytes()).chain(parts.iter().copied()) {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    let short = hex(&h.finalize()[..8]);
    runtime_dir
        .join("secrit")
        .join(format!("{kind}-{short}.lock"))
}

/// Take an exclusive lock on `path`, waiting at most `timeout`.
///
/// Opens the base runtime directory, creates and opens `secrit/` relative to
/// it via `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` + `fstat`, and
/// opens the lock file relative to the validated `secrit/` fd, closing the
/// TOCTOU window between validation and lock creation.
#[cfg(test)]
pub fn acquire(path: &Path, timeout: Duration) -> Result<StoreLock, LockError> {
    acquire_inner(path, timeout, false)
}

/// Acquire a lock relative to a resolved [`RuntimeDir`], enforcing the strict
/// 0700 fallback rule directly on the opened directory fd when the runtime
/// directory came from a platform fallback (Linux `/run/user/<uid>` or macOS
/// `$TMPDIR`).
pub fn acquire_in(
    runtime: &RuntimeDir,
    lock_file: &Path,
    timeout: Duration,
) -> Result<StoreLock, LockError> {
    let _ = runtime.as_path()?;
    acquire_inner(
        lock_file,
        timeout,
        matches!(runtime, RuntimeDir::Fallback(_)),
    )
}

fn acquire_inner(
    path: &Path,
    timeout: Duration,
    require_base_0700: bool,
) -> Result<StoreLock, LockError> {
    let secrit_dir = path.parent().ok_or(LockError::NoRuntimeDir)?;
    let lock_name = path.file_name().ok_or(LockError::NoRuntimeDir)?;
    let dir_fd = open_private_lock_dir(secrit_dir, require_base_0700)?;
    let uid = rustix::process::getuid().as_raw();
    let io = |e: std::io::Error| LockError::Io {
        path: path.to_path_buf(),
        source: e,
    };
    let fd = openat(
        &dir_fd,
        lock_name,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| match e {
        Errno::LOOP => LockError::UnsafeDir {
            path: path.to_path_buf(),
            reason: "lock file is a symlink",
        },
        other => io(other.into()),
    })?;
    let st = fstat(&fd).map_err(|e| io(e.into()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(LockError::UnsafeDir {
            path: path.to_path_buf(),
            reason: "lock file is not a regular file",
        });
    }
    if st.st_uid != uid {
        return Err(LockError::UnsafeDir {
            path: path.to_path_buf(),
            reason: "lock file is owned by another user",
        });
    }
    let started = Instant::now();
    let deadline = started + timeout;
    loop {
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                tracing::debug!(
                    lock_path = %path.display(),
                    wait_ms = started.elapsed().as_millis(),
                    "acquired store lock"
                );
                return Ok(StoreLock {
                    _file: File::from(fd),
                });
            }
            Err(Errno::WOULDBLOCK | Errno::INTR) => {
                if crate::signals::pending() {
                    tracing::debug!(
                        lock_path = %path.display(),
                        wait_ms = started.elapsed().as_millis(),
                        "store lock wait interrupted"
                    );
                    return Err(LockError::Interrupted);
                }
                if Instant::now() >= deadline {
                    tracing::warn!(
                        lock_path = %path.display(),
                        timeout_secs = timeout.as_secs(),
                        "timed out waiting for store lock"
                    );
                    return Err(LockError::Timeout {
                        path: path.to_path_buf(),
                        secs: timeout.as_secs(),
                    });
                }
                std::thread::sleep(POLL);
            }
            Err(e) => return Err(io(e.into())),
        }
    }
}

/// Open and validate a directory without following a trailing symlink.
fn open_dir_nofollow(
    dirfd: impl rustix::fd::AsFd,
    target: &OsStr,
    display_path: &Path,
) -> Result<(OwnedFd, rustix::fs::Stat), LockError> {
    let fd = openat(
        dirfd,
        target,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::LOOP | Errno::NOTDIR => LockError::UnsafeDir {
            path: display_path.to_path_buf(),
            reason: "not a directory (or a symlink)",
        },
        other => LockError::Io {
            path: display_path.to_path_buf(),
            source: other.into(),
        },
    })?;
    let st = fstat(&fd).map_err(|e| LockError::Io {
        path: display_path.to_path_buf(),
        source: e.into(),
    })?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(LockError::UnsafeDir {
            path: display_path.to_path_buf(),
            reason: "not a directory (or a symlink)",
        });
    }
    Ok((fd, st))
}

/// Open the base runtime directory (without following a trailing symlink) and
/// create/open `secrit/` relative to that fd, verifying ownership and mode
/// via `fstat` on the open descriptor.
fn open_private_lock_dir(secrit_dir: &Path, require_base_0700: bool) -> Result<OwnedFd, LockError> {
    let uid = rustix::process::getuid().as_raw();
    let bad = |path: &Path, reason| LockError::UnsafeDir {
        path: path.to_path_buf(),
        reason,
    };
    let (base_fd, sub_name) = match (secrit_dir.parent(), secrit_dir.file_name()) {
        (Some(base), Some(name)) if !base.as_os_str().is_empty() => {
            let (base_fd, bst) = open_dir_nofollow(rustix::fs::CWD, base.as_os_str(), base)?;
            if bst.st_uid != uid {
                return Err(bad(base, "owned by another user"));
            }
            if require_base_0700 {
                if bst.st_mode & 0o777 != 0o700 {
                    return Err(bad(base, "mode must be 0700"));
                }
            } else if bst.st_mode & 0o022 != 0 {
                return Err(bad(base, "writable by group or others"));
            }
            (Some(base_fd), name)
        }
        _ => (None, secrit_dir.as_os_str()),
    };

    let mkdir_res = match &base_fd {
        Some(bfd) => mkdirat(bfd, sub_name, Mode::from_raw_mode(0o700)),
        None => mkdirat(rustix::fs::CWD, secrit_dir, Mode::from_raw_mode(0o700)),
    };
    match mkdir_res {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => {
            return Err(LockError::Io {
                path: secrit_dir.to_path_buf(),
                source: e.into(),
            });
        }
    }

    let (dir_fd, st) = match &base_fd {
        Some(bfd) => open_dir_nofollow(bfd, sub_name, secrit_dir)?,
        None => open_dir_nofollow(rustix::fs::CWD, secrit_dir.as_os_str(), secrit_dir)?,
    };
    if st.st_uid != uid {
        return Err(bad(secrit_dir, "owned by another user"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(bad(secrit_dir, "readable or writable by group or others"));
    }
    Ok(dir_fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn lock_path_is_stable_and_distinct() {
        let r = Path::new("/run/user/1000");
        let a = lock_path(r, 1, 2, OsStr::new("a.yaml"));
        assert_eq!(a, lock_path(r, 1, 2, OsStr::new("a.yaml")));
        assert_ne!(a, lock_path(r, 1, 2, OsStr::new("b.yaml")));
        assert_ne!(a, lock_path(r, 1, 3, OsStr::new("a.yaml")));
        assert!(a.starts_with("/run/user/1000/secrit"));
    }

    #[test]
    fn keyed_lock_path_depends_on_kind_and_location() {
        let r = Path::new("/run/user/1000");
        let a = keyed_lock_path(r, "secret-service", &[b"c", b"s"]);
        assert_eq!(a, keyed_lock_path(r, "secret-service", &[b"c", b"s"]));
        assert_ne!(a, keyed_lock_path(r, "secret-service", &[b"c", b"t"]));
        assert_ne!(a, keyed_lock_path(r, "keychain", &[b"c", b"s"]));
        // The parts are framed: moving a byte across a boundary changes it.
        assert_ne!(a, keyed_lock_path(r, "secret-service", &[b"cs", b""]));
        assert_ne!(a, keyed_lock_path(r, "secret-service", &[b"c", b"", b"s"]));
        assert!(a.starts_with("/run/user/1000/secrit"));
        let file = a.file_stem().unwrap().to_string_lossy().into_owned();
        assert!(file.starts_with("secret-service-"), "{file}");
        assert_eq!(a.extension().unwrap(), "lock");
    }

    #[test]
    fn second_lock_times_out_until_first_drops() {
        let rt = tempfile::tempdir().unwrap();
        let p = lock_path(rt.path(), 1, 2, OsStr::new("s.yaml"));
        let first = acquire(&p, Duration::from_secs(1)).unwrap();
        let err = acquire(&p, Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, LockError::Timeout { .. }));
        drop(first);
        assert!(acquire(&p, Duration::from_millis(100)).is_ok());
        let mode = std::fs::metadata(p.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn refuses_a_shared_lock_dir() {
        let rt = tempfile::tempdir().unwrap();
        let dir = rt.path().join("secrit");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let p = lock_path(rt.path(), 1, 2, OsStr::new("s.yaml"));
        assert!(matches!(
            acquire(&p, Duration::from_millis(10)),
            Err(LockError::UnsafeDir { .. })
        ));
    }

    /// v0.2 plan 8.2 (S16): fallback to `/run/user/<uid>` succeeds when the
    /// directory exists, is owned by the uid and has mode 0700, and refuses
    /// any other mode, a symlink, or another owner.
    #[test]
    fn fallback_dir_requires_owned_0700_dir() {
        let root = tempfile::tempdir().unwrap();
        let uid = rustix::process::getuid().as_raw();
        let missing = root.path().join("missing");
        assert!(matches!(
            open_fallback_dir(&missing, uid),
            Err(LockError::NoRuntimeDir)
        ));

        let good = root.path().join("run-user");
        std::fs::create_dir(&good).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(open_fallback_dir(&good, uid).is_ok());

        // Any mode other than 0700 is refused.
        for bad_mode in [0o755, 0o750, 0o770, 0o777, 0o500] {
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = open_fallback_dir(&good, uid).unwrap_err();
            assert!(
                matches!(err, LockError::UnsafeDir { .. }),
                "mode {bad_mode:o}: {err}"
            );
            assert!(err.to_string().contains("0700"), "mode {bad_mode:o}: {err}");
        }
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Another owner is refused.
        let other_uid = uid.wrapping_add(1);
        assert!(matches!(
            open_fallback_dir(&good, other_uid),
            Err(LockError::UnsafeDir { .. })
        ));

        // A symlink to a 0700 directory is refused.
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(matches!(
            open_fallback_dir(&link, uid),
            Err(LockError::UnsafeDir { .. })
        ));
    }

    /// v0.2 plan 8.2 (S17): macOS `$TMPDIR` fallback accepts a 0700 directory
    /// strictly under the allowed prefix (including through the `/var/folders`
    /// -> `/private/var/folders` alias and with a trailing slash), rejects
    /// paths outside the prefix (such as `/tmp`) or containing `..`, and
    /// surfaces a symlinked `$TMPDIR`, non-0700, or wrong-owner dir as
    /// `RuntimeDir::Unsafe`.
    #[test]
    fn macos_tmpdir_fallback_checks_prefix_owner_and_mode() {
        let root = tempfile::tempdir().unwrap();
        let uid = rustix::process::getuid().as_raw();
        let canonical_root = std::fs::canonicalize(root.path()).unwrap();
        let allowed = canonical_root.join("private").join("var").join("folders");
        let per_user = allowed.join("ab").join("user-t");
        std::fs::create_dir_all(&per_user).unwrap();
        std::fs::set_permissions(&per_user, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Symlinked alias (mirrors macOS `/var/folders/...` -> `/private/var/folders/...`).
        let var_alias = canonical_root.join("var");
        std::os::unix::fs::symlink(canonical_root.join("private").join("var"), &var_alias).unwrap();
        let var_folders = var_alias.join("folders");
        let via_alias = var_folders.join("ab").join("user-t");

        assert_eq!(
            resolve_macos_tmpdir_fallback(&via_alias, &var_folders, &allowed, uid),
            RuntimeDir::Fallback(per_user.clone())
        );

        // Trailing slash (as macOS launchd sets on `$TMPDIR`) is stripped cleanly.
        let mut with_slash = via_alias.as_os_str().to_os_string();
        with_slash.push("/");
        assert_eq!(
            resolve_macos_tmpdir_fallback(Path::new(&with_slash), &var_folders, &allowed, uid),
            RuntimeDir::Fallback(per_user.clone())
        );

        // Acquiring a lock through the resolved Fallback works end to end.
        let resolved = resolve_macos_tmpdir_fallback(&via_alias, &var_folders, &allowed, uid);
        let lp = lock_path(resolved.as_path().unwrap(), 1, 2, OsStr::new("s.yaml"));
        assert!(acquire_in(&resolved, &lp, Duration::from_millis(50)).is_ok());

        // The prefix itself is not a per-user TMPDIR.
        assert_eq!(
            resolve_macos_tmpdir_fallback(&allowed, &var_folders, &allowed, uid),
            RuntimeDir::Missing
        );

        // A directory outside the allowed prefix (e.g. `/tmp`) is ignored.
        let outside = canonical_root.join("tmp-like");
        std::fs::create_dir(&outside).unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            resolve_macos_tmpdir_fallback(&outside, &var_folders, &allowed, uid),
            RuntimeDir::Missing
        );

        // A path with `..` traversal is ignored.
        let traversal = allowed.join("ab").join("..").join("ab").join("user-t");
        assert_eq!(
            resolve_macos_tmpdir_fallback(&traversal, &var_folders, &allowed, uid),
            RuntimeDir::Missing
        );

        // A non-existent path returns Missing.
        assert_eq!(
            resolve_macos_tmpdir_fallback(&allowed.join("nope"), &var_folders, &allowed, uid),
            RuntimeDir::Missing
        );

        // Wrong owner under the prefix surfaces as Unsafe.
        let other_uid = uid.wrapping_add(1);
        assert!(matches!(
            resolve_macos_tmpdir_fallback(&via_alias, &var_folders, &allowed, other_uid),
            RuntimeDir::Unsafe { .. }
        ));

        // Mode other than 0700 under the prefix surfaces as Unsafe.
        std::fs::set_permissions(&per_user, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            resolve_macos_tmpdir_fallback(&via_alias, &var_folders, &allowed, uid),
            RuntimeDir::Unsafe { .. }
        ));
        std::fs::set_permissions(&per_user, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// A symlinked `$TMPDIR` (even when pointing at a valid 0700 directory
    /// under the allowed prefix, and even with a trailing slash) must be
    /// rejected as `RuntimeDir::Unsafe` rather than silently dereferenced.
    #[test]
    fn macos_tmpdir_fallback_rejects_symlink_as_unsafe() {
        let root = tempfile::tempdir().unwrap();
        let uid = rustix::process::getuid().as_raw();
        let canonical_root = std::fs::canonicalize(root.path()).unwrap();
        let allowed = canonical_root.join("private").join("var").join("folders");
        let per_user = allowed.join("ab").join("user-t");
        std::fs::create_dir_all(&per_user).unwrap();
        std::fs::set_permissions(&per_user, std::fs::Permissions::from_mode(0o700)).unwrap();

        let var_alias = canonical_root.join("var");
        std::os::unix::fs::symlink(canonical_root.join("private").join("var"), &var_alias).unwrap();
        let var_folders = var_alias.join("folders");

        let link = allowed.join("ab").join("link-t");
        std::os::unix::fs::symlink(&per_user, &link).unwrap();

        assert!(matches!(
            resolve_macos_tmpdir_fallback(&link, &var_folders, &allowed, uid),
            RuntimeDir::Unsafe {
                reason: "is a symlink",
                ..
            }
        ));

        let mut link_with_slash = link.as_os_str().to_os_string();
        link_with_slash.push("/");
        assert!(matches!(
            resolve_macos_tmpdir_fallback(Path::new(&link_with_slash), &var_folders, &allowed, uid),
            RuntimeDir::Unsafe {
                reason: "is a symlink",
                ..
            }
        ));

        // A symlink outside the allowed prefix (e.g. `/tmp` -> `/private/tmp`)
        // is ignored as `Missing`, not treated as an unsafe fallback candidate.
        let outside_dir = canonical_root.join("private").join("tmp");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_link = canonical_root.join("tmp");
        std::os::unix::fs::symlink(&outside_dir, &outside_link).unwrap();
        assert_eq!(
            resolve_macos_tmpdir_fallback(&outside_link, &var_folders, &allowed, uid),
            RuntimeDir::Missing
        );
    }

    /// `UnsafeDir` from an unsafe fallback candidate must propagate through
    /// `RuntimeDir::as_path` and `acquire_in` as `LockError::UnsafeDir`
    /// (exit 3), not be collapsed into `LockError::NoRuntimeDir` (exit 1).
    #[test]
    fn unsafe_fallback_dir_propagates_as_unsafe_dir_not_no_runtime_dir() {
        let root = tempfile::tempdir().unwrap();
        let uid = rustix::process::getuid().as_raw();
        let bad_dir = root.path().join("run-user-bad");
        std::fs::create_dir(&bad_dir).unwrap();
        std::fs::set_permissions(&bad_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let resolved = resolve_fallback_dir(&bad_dir, uid);
        assert!(matches!(
            resolved.as_path(),
            Err(LockError::UnsafeDir { .. })
        ));
        let dummy = lock_path(&bad_dir, 1, 2, OsStr::new("s.yaml"));
        assert!(matches!(
            acquire_in(&resolved, &dummy, Duration::from_millis(10)),
            Err(LockError::UnsafeDir { .. })
        ));
    }

    #[test]
    fn acquire_refuses_symlinked_lock_dir_and_lock_file() {
        let rt = tempfile::tempdir().unwrap();
        let real = rt.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&real, rt.path().join("secrit")).unwrap();
        let p = lock_path(rt.path(), 1, 2, OsStr::new("s.yaml"));
        assert!(matches!(
            acquire(&p, Duration::from_millis(10)),
            Err(LockError::UnsafeDir { .. })
        ));

        let rt2 = tempfile::tempdir().unwrap();
        let secrit_dir = rt2.path().join("secrit");
        std::fs::create_dir(&secrit_dir).unwrap();
        std::fs::set_permissions(&secrit_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let p2 = lock_path(rt2.path(), 1, 2, OsStr::new("s.yaml"));
        let decoy = rt2.path().join("decoy");
        std::fs::write(&decoy, "").unwrap();
        std::os::unix::fs::symlink(&decoy, &p2).unwrap();
        assert!(matches!(
            acquire(&p2, Duration::from_millis(10)),
            Err(LockError::UnsafeDir { .. })
        ));
    }
}
