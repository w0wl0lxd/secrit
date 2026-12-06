//! The per-store write lock (PLAN section 8.1, step 4).
//!
//! The lock file is keyed by the store file's parent directory (device and
//! inode) and a hash of the file name. It is not keyed by the store file's
//! inode: every write renames a new inode over the file, so an inode key
//! would let two writers hold "the" lock at once.

use std::ffi::OsStr;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::fs::{Dev, FlockOperation, Mode, OFlags, flock, openat};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::config::Env;

const POLL: Duration = Duration::from_millis(25);

#[derive(Debug, thiserror::Error)]
pub enum LockError {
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

/// Resolve the base directory for lock files (v0.2 plan 8.2):
/// `$XDG_RUNTIME_DIR` when it is set to an absolute path; else on Linux,
/// `/run/user/<uid>` when it exists, is not a symlink, is owned by this uid
/// and has exact mode 0700.
pub fn runtime_dir(env: &Env) -> Result<PathBuf, LockError> {
    if let Some(dir) = env("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Ok(dir);
    }
    #[cfg(target_os = "linux")]
    {
        let uid = rustix::process::getuid().as_raw();
        let fallback = PathBuf::from(format!("/run/user/{uid}"));
        check_linux_fallback(&fallback, uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(LockError::NoRuntimeDir)
    }
}

/// Check a candidate `/run/user/<uid>` fallback directory: it must exist, be
/// a real directory (not a symlink), be owned by `uid`, and have mode 0700
/// (v0.2 plan 8.2).
#[cfg(any(target_os = "linux", test))]
fn check_linux_fallback(dir: &Path, uid: u32) -> Result<PathBuf, LockError> {
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Err(LockError::NoRuntimeDir);
    };
    let bad = |reason| LockError::UnsafeDir {
        path: dir.to_path_buf(),
        reason,
    };
    if !meta.is_dir() {
        return Err(bad("not a directory (or a symlink)"));
    }
    if meta.uid() != uid {
        return Err(bad("owned by another user"));
    }
    if meta.mode() & 0o777 != 0o700 {
        return Err(bad("mode must be 0700"));
    }
    Ok(dir.to_path_buf())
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
pub fn acquire(path: &Path, timeout: Duration) -> Result<StoreLock, LockError> {
    let dir = path.parent().ok_or(LockError::NoRuntimeDir)?;
    ensure_private_dir(dir)?;
    let io = |e: std::io::Error| LockError::Io {
        path: path.to_path_buf(),
        source: e,
    };
    let fd = openat(
        rustix::fs::CWD,
        path,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| io(e.into()))?;
    let deadline = Instant::now() + timeout;
    loop {
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                return Ok(StoreLock {
                    _file: File::from(fd),
                });
            }
            Err(Errno::WOULDBLOCK | Errno::INTR) => {
                if crate::signals::pending() {
                    return Err(LockError::Interrupted);
                }
                if Instant::now() >= deadline {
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

fn ensure_private_dir(dir: &Path) -> Result<(), LockError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(LockError::Io {
                path: dir.to_path_buf(),
                source: e,
            });
        }
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| LockError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;
    let bad = |reason| LockError::UnsafeDir {
        path: dir.to_path_buf(),
        reason,
    };
    if !meta.is_dir() {
        return Err(bad("not a directory (or a symlink)"));
    }
    if meta.uid() != rustix::process::getuid().as_raw() {
        return Err(bad("owned by another user"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(bad("readable or writable by group or others"));
    }
    Ok(())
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
    fn linux_fallback_requires_owned_0700_dir() {
        let root = tempfile::tempdir().unwrap();
        let uid = rustix::process::getuid().as_raw();
        let missing = root.path().join("missing");
        assert!(matches!(
            check_linux_fallback(&missing, uid),
            Err(LockError::NoRuntimeDir)
        ));

        let good = root.path().join("run-user");
        std::fs::create_dir(&good).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(check_linux_fallback(&good, uid).unwrap(), good);

        // Any mode other than 0700 is refused.
        for bad_mode in [0o755, 0o750, 0o770, 0o777, 0o500] {
            std::fs::set_permissions(&good, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            let err = check_linux_fallback(&good, uid).unwrap_err();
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
            check_linux_fallback(&good, other_uid),
            Err(LockError::UnsafeDir { .. })
        ));

        // A symlink to a 0700 directory is refused.
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert!(matches!(
            check_linux_fallback(&link, uid),
            Err(LockError::UnsafeDir { .. })
        ));
    }
}
