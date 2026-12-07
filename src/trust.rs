//! Ownership and mode checks for files that steer secrit but are not the
//! store file: a configured or `PATH` tool binary (SEC-10, v0.2 plan 8.1),
//! the `.sops.yaml` that secrit passes to sops (SEC-12), and the sops key
//! sources of v0.2 (plan 6.2): a key command and an age plugin directory.
//!
//! The rule: every directory traversed and every symlink hop followed must be
//! owned by this user, root, or the Nix store, and no traversed directory may
//! be writable by group or others (a sticky directory is accepted). The final
//! target must be a regular file owned by this user, root, or the Nix store,
//! and not writable by group or others. A Nix store path passes: it is
//! root-owned and read-only.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

/// The uid that an unmapped owner shows as inside a user namespace.
const DEFAULT_OVERFLOW_UID: u32 = 65534;

/// Maximum symlink expansions allowed while walking a path (matches Linux `MAXSYMLINKS`).
const MAX_SYMLINK_HOPS: usize = 40;

fn overflow_uid() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(DEFAULT_OVERFLOW_UID)
}

/// Whether an owner `uid` with `mode` is a trusted Nix store entry: under
/// `/nix/store/`, writable by nobody, and owned by root. In a user namespace
/// (the Nix build sandbox) root is unmapped and shows as the overflow uid.
#[must_use]
pub fn nix_store_owner_ok(target: &Path, uid: u32, mode: u32, overflow: u32) -> bool {
    target.starts_with("/nix/store/") && mode & 0o222 == 0 && (uid == 0 || uid == overflow)
}

/// Whether `target` is a trusted Nix store entry (see [`nix_store_owner_ok`]).
/// Symlinks on Linux always report mode `0777`, so a symlink under
/// `/nix/store/` (whose parent directory is already checked read-only) is
/// trusted when owned by root or `overflow_uid()`.
#[must_use]
pub fn in_nix_store(target: &Path, meta: &Metadata) -> bool {
    let overflow = overflow_uid();
    if meta.file_type().is_symlink() {
        return target.starts_with("/nix/store/") && (meta.uid() == 0 || meta.uid() == overflow);
    }
    nix_store_owner_ok(target, meta.uid(), meta.mode(), overflow)
}

/// Whether the owner of `target` is this user, root, or the Nix store.
fn owner_ok(target: &Path, meta: &Metadata) -> bool {
    let uid = meta.uid();
    uid == rustix::process::getuid().as_raw() || uid == 0 || in_nix_store(target, meta)
}

/// Why a file is not trusted.
#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Unsafe(&'static str),
}

const STICKY: u32 = 0o1000;

/// Whether `dir` is `/`, `/nix`, or `/nix/store` with host-root ownership
/// (uid 0, or the Linux user-namespace `overflow_uid()` inside a Nix build
/// sandbox) and safe permissions (sticky on `/nix/store`, non-writable by
/// group/others on `/` and `/nix`).
fn nix_sandbox_ancestor_ok(dir: &Path, uid: u32, mode: u32, overflow: u32) -> bool {
    if uid != 0 && uid != overflow {
        return false;
    }
    if dir == Path::new("/nix/store") {
        return mode & 0o002 == 0 && (mode & 0o022 == 0 || mode & STICKY != 0);
    }
    (dir == Path::new("/") || dir == Path::new("/nix")) && mode & 0o022 == 0
}

/// Check that a directory's metadata is owned by this user, root, or the Nix
/// store, and is not writable by group or others (unless sticky).
fn check_dir_meta(dir: &Path, meta: &Metadata) -> Result<(), TrustError> {
    if nix_sandbox_ancestor_ok(dir, meta.uid(), meta.mode(), overflow_uid()) {
        return Ok(());
    }
    if !owner_ok(dir, meta) {
        return Err(TrustError::Unsafe("its directory is owned by another user"));
    }
    if meta.mode() & 0o022 != 0 && meta.mode() & STICKY == 0 {
        return Err(TrustError::Unsafe(
            "its directory is writable by group or others",
        ));
    }
    Ok(())
}

/// One queued path step while expanding symlinks explicitly.
enum Step {
    Root,
    Parent,
    Normal(OsString),
}

fn push_components(path: &Path, out: &mut Vec<Step>) -> Result<(), TrustError> {
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push(Step::Root),
            Component::CurDir => {}
            Component::ParentDir => out.push(Step::Parent),
            Component::Normal(s) => out.push(Step::Normal(s.to_os_string())),
            Component::Prefix(_) => return Err(TrustError::Unsafe("unsupported path prefix")),
        }
    }
    Ok(())
}

/// Walk `path` component by component, expanding every symlink hop explicitly
/// (bounded by [`MAX_SYMLINK_HOPS`]) and checking every traversed directory
/// and symlink along the way. Returns the resolved canonical path and its
/// final `symlink_metadata`.
fn resolve_trusted(path: &Path) -> Result<(PathBuf, Metadata), TrustError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut initial = Vec::new();
    push_components(&abs, &mut initial)?;
    let mut pending: VecDeque<Step> = initial.into();

    let mut current = PathBuf::from("/");
    let mut current_meta = std::fs::symlink_metadata(&current)?;
    check_dir_meta(&current, &current_meta)?;
    let mut hops: usize = 0;

    while let Some(step) = pending.pop_front() {
        match step {
            Step::Root => {
                current = PathBuf::from("/");
                current_meta = std::fs::symlink_metadata(&current)?;
                check_dir_meta(&current, &current_meta)?;
            }
            Step::Parent => {
                current.pop();
                current_meta = std::fs::symlink_metadata(&current)?;
                check_dir_meta(&current, &current_meta)?;
            }
            Step::Normal(part) => {
                let next = current.join(&part);
                let meta = std::fs::symlink_metadata(&next)?;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(TrustError::Unsafe("too many levels of symbolic links"));
                    }
                    if !owner_ok(&next, &meta) {
                        return Err(TrustError::Unsafe("a symlink is owned by another user"));
                    }
                    let target = std::fs::read_link(&next)?;
                    let mut expanded = Vec::new();
                    push_components(&target, &mut expanded)?;
                    for s in expanded.into_iter().rev() {
                        pending.push_front(s);
                    }
                } else if ft.is_dir() {
                    // Only intermediate directories are checked with the
                    // parent-directory rule here; the caller inspects the
                    // final target itself (for example check_file rejects
                    // directories as "not a regular file").
                    if !pending.is_empty() {
                        check_dir_meta(&next, &meta)?;
                    }
                    current = next;
                    current_meta = meta;
                } else if pending.is_empty() {
                    current = next;
                    current_meta = meta;
                } else {
                    // A non-directory with more path components remaining
                    // fails with ENOTDIR, matching OS path resolution.
                    let _ = std::fs::symlink_metadata(next.join("x"))?;
                    return Err(TrustError::Unsafe("not a directory"));
                }
            }
        }
    }
    Ok((current, current_meta))
}

/// Check `path` by the rule above. Returns the resolved target.
pub fn check_file(path: &Path) -> Result<PathBuf, TrustError> {
    let (target, meta) = resolve_trusted(path)?;
    if !meta.is_file() {
        return Err(TrustError::Unsafe("not a regular file"));
    }
    if !owner_ok(&target, &meta) {
        return Err(TrustError::Unsafe("owned by another user"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(TrustError::Unsafe("writable by group or others"));
    }
    if target.parent().is_none() {
        return Err(TrustError::Unsafe("it has no parent directory"));
    }
    Ok(target)
}

/// [`check_file`], and the owner may execute the file (v0.2 plan 6.2: a
/// key command or an age plugin).
pub fn check_executable(path: &Path) -> Result<PathBuf, TrustError> {
    let target = check_file(path)?;
    let meta = std::fs::metadata(&target)?;
    if meta.mode() & 0o100 == 0 {
        return Err(TrustError::Unsafe("not executable by its owner"));
    }
    Ok(target)
}

/// Check `path` as a root-owned pin file (v0.2 plan 6.7.8):
///
/// - Every directory traversed and every symlink hop followed (including a
///   `/nix/store` target written by `NixOS` `environment.etc`) must be owned
///   by root (uid 0, or `overflow_uid()` inside a Nix build sandbox) and
///   not writable by group or others (`mode & 0o022 == 0`).
/// - Under the `test-hooks` feature ONLY, when `SECRIT_TEST_ALLOW_USER_PIN=1`
///   is set, files and directories owned by the current uid are also
///   accepted so unprivileged tests can test both a real user-owned pin
///   refusal and a valid pin. Release and Nix builds never compile that
///   seam in.
/// - Symlinks (such as `NixOS` `/etc/secrit/pins.toml` -> `/nix/store/...`)
///   are allowed only when every hop is root-owned and every traversed
///   directory is root-owned and non-group/world writable.
pub fn check_root_file(path: &Path) -> Result<PathBuf, TrustError> {
    check_root_file_impl(path, crate::testhook::allow_user_pin())
}

fn root_owner_ok(target: &Path, meta: &Metadata, allow_user: bool) -> bool {
    let uid = meta.uid();
    if uid == 0 || in_nix_store(target, meta) {
        return true;
    }
    allow_user && uid == rustix::process::getuid().as_raw()
}

fn check_root_dir_meta(dir: &Path, meta: &Metadata, allow_user: bool) -> Result<(), TrustError> {
    let overflow = overflow_uid();
    if nix_sandbox_ancestor_ok(dir, meta.uid(), meta.mode(), overflow) {
        return Ok(());
    }
    if !root_owner_ok(dir, meta, allow_user) {
        return Err(TrustError::Unsafe("its directory is not owned by root"));
    }
    if meta.mode() & 0o022 != 0 && !(allow_user && meta.mode() & STICKY != 0) {
        return Err(TrustError::Unsafe(
            "its directory is writable by group or others",
        ));
    }
    Ok(())
}

fn resolve_root_path(path: &Path, allow_user: bool) -> Result<(PathBuf, Metadata), TrustError> {
    if !path.is_absolute() {
        return Err(TrustError::Unsafe("pin path must be absolute"));
    }
    let mut initial = Vec::new();
    push_components(path, &mut initial)?;
    let mut pending: VecDeque<Step> = initial.into();

    let mut current = PathBuf::from("/");
    let mut current_meta = std::fs::symlink_metadata(&current)?;
    check_root_dir_meta(&current, &current_meta, allow_user)?;
    let mut hops: usize = 0;

    while let Some(step) = pending.pop_front() {
        match step {
            Step::Root => {
                current = PathBuf::from("/");
                current_meta = std::fs::symlink_metadata(&current)?;
                check_root_dir_meta(&current, &current_meta, allow_user)?;
            }
            Step::Parent => {
                current.pop();
                current_meta = std::fs::symlink_metadata(&current)?;
                check_root_dir_meta(&current, &current_meta, allow_user)?;
            }
            Step::Normal(part) => {
                let next = current.join(&part);
                let meta = std::fs::symlink_metadata(&next)?;
                let ft = meta.file_type();
                if ft.is_symlink() {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        return Err(TrustError::Unsafe("too many levels of symbolic links"));
                    }
                    if !root_owner_ok(&next, &meta, allow_user) {
                        return Err(TrustError::Unsafe("a symlink is not owned by root"));
                    }
                    let target = std::fs::read_link(&next)?;
                    let mut expanded = Vec::new();
                    push_components(&target, &mut expanded)?;
                    for s in expanded.into_iter().rev() {
                        pending.push_front(s);
                    }
                } else if ft.is_dir() {
                    if !pending.is_empty() {
                        check_root_dir_meta(&next, &meta, allow_user)?;
                    }
                    current = next;
                    current_meta = meta;
                } else if pending.is_empty() {
                    current = next;
                    current_meta = meta;
                } else {
                    let _ = std::fs::symlink_metadata(next.join("x"))?;
                    return Err(TrustError::Unsafe("not a directory"));
                }
            }
        }
    }
    Ok((current, current_meta))
}

fn check_root_file_impl(path: &Path, allow_user: bool) -> Result<PathBuf, TrustError> {
    let (current, current_meta) = resolve_root_path(path, allow_user)?;
    if !current_meta.is_file() {
        return Err(TrustError::Unsafe("not a regular file"));
    }
    if !root_owner_ok(&current, &current_meta, allow_user) {
        return Err(TrustError::Unsafe("not owned by root"));
    }
    if current_meta.mode() & 0o022 != 0 {
        return Err(TrustError::Unsafe("writable by group or others"));
    }
    if current.parent().is_none() {
        return Err(TrustError::Unsafe("it has no parent directory"));
    }
    Ok(current)
}

/// Check a root-owned pin directory (e.g. `/etc/secrit/pins`) using the same
/// ownership and mode rules as [`check_root_file`].
pub fn check_root_dir(path: &Path) -> Result<PathBuf, TrustError> {
    check_root_dir_impl(path, crate::testhook::allow_user_pin())
}

fn check_root_dir_impl(path: &Path, allow_user: bool) -> Result<PathBuf, TrustError> {
    if !path.is_absolute() {
        return Err(TrustError::Unsafe("pin directory path must be absolute"));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_symlink() {
        return Err(TrustError::Unsafe("pin directory is a symlink"));
    }
    let (current, current_meta) = resolve_root_path(path, allow_user)?;
    if !current_meta.is_dir() {
        return Err(TrustError::Unsafe("not a directory"));
    }
    if !root_owner_ok(&current, &current_meta, allow_user) {
        return Err(TrustError::Unsafe("not owned by root"));
    }
    if current_meta.mode() & 0o022 != 0 {
        return Err(TrustError::Unsafe("writable by group or others"));
    }
    Ok(current)
}

/// The rule of [`check_file`] for a directory that secrit searches, such
/// as `age_plugin_dir` (v0.2 plan 6.2). The directory itself must not be
/// writable by group or others, sticky or not: anyone who can add a file
/// there could add a plugin. Its parent may be sticky.
pub fn check_dir(path: &Path) -> Result<PathBuf, TrustError> {
    let target = std::fs::canonicalize(path)?;
    let meta = std::fs::metadata(&target)?;
    if !meta.is_dir() {
        return Err(TrustError::Unsafe("not a directory"));
    }
    if !owner_ok(&target, &meta) {
        return Err(TrustError::Unsafe("owned by another user"));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(TrustError::Unsafe("writable by group or others"));
    }
    if let Some(parent) = target.parent() {
        let pmeta = std::fs::metadata(parent)?;
        if !owner_ok(parent, &pmeta) {
            return Err(TrustError::Unsafe("its parent is owned by another user"));
        }
        if pmeta.mode() & 0o022 != 0 && pmeta.mode() & STICKY == 0 {
            return Err(TrustError::Unsafe(
                "its parent is writable by group or others",
            ));
        }
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn private_files_pass_and_shared_ones_fail() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, "x").unwrap();
        chmod(&f, 0o644);
        chmod(d.path(), 0o755);
        assert!(check_file(&f).is_ok());

        chmod(&f, 0o664);
        assert!(matches!(check_file(&f), Err(TrustError::Unsafe(_))));
        chmod(&f, 0o644);

        chmod(d.path(), 0o775);
        assert!(matches!(check_file(&f), Err(TrustError::Unsafe(_))));
        chmod(d.path(), 0o1777);
        assert!(check_file(&f).is_ok());
        chmod(d.path(), 0o700);

        assert!(matches!(
            check_file(d.path()),
            Err(TrustError::Unsafe("not a regular file"))
        ));
        assert!(matches!(
            check_file(&d.path().join("missing")),
            Err(TrustError::Io(_))
        ));
    }

    /// A store path is trusted when root owns it, or when root shows as the
    /// overflow uid in a user namespace. It must be writable by nobody.
    #[test]
    fn nix_store_owners() {
        let p = Path::new("/nix/store/abc-sops/bin/sops");
        assert!(nix_store_owner_ok(p, 0, 0o555, 65534));
        assert!(nix_store_owner_ok(p, 65534, 0o555, 65534));
        assert!(!nix_store_owner_ok(p, 30001, 0o555, 65534));
        assert!(!nix_store_owner_ok(p, 65534, 0o755, 65534));
        let outside = Path::new("/tmp/nix/store/x");
        assert!(!nix_store_owner_ok(outside, 65534, 0o555, 65534));
    }

    #[test]
    fn executables_need_the_owner_execute_bit() {
        let d = tempfile::tempdir().unwrap();
        chmod(d.path(), 0o700);
        let f = d.path().join("cmd");
        std::fs::write(&f, "#!/bin/sh\n").unwrap();
        chmod(&f, 0o600);
        assert!(matches!(
            check_executable(&f),
            Err(TrustError::Unsafe("not executable by its owner"))
        ));
        chmod(&f, 0o700);
        assert!(check_executable(&f).is_ok());
        chmod(&f, 0o720);
        assert!(matches!(
            check_executable(&f),
            Err(TrustError::Unsafe("writable by group or others"))
        ));
    }

    #[test]
    fn a_searched_directory_is_private() {
        let d = tempfile::tempdir().unwrap();
        chmod(d.path(), 0o755);
        let p = d.path().join("plugins");
        std::fs::create_dir(&p).unwrap();
        chmod(&p, 0o700);
        assert!(check_dir(&p).is_ok());
        chmod(&p, 0o1777);
        assert!(matches!(
            check_dir(&p),
            Err(TrustError::Unsafe("writable by group or others"))
        ));
        chmod(&p, 0o700);
        chmod(d.path(), 0o777);
        assert!(matches!(
            check_dir(&p),
            Err(TrustError::Unsafe(
                "its parent is writable by group or others"
            ))
        ));
        chmod(d.path(), 0o1777);
        assert!(check_dir(&p).is_ok());
        chmod(d.path(), 0o700);
        let f = p.join("f");
        std::fs::write(&f, "").unwrap();
        assert!(matches!(
            check_dir(&f),
            Err(TrustError::Unsafe("not a directory"))
        ));
    }

    #[test]
    fn a_symlink_is_judged_by_its_target_and_its_own_directory() {
        let d = tempfile::tempdir().unwrap();
        let shared = d.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        let f = shared.join("f");
        std::fs::write(&f, "x").unwrap();
        chmod(&f, 0o644);
        chmod(&shared, 0o777);
        let link_dir = d.path().join("links");
        std::fs::create_dir(&link_dir).unwrap();
        let link = link_dir.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        chmod(&link_dir, 0o700);
        assert!(matches!(check_file(&link), Err(TrustError::Unsafe(_))));
        chmod(&shared, 0o700);
        assert!(check_file(&link).is_ok());

        // A symlink inside a group-writable directory pointing to a safe
        // target is still refused: another user could retarget the link.
        chmod(&link_dir, 0o775);
        assert!(matches!(
            check_file(&link),
            Err(TrustError::Unsafe(
                "its directory is writable by group or others"
            ))
        ));
        chmod(&link_dir, 0o700);
    }

    #[test]
    fn symlinked_parent_dir_in_writable_dir_is_refused() {
        let d = tempfile::tempdir().unwrap();
        chmod(d.path(), 0o700);
        let safe_bin = d.path().join("safe-bin");
        std::fs::create_dir(&safe_bin).unwrap();
        chmod(&safe_bin, 0o755);
        let target = safe_bin.join("sops");
        std::fs::write(&target, "x").unwrap();
        chmod(&target, 0o755);

        let writable = d.path().join("writable");
        std::fs::create_dir(&writable).unwrap();
        let dir_link = writable.join("bin");
        std::os::unix::fs::symlink(&safe_bin, &dir_link).unwrap();
        chmod(&writable, 0o775);

        let via_link = dir_link.join("sops");
        assert!(matches!(
            check_file(&via_link),
            Err(TrustError::Unsafe(
                "its directory is writable by group or others"
            ))
        ));

        chmod(&writable, 0o755);
        assert_eq!(
            check_file(&via_link).unwrap(),
            std::fs::canonicalize(&target).unwrap()
        );
    }

    #[test]
    fn multi_hop_symlink_through_writable_intermediate_dir_is_refused() {
        let d = tempfile::tempdir().unwrap();
        chmod(d.path(), 0o700);

        let safe_a = d.path().join("safe-a");
        let mid_writable = d.path().join("mid-writable");
        let safe_target_dir = d.path().join("safe-target");
        for dir in [&safe_a, &mid_writable, &safe_target_dir] {
            std::fs::create_dir(dir).unwrap();
            chmod(dir, 0o755);
        }
        let target = safe_target_dir.join("sops");
        std::fs::write(&target, "x").unwrap();
        chmod(&target, 0o755);

        // /safe-a/a -> /mid-writable/b -> /safe-target/sops
        let hop_b = mid_writable.join("b");
        std::os::unix::fs::symlink(&target, &hop_b).unwrap();
        let hop_a = safe_a.join("a");
        std::os::unix::fs::symlink(&hop_b, &hop_a).unwrap();

        chmod(&mid_writable, 0o775);
        assert!(matches!(
            check_file(&hop_a),
            Err(TrustError::Unsafe(
                "its directory is writable by group or others"
            ))
        ));

        chmod(&mid_writable, 0o755);
        assert_eq!(
            check_file(&hop_a).unwrap(),
            std::fs::canonicalize(&target).unwrap()
        );
    }

    #[test]
    fn root_file_refuses_user_owned_file_when_allow_user_is_false() {
        let d = tempfile::tempdir().unwrap();
        chmod(d.path(), 0o755);
        let f = d.path().join("pins.toml");
        std::fs::write(&f, "").unwrap();
        chmod(&f, 0o644);
        // When running unprivileged (not uid 0), a user-owned pin is refused.
        if rustix::process::getuid().as_raw() != 0 {
            assert!(matches!(
                check_root_file_impl(&f, false),
                Err(TrustError::Unsafe(_))
            ));
        }
        // With allow_user = true, a private user-owned pin passes, but group-writable fails.
        assert!(check_root_file_impl(&f, true).is_ok());
        chmod(&f, 0o664);
        assert!(matches!(
            check_root_file_impl(&f, true),
            Err(TrustError::Unsafe("writable by group or others"))
        ));
        chmod(&f, 0o644);
        chmod(d.path(), 0o775);
        assert!(matches!(
            check_root_file_impl(&f, true),
            Err(TrustError::Unsafe(
                "its directory is writable by group or others"
            ))
        ));
        chmod(d.path(), 0o755);
        assert!(matches!(
            check_root_file_impl(Path::new("relative/pins.toml"), true),
            Err(TrustError::Unsafe("pin path must be absolute"))
        ));
    }
}
