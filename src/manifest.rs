//! Signed manifest for gated `yaml-dir` stores (v0.2 plan 6.7.7, slice S8b).
//!
//! Each gated `yaml-dir` store keeps two files inside its directory:
//! - `<dir>/MANIFEST`: canonical text listing the store name, a monotonic
//!   counter, and the SHA-256 hex digest of every `<NAME>.yaml` file in
//!   sorted order.
//! - `<dir>/MANIFEST.sig`: an `OpenSSH` signature over the exact bytes of
//!   `MANIFEST`, produced by `ssh-keygen -Y sign -n secrit-manifest` and
//!   verified by `ssh-keygen -Y verify -n secrit-manifest` against the
//!   root-pinned `manifest_verify_key` (never read from the store or user
//!   config).
//!
//! Every read verifies the signature and checks that the requested file's
//! SHA-256 matches its manifest entry (and that no stray or uncovered file
//! sneaks past the check) BEFORE running sops or any age plugin. Every
//! write increments the counter and re-signs `MANIFEST` under the store
//! lock.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::fs::{AtFlags, Mode, OFlags, fchmod, openat, renameat, unlinkat};
use sha2::{Digest, Sha256};

use crate::backend::atomic;
use crate::backend::{BackendError, Location, Target, ToolStatus};
use crate::child::{self, ChildError};
use crate::display::escape_path;
use crate::lock;
use crate::name::Name;
use crate::trust::{self, TrustError};

/// Manifest file name inside the gated store directory.
pub const MANIFEST_FILE: &str = "MANIFEST";
/// Detached signature file name inside the gated store directory.
pub const MANIFEST_SIG_FILE: &str = "MANIFEST.sig";
/// `ssh-keygen -Y` namespace for secrit manifests (v0.2 plan 6.7.7).
pub const NAMESPACE: &str = "secrit-manifest";
/// Fixed principal used in the temporary `allowed_signers` file.
const PRINCIPAL: &str = "secrit-manifest";
const HEADER: &str = "secrit-manifest-v1";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIG_BYTES: usize = 64 * 1024;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(15);

/// Parsed manifest contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub store: String,
    pub counter: u64,
    /// Map from secret `NAME` to lowercase 64-char SHA-256 hex digest of
    /// `<NAME>.yaml`.
    pub entries: BTreeMap<String, String>,
}

/// Difference between the current directory entries and the signed manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDiff {
    pub added: Vec<DiffEntry>,
    pub changed: Vec<DiffEntry>,
    pub removed: Vec<String>,
}

/// Metadata about one file that differs from the manifest, for `secrit sign`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

impl ManifestDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Format a [`Manifest`] into canonical deterministic bytes.
#[must_use]
pub fn serialize(manifest: &Manifest) -> Vec<u8> {
    let mut out = String::new();
    let _ = writeln!(out, "{HEADER}");
    let _ = writeln!(out, "store={}", manifest.store);
    let _ = writeln!(out, "counter={}", manifest.counter);
    for (name, hex) in &manifest.entries {
        let _ = writeln!(out, "{hex}  {name}.yaml");
    }
    out.into_bytes()
}

/// Parse canonical manifest bytes. Refuses unknown headers, duplicate
/// entries, invalid digests, or non-`NAME.yaml` filenames.
pub fn parse(bytes: &[u8], expected_store: &str, path: &Path) -> Result<Manifest, BackendError> {
    let bad = |reason: &str| BackendError::PinMismatch {
        store: expected_store.to_owned(),
        reason: format!("invalid manifest {}: {reason}", escape_path(path)),
    };
    let text = std::str::from_utf8(bytes).map_err(|_| bad("not UTF-8"))?;
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return Err(bad("missing or wrong manifest header"));
    }
    let store_line = lines.next().ok_or_else(|| bad("missing store line"))?;
    let store = store_line
        .strip_prefix("store=")
        .ok_or_else(|| bad("malformed store line"))?;
    if store != expected_store {
        return Err(bad(&format!(
            "manifest store '{store}' does not match '{expected_store}'"
        )));
    }
    let counter_line = lines.next().ok_or_else(|| bad("missing counter line"))?;
    let counter: u64 = counter_line
        .strip_prefix("counter=")
        .ok_or_else(|| bad("malformed counter line"))?
        .parse()
        .map_err(|_| bad("invalid counter"))?;

    let mut entries = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            return Err(bad("unexpected blank line"));
        }
        let (hex, fname) = line
            .split_once("  ")
            .ok_or_else(|| bad("malformed entry line"))?;
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(bad("invalid SHA-256 digest"));
        }
        let stem = fname
            .strip_suffix(".yaml")
            .ok_or_else(|| bad("entry file does not end in .yaml"))?;
        let parsed_name = Name::parse(stem).map_err(|_| bad("entry name is not a valid Name"))?;
        if parsed_name.is_nested() {
            return Err(bad("nested entry name is not allowed in manifest"));
        }
        if entries.insert(stem.to_owned(), hex.to_owned()).is_some() {
            return Err(bad("duplicate entry in manifest"));
        }
    }
    Ok(Manifest {
        store: store.to_owned(),
        counter,
        entries,
    })
}

/// Normalize an `allowed_signers` line from a pinned `manifest_verify_key`.
/// Accepts either a raw SSH public key (`ssh-ed25519 AAAA...` or
/// `sk-ssh-ed25519@openssh.com AAAA...`) or a full `principal key` line.
fn allowed_signers_line(verify_key: &str) -> Result<String, String> {
    let trimmed = verify_key.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("manifest_verify_key must be a single non-empty line".into());
    }
    let mut parts = trimmed.split_whitespace();
    let first = parts.next().ok_or("empty manifest_verify_key")?;
    let second = parts.next().ok_or("manifest_verify_key is incomplete")?;
    if is_ssh_key_type(first) {
        // Raw public key: `<keytype> <base64> [comment]`
        Ok(format!("{PRINCIPAL} {first} {second}\n"))
    } else if is_ssh_key_type(second) {
        let third = parts
            .next()
            .ok_or("manifest_verify_key is missing key material")?;
        // Replace principal with our fixed principal so `-I` always matches.
        Ok(format!("{PRINCIPAL} {second} {third}\n"))
    } else {
        Err("manifest_verify_key is not a recognized SSH public key or allowed-signers line".into())
    }
}

fn is_ssh_key_type(tok: &str) -> bool {
    tok.starts_with("ssh-")
        || tok.starts_with("sk-ssh-")
        || tok.starts_with("ecdsa-sha2-")
        || tok.starts_with("sk-ecdsa-sha2-")
}

/// Read a bounded regular non-symlink file inside `dir` (no `O_FOLLOW`).
pub(crate) fn read_dir_file_bounded(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    name: &str,
    store: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, BackendError> {
    let full = dir_path.join(name);
    let fd = openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| BackendError::PinMismatch {
        store: store.to_owned(),
        reason: format!("cannot open {}: {e}", escape_path(&full)),
    })?;
    let f = File::from(fd);
    let meta = f.metadata().map_err(|e| BackendError::PinMismatch {
        store: store.to_owned(),
        reason: format!("cannot stat {}: {e}", escape_path(&full)),
    })?;
    if !meta.is_file() {
        return Err(BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!("{} is not a regular file", escape_path(&full)),
        });
    }
    if meta.len() > max_bytes {
        return Err(BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!("{} is larger than {max_bytes} bytes", escape_path(&full)),
        });
    }
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!("cannot read {}: {e}", escape_path(&full)),
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!(
                "{} exceeded {max_bytes} bytes while reading",
                escape_path(&full)
            ),
        });
    }
    Ok(buf)
}

/// Private temporary directory (mode 0700) under `runtime_dir` for
/// `ssh-keygen -Y verify`'s `allowed_signers` and signature file.
struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn create(runtime_dir: &Path, prefix: &str) -> Result<Self, BackendError> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| BackendError::Io {
            step: "create manifest scratch directory",
            path: runtime_dir.to_path_buf(),
            source: std::io::Error::other("OS randomness failed"),
        })?;
        let path = runtime_dir.join(format!("secrit-{prefix}-{}", lock::hex(&rnd)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| BackendError::Io {
                step: "create manifest scratch directory",
                path: path.clone(),
                source: e,
            })?;
        Ok(Self { path })
    }

    fn write_file(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, BackendError> {
        let p = self.path.join(name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| BackendError::Io {
                step: "write manifest scratch file",
                path: p.clone(),
                source: e,
            })?;
        f.write_all(bytes).map_err(|e| BackendError::Io {
            step: "write manifest scratch file",
            path: p.clone(),
            source: e,
        })?;
        Ok(p)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Read `<dir>/MANIFEST` via `O_NOFOLLOW` on `dir_fd` (bounded) and parse it
/// without signature verification. Used ONLY by `secrit sign` recovery to
/// compute the monotonic next counter when an existing `MANIFEST` is broken or
/// its signature is missing/invalid.
pub fn read_unverified_manifest(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    store: &str,
) -> Option<Manifest> {
    let bytes =
        read_dir_file_bounded(dir_fd, dir_path, MANIFEST_FILE, store, MAX_MANIFEST_BYTES).ok()?;
    parse(&bytes, store, &dir_path.join(MANIFEST_FILE)).ok()
}

/// Read and verify `<dir>/MANIFEST` against `<dir>/MANIFEST.sig` using
/// `ssh_keygen` and the root-pinned `verify_key`.
///
/// Returns [`BackendError::PinMismatch`] (exit 3) on missing manifest,
/// missing signature, bad signature, or malformed manifest.
pub fn verify_manifest(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    store: &str,
    verify_key: &str,
    ssh_keygen: &Path,
    runtime_dir: &Path,
) -> Result<Manifest, BackendError> {
    let manifest_bytes =
        read_dir_file_bounded(dir_fd, dir_path, MANIFEST_FILE, store, MAX_MANIFEST_BYTES)?;
    let sig_bytes = read_dir_file_bounded(
        dir_fd,
        dir_path,
        MANIFEST_SIG_FILE,
        store,
        MAX_SIG_BYTES as u64,
    )?;
    let allowed_line =
        allowed_signers_line(verify_key).map_err(|reason| BackendError::PinMismatch {
            store: store.to_owned(),
            reason,
        })?;
    let scratch = ScratchDir::create(runtime_dir, "mver")?;
    let allowed_path = scratch.write_file("allowed_signers", allowed_line.as_bytes())?;
    let sig_path = scratch.write_file("MANIFEST.sig", &sig_bytes)?;

    let mut cmd = Command::new(ssh_keygen);
    cmd.env_clear()
        .env("HOME", "/nonexistent")
        .args(["-Y", "verify", "-f"])
        .arg(&allowed_path)
        .args(["-I", PRINCIPAL, "-n", NAMESPACE, "-s"])
        .arg(&sig_path)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0);

    let started = std::time::Instant::now();
    tracing::debug!(
        tool = "ssh-keygen",
        step = "verify manifest",
        store,
        "starting external tool"
    );
    let out =
        child::run(cmd, Some(&manifest_bytes), 4096, VERIFY_TIMEOUT).map_err(|e| match e {
            ChildError::Interrupted => BackendError::Interrupted,
            ChildError::Io(source) => BackendError::Io {
                step: "run ssh-keygen -Y verify",
                path: ssh_keygen.to_path_buf(),
                source,
            },
            other => BackendError::PinMismatch {
                store: store.to_owned(),
                reason: format!("manifest signature verification failed: {other}"),
            },
        })?;
    tracing::debug!(
        tool = "ssh-keygen",
        step = "verify manifest",
        store,
        exit_code = out.status.code(),
        elapsed_ms = started.elapsed().as_millis(),
        "external tool finished"
    );

    if !out.status.success() {
        return Err(BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!(
                "manifest signature in {} failed verification against the pinned key",
                escape_path(&dir_path.join(MANIFEST_SIG_FILE))
            ),
        });
    }

    parse(&manifest_bytes, store, &dir_path.join(MANIFEST_FILE))
}

/// Sign `manifest_bytes` using `ssh-keygen -Y sign -n secrit-manifest` with
/// `sign_key` (an SSH private key or `sk-ssh-ed25519` key handle).
pub fn sign_manifest_bytes(
    manifest_bytes: &[u8],
    sign_key: &Path,
    ssh_keygen: &Path,
    timeout: Duration,
    store: &str,
) -> Result<Vec<u8>, BackendError> {
    trust::check_file(sign_key).map_err(|e| match e {
        TrustError::Io(source) => BackendError::Io {
            step: "check manifest signing key",
            path: sign_key.to_path_buf(),
            source,
        },
        TrustError::Unsafe(reason) => BackendError::Unsafe {
            path: sign_key.to_path_buf(),
            reason: reason.into(),
        },
    })?;
    let mut cmd = Command::new(ssh_keygen);
    cmd.env_clear()
        .env("HOME", "/nonexistent")
        .args(["-Y", "sign", "-f"])
        .arg(sign_key)
        .args(["-n", NAMESPACE])
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0);
    // Preserve SSH_AUTH_SOCK only when set? No — ssh-keygen -Y sign with a
    // direct key file or sk handle talks to FIDO2 directly or reads the file.
    let target = Target {
        location: Location::File(sign_key.to_path_buf()),
        name: None,
    };
    let started = std::time::Instant::now();
    tracing::debug!(
        tool = "ssh-keygen",
        step = "sign manifest",
        store,
        "starting external tool"
    );
    let out = child::run(cmd, Some(manifest_bytes), MAX_SIG_BYTES, timeout).map_err(|e| match e {
        ChildError::Interrupted => BackendError::Interrupted,
        ChildError::Io(source) => BackendError::Io {
            step: "run ssh-keygen -Y sign",
            path: ssh_keygen.to_path_buf(),
            source,
        },
        ChildError::Stopped => BackendError::ToolPrompt {
            tool: "ssh-keygen",
            step: "sign manifest",
            target: target.clone(),
            hint: format!(
                "manifest signing key for store '{store}' asked for a passphrase on the terminal; use an sk-ssh-ed25519 key with touch and no PIN (or a passphrase-free signing key)"
            ),
        },
        ChildError::Timeout => BackendError::KeySourceTimeout {
            tool: "ssh-keygen",
            step: "sign manifest",
            target: Box::new(target.clone()),
            after: timeout,
            waits: "Touch your security key to sign the manifest within touch_timeout_secs.",
        },
        ChildError::Overflow => BackendError::ToolOutputTooLarge {
            tool: "ssh-keygen",
            step: "sign manifest",
            target: target.clone(),
        },
    })?;
    tracing::debug!(
        tool = "ssh-keygen",
        step = "sign manifest",
        store,
        exit_code = out.status.code(),
        elapsed_ms = started.elapsed().as_millis(),
        "external tool finished"
    );
    if !out.status.success() {
        return Err(BackendError::Tool {
            tool: "ssh-keygen",
            step: "sign manifest",
            target,
            status: ToolStatus(out.status.code()),
            stderr: crate::backend::sops::redact(&out.stderr, &[]),
        });
    }
    if out.stdout.is_empty() {
        return Err(BackendError::Validation {
            target,
            reason: "ssh-keygen -Y sign returned an empty signature".into(),
        });
    }
    Ok(out.stdout.to_vec())
}

/// Atomically write `MANIFEST` and `MANIFEST.sig` into `dir_fd`, fsyncing
/// both files and the directory. Both files are written as mode 0600 temp
/// files and renamed into place.
pub fn write_manifest_and_sig(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
) -> Result<(), BackendError> {
    atomic_replace_file(dir_fd, dir_path, MANIFEST_FILE, manifest_bytes)?;
    atomic_replace_file(dir_fd, dir_path, MANIFEST_SIG_FILE, sig_bytes)?;
    atomic::sync(dir_fd).map_err(|e| BackendError::Io {
        step: "fsync the store directory",
        path: dir_path.to_path_buf(),
        source: e.into(),
    })?;
    Ok(())
}

fn atomic_replace_file(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    target_name: &str,
    bytes: &[u8],
) -> Result<(), BackendError> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| BackendError::Io {
        step: "name manifest temp file",
        path: dir_path.to_path_buf(),
        source: std::io::Error::other("OS randomness failed"),
    })?;
    let tmp_name = format!(".{target_name}.secrit-{}.tmp", lock::hex(&rnd));
    let tmp_path = dir_path.join(&tmp_name);
    let fd = openat(
        dir_fd,
        &tmp_name,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| BackendError::Io {
        step: "create manifest temp file",
        path: tmp_path.clone(),
        source: e.into(),
    })?;
    let mut f = File::from(fd);
    if let Err(e) = f.write_all(bytes) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(BackendError::Io {
            step: "write manifest temp file",
            path: tmp_path,
            source: e,
        });
    }
    if let Err(e) = atomic::sync(&f) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(BackendError::Io {
            step: "fsync manifest temp file",
            path: tmp_path,
            source: e.into(),
        });
    }
    if let Err(e) = fchmod(&f, Mode::from_raw_mode(0o600)) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(BackendError::Io {
            step: "chmod manifest temp file",
            path: tmp_path,
            source: e.into(),
        });
    }
    drop(f);
    if let Err(e) = renameat(dir_fd, &tmp_name, dir_fd, target_name) {
        let _ = unlinkat(dir_fd, &tmp_name, AtFlags::empty());
        return Err(BackendError::Io {
            step: "rename manifest into place",
            path: dir_path.join(target_name),
            source: e.into(),
        });
    }
    Ok(())
}

/// Compute the difference between `current` (name -> (size, sha256)) and
/// `manifest` (or an empty baseline if `manifest` is `None`).
#[must_use]
pub fn diff_entries(
    current: &BTreeMap<String, (u64, String)>,
    manifest: Option<&Manifest>,
) -> ManifestDiff {
    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    let old_entries = manifest.map(|m| &m.entries);

    for (name, (size, sha256)) in current {
        match old_entries.and_then(|m| m.get(name)) {
            None => added.push(DiffEntry {
                name: name.clone(),
                size: *size,
                sha256: sha256.clone(),
            }),
            Some(old_hex) if old_hex != sha256 => changed.push(DiffEntry {
                name: name.clone(),
                size: *size,
                sha256: sha256.clone(),
            }),
            Some(_) => {}
        }
    }
    if let Some(old) = old_entries {
        for name in old.keys() {
            if !current.contains_key(name) {
                removed.push(name.clone());
            }
        }
    }
    ManifestDiff {
        added,
        changed,
        removed,
    }
}

/// Check that every on-disk `<NAME>.yaml` in `disk_names` is present in
/// `manifest.entries`, refusing any uncovered file before a gated read
/// touches the security key.
pub fn check_all_covered(
    manifest: &Manifest,
    disk_names: &[String],
    store: &str,
) -> Result<(), BackendError> {
    for disk_name in disk_names {
        if !manifest.entries.contains_key(disk_name) {
            return Err(BackendError::PinMismatch {
                store: store.to_owned(),
                reason: format!(
                    "'{disk_name}' is on disk but not covered by the signed manifest; run 'secrit sign --store {store}'"
                ),
            });
        }
    }
    Ok(())
}

/// Check that `name` with `bytes` is covered by `manifest` and that its
/// SHA-256 matches.
pub fn check_covered(
    manifest: &Manifest,
    name: &Name,
    bytes: &[u8],
    store: &str,
) -> Result<(), BackendError> {
    let Some(expected) = manifest.entries.get(name.as_str()) else {
        return Err(BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!(
                "'{name}' is not covered by the signed manifest; run 'secrit sign --store {store}'"
            ),
        });
    };
    let actual = sha256_hex(bytes);
    if actual != *expected {
        return Err(BackendError::PinMismatch {
            store: store.to_owned(),
            reason: format!(
                "'{name}' differs from its digest in the signed manifest (modified since last sign)"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trips_and_rejects_bad_input() {
        let mut entries = BTreeMap::new();
        entries.insert("alpha".into(), sha256_hex(b"one"));
        entries.insert("beta".into(), sha256_hex(b"two"));
        let m = Manifest {
            store: "vault".into(),
            counter: 7,
            entries,
        };
        let bytes = serialize(&m);
        let parsed = parse(&bytes, "vault", Path::new("/v/MANIFEST")).unwrap();
        assert_eq!(parsed, m);

        // Wrong store name fails.
        assert!(parse(&bytes, "other", Path::new("/v/MANIFEST")).is_err());

        // Bad header fails.
        assert!(
            parse(
                b"wrong\nstore=vault\ncounter=1\n",
                "vault",
                Path::new("/v/MANIFEST")
            )
            .is_err()
        );

        // Nested entry name fails.
        let bad = format!(
            "{HEADER}\nstore=vault\ncounter=1\n{}  a/b.yaml\n",
            sha256_hex(b"x")
        );
        assert!(parse(bad.as_bytes(), "vault", Path::new("/v/MANIFEST")).is_err());
    }

    #[test]
    fn allowed_signers_normalizes_both_forms() {
        let raw = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI comment";
        assert_eq!(
            allowed_signers_line(raw).unwrap(),
            "secrit-manifest ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\n"
        );
        let with_principal = "alice ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI";
        assert_eq!(
            allowed_signers_line(with_principal).unwrap(),
            "secrit-manifest ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\n"
        );
        let sk = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t";
        assert_eq!(
            allowed_signers_line(sk).unwrap(),
            "secrit-manifest sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t\n"
        );
        assert!(allowed_signers_line("not-a-key").is_err());
        assert!(allowed_signers_line("ssh-ed25519 AAA\ninjected").is_err());
    }

    #[test]
    fn diff_detects_added_changed_and_removed() {
        let mut old_entries = BTreeMap::new();
        old_entries.insert("keep".into(), sha256_hex(b"same"));
        old_entries.insert("chg".into(), sha256_hex(b"v1"));
        old_entries.insert("gone".into(), sha256_hex(b"old"));
        let old = Manifest {
            store: "vault".into(),
            counter: 1,
            entries: old_entries,
        };
        let mut cur = BTreeMap::new();
        cur.insert("keep".into(), (4, sha256_hex(b"same")));
        cur.insert("chg".into(), (2, sha256_hex(b"v2")));
        cur.insert("new".into(), (3, sha256_hex(b"add")));
        let d = diff_entries(&cur, Some(&old));
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].name, "new");
        assert_eq!(d.changed.len(), 1);
        assert_eq!(d.changed[0].name, "chg");
        assert_eq!(d.removed, vec!["gone"]);
    }
}
