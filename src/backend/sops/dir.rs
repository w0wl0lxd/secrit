//! Per-name sops directory stores: `format = "binary"` and `format = "yaml-dir"`
//! (v0.2 plan 6.1.4, 6.1.6, slice S9).
//!
//! Each secret lives in its own sops file inside the store directory (mode
//! 0700):
//!
//! - `binary`: `<dir>/<NAME>.bin`. Raw bytes up to 64 KiB, encrypted with
//!   `sops encrypt --input-type binary --output-type binary`. Nested names
//!   are refused. A create uses `.sops.yaml` creation rules; a replace
//!   verifies that the recipient set matches the old file's recipients (T53).
//! - `yaml-dir`: `<dir>/<NAME>.yaml`, holding a single top-level key `NAME`.
//!   Nested names are refused. Before any sops run, secrit verifies that the
//!   only key in the file equals `NAME` (T67: name-binding check). Every
//!   write creates a brand-new sops file with explicit `--age` recipients and
//!   `--config /dev/null`, so every write gets a fresh data key (T76) and
//!   secrit never runs `sops set` or `sops edit` on a `yaml-dir` file.
//!
//! Both directory formats read back through a one-time X25519 age key pair
//! that lives in secrit's memory only: encrypt adds the one-time recipient,
//! secrit decrypts the new file with the one-time secret key, compares in
//! constant time, strips the one-time recipient stanza from the sops
//! metadata, verifies the remaining recipient set, and puts the final file
//! into place (`FileStore::create_new` on create, backup + atomic rename on
//! replace, backup + `unlinkat` on remove).
//!
//! On Linux, staging the final file uses `O_TMPFILE` + `linkat` via
//! `/proc/self/fd/N` (`AT_SYMLINK_FOLLOW`) when the filesystem supports it,
//! falling back to a private temp file when `O_TMPFILE` is unsupported (or
//! on non-Linux systems such as macOS).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, RawMode, fchmod, fstat, ftruncate, openat, renameat,
    unlinkat,
};
use rustix::io::Errno;
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

use super::doctor as sops_doctor;
use super::format::{
    SopsDoc, SopsFormat, age_only_recipients, has_plaintext, has_recipients, is_encrypted_string,
    non_string_kind, recipient_fingerprint, recipient_labels,
};
use super::keys::KeySources;
use super::runner::{MAX_NEW_FILE_BYTES, Runner};
use super::{MIN_SOPS, nearest_sops_config};
use crate::agent::{self, GatedDecrypt};
use crate::backend::atomic::{self, FileStore};
use crate::backend::{
    Backend, BackendError, Capabilities, DoctorCtx, Location, MAX_RETRIES, PutMode, Target,
    ValueKind, WireSource, WriteReport,
};
use crate::cmd::doctor::git_add_hint;
use crate::config::{BackendKind, Env, Level, SopsStore};
use crate::display::{escape, escape_path};
use crate::git::Repo;
use crate::lock::{self, RuntimeDir};
use crate::manifest::{self, MANIFEST_FILE, MANIFEST_SIG_FILE, Manifest};
use crate::name::{DEFAULT_UNENCRYPTED_SUFFIX, Name, NameError, RESERVED};
use crate::paths;
use crate::pin::{self, StorePin};
use crate::report::{Report, Status};
use crate::secret::SecretValue;
use crate::trust::{self, TrustError};
use crate::tty;
use crate::{signals, testhook};

/// Entry digest map returned by [`SopsDirBackend::hash_all_yaml_entries`]:
/// secret name -> `(byte_len, lowercase_sha256_hex)`.
pub type EntryHashes = BTreeMap<String, (u64, String)>;

/// A per-name sops directory store (`binary` or `yaml-dir`).
#[derive(Debug)]
pub struct SopsDirBackend {
    store_name: String,
    dir: PathBuf,
    location: Location,
    format: SopsFormat,
    runner: Runner,
    age_key_file: Option<PathBuf>,
    ssh_keygen: Option<PathBuf>,
    runtime_dir: RuntimeDir,
    backup_root: Option<PathBuf>,
    lock_timeout: Duration,
    /// Recipients discovered during `check_put` for a create in a binary
    /// store, so the write-gate prompt can list them (v0.2 plan 4.2, 6.1.4).
    pending_create_recipients: RefCell<Option<Vec<String>>>,
}

impl SopsDirBackend {
    #[must_use]
    pub fn new(store: &SopsStore, sops: PathBuf, lock_timeout: Duration, env: &Env) -> Self {
        let format = store.resolved_format();
        debug_assert!(format.is_dir());
        let dir = store.file.clone();
        let store_name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let sops_config = store
            .sops_config
            .clone()
            .or_else(|| nearest_sops_config(&dir));
        let keys = KeySources::new(store, env);
        let age_key_file = keys.age_key_file().map(Path::to_path_buf);
        let runner = Runner::new(sops, sops_config, keys, dir.clone());
        Self {
            store_name,
            location: Location::Dir(dir.clone()),
            dir,
            format,
            runner,
            age_key_file,
            ssh_keygen: None,
            runtime_dir: paths::runtime_dir(env),
            backup_root: paths::backup_dir(env),
            lock_timeout,
            pending_create_recipients: RefCell::new(None),
        }
    }

    #[must_use]
    pub fn with_store_name(mut self, name: &str) -> Self {
        name.clone_into(&mut self.store_name);
        self.runner.keys_mut().set_label(name);
        self
    }

    #[must_use]
    pub fn with_ssh_keygen(mut self, ssh_keygen: Option<PathBuf>) -> Self {
        self.ssh_keygen = ssh_keygen;
        self
    }

    /// Whether this directory store is a gated store (`yaml-dir` + `plugin`
    /// identity, v0.2 plan 6.7).
    #[must_use]
    pub fn is_gated(&self) -> bool {
        self.format == SopsFormat::YamlDir && self.runner.keys().plugin().is_some()
    }

    #[must_use]
    pub fn store_name(&self) -> &str {
        &self.store_name
    }

    #[must_use]
    pub fn plugin(&self) -> Option<&super::keys::Plugin> {
        self.runner.keys().plugin()
    }

    /// Load and check the root-owned pin for this gated store (6.7.8) against
    /// the exact opened directory fd `dir_fd` (no TOCTOU re-stat by path).
    /// Returns the validated [`StorePin`] and the effective [`Level`]
    /// (`max(config.level, pin.min_level)`).
    pub fn load_gated_pin_for(&self, dir_fd: &OwnedFd) -> Result<(StorePin, Level), BackendError> {
        let Some(plugin) = self.runner.keys().plugin() else {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: "not a gated store (missing plugin identity)".into(),
            });
        };
        let stub = plugin.read_stub()?;
        let st = fstat(dir_fd).map_err(|e| io_err("stat the store directory", &self.dir, e))?;
        let actual_id = stat_dev_ino(&st);
        let pin_set = pin::load_all(&self.store_name)?;
        let (pin, effective) = pin_set.check_gated_store(
            &self.store_name,
            &self.dir,
            actual_id,
            plugin.plugin_dir(),
            &stub.plugin,
            plugin.configured_level(),
        )?;
        Ok((pin.clone(), effective))
    }

    /// Open the store directory and check its root-owned pin against the
    /// opened directory fd.
    pub fn load_gated_pin(&self) -> Result<(StorePin, Level), BackendError> {
        let dir_fd = self.open_store_dir()?;
        self.load_gated_pin_for(&dir_fd)
    }

    /// Check that the age recipient set in `meta` equals `pin.recipients`
    /// exactly, has only age stanzas, and contains no plain user key or
    /// fido2-hmac v2 recipient (6.7.2 rule 4, 6.7.8).
    pub fn check_gated_recipients(
        &self,
        meta: &Map<String, Value>,
        pin: &StorePin,
        path: &Path,
    ) -> Result<(), BackendError> {
        let Some(plugin) = self.runner.keys().plugin() else {
            return Ok(());
        };
        plugin.check_recipients(meta)?;
        let Some(recips) = age_only_recipients(meta) else {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "{} has non-age recipients; gated stores require age-only recipients",
                    escape_path(path)
                ),
            });
        };
        let actual: BTreeSet<&str> = recips.iter().map(String::as_str).collect();
        let expected = pin.recipient_set();
        if actual != expected {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "{} recipients differ from the root-owned pin for store '{}'",
                    escape_path(path),
                    self.store_name
                ),
            });
        }
        Ok(())
    }

    /// Check that `pin.recipients` itself passes 6.7.2 rule 4 (no plain key
    /// readable by this user, no fido2-hmac v2).
    fn check_pin_recipients(&self, pin: &StorePin) -> Result<(), BackendError> {
        let Some(plugin) = self.runner.keys().plugin() else {
            return Ok(());
        };
        let synth_age: Vec<Value> = pin
            .recipients
            .iter()
            .map(|r| serde_json::json!({ "recipient": r }))
            .collect();
        let mut synth = Map::new();
        synth.insert("age".to_owned(), Value::Array(synth_age));
        plugin.check_recipients(&synth)
    }

    /// Verify `<dir>/MANIFEST` and `<dir>/MANIFEST.sig` against the pinned
    /// `manifest_verify_key` using `ssh-keygen -Y verify`.
    pub fn verify_gated_manifest(
        &self,
        dir_fd: &OwnedFd,
        pin: &StorePin,
    ) -> Result<Manifest, BackendError> {
        let ssh_keygen = self
            .ssh_keygen
            .as_deref()
            .ok_or_else(|| BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: "ssh-keygen is required to verify the gated store manifest".into(),
            })?;
        let runtime = self.runtime_dir.as_path()?;
        manifest::verify_manifest(
            dir_fd,
            &self.dir,
            &self.store_name,
            &pin.manifest_verify_key,
            ssh_keygen,
            runtime,
        )
    }

    /// Scan every `<NAME>.yaml` file in `dir_fd`, verify name-binding and
    /// pinned recipients, and return `(name -> (size, sha256), stray_files)`.
    pub fn hash_all_yaml_entries(
        &self,
        dir_fd: &OwnedFd,
        pin: &StorePin,
    ) -> Result<(EntryHashes, Vec<String>), BackendError> {
        let (names, stray) = self.scan_entries_in(dir_fd)?;
        let mut out = EntryHashes::new();
        for raw in names {
            let name = Name::parse(&raw)?;
            let store = self.file_store(&name)?;
            let snap = store.read_in(dir_fd, false)?;
            let path = self.entry_path(&name);
            let doc = Self::check_yaml_dir_doc(&name, &snap.bytes, &path)?;
            self.check_gated_recipients(&doc.meta, pin, &path)?;
            let digest = manifest::sha256_hex(&snap.bytes);
            out.insert(raw, (snap.bytes.len() as u64, digest));
        }
        Ok((out, stray))
    }

    fn require_manifest_sign_key(&self) -> Result<&Path, BackendError> {
        let sign_key = self
            .runner
            .keys()
            .plugin()
            .and_then(super::keys::Plugin::manifest_sign_key)
            .ok_or_else(|| BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "identity.manifest_sign_key is not configured for gated store '{}'; set it to sign the manifest",
                    self.store_name
                ),
            })?;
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
        Ok(sign_key)
    }

    /// Pre-mutation check for gated `put` / `remove`: validates the root pin,
    /// effective level, signing key trust, absence of stray files, and (when
    /// `MANIFEST` or `MANIFEST.sig` exists, or the directory is non-empty)
    /// verifies the existing `MANIFEST` signature and confirms every on-disk
    /// `<NAME>.yaml` still matches its signed digest before mutating anything.
    /// Returns `(pin, prev_counter)`.
    fn preflight_gated_write(&self, dir_fd: &OwnedFd) -> Result<(StorePin, u64), BackendError> {
        let (pin, effective) = self.load_gated_pin_for(dir_fd)?;
        self.check_pin_recipients(&pin)?;
        if let Some(plugin) = self.runner.keys().plugin() {
            plugin.check_level_at(effective)?;
        }
        let _ = self.require_manifest_sign_key()?;
        let (hashes, stray) = self.hash_all_yaml_entries(dir_fd, &pin)?;
        if !stray.is_empty() {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "refusing gated write: stray file(s) in store directory: {}",
                    stray.join(", ")
                ),
            });
        }
        let has_manifest = rustix::fs::statat(dir_fd, MANIFEST_FILE, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok()
            || rustix::fs::statat(dir_fd, MANIFEST_SIG_FILE, AtFlags::SYMLINK_NOFOLLOW).is_ok();
        if !has_manifest && hashes.is_empty() {
            return Ok((pin, 0));
        }
        let manifest = self.verify_gated_manifest(dir_fd, &pin)?;
        let diff = manifest::diff_entries(&hashes, Some(&manifest));
        if !diff.is_empty() {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "existing entries differ from the signed manifest; refusing to sign unverified changes (run 'secrit sign --store {}' first)",
                    self.store_name
                ),
            });
        }
        Ok((pin, manifest.counter))
    }

    fn previous_manifest_counter(
        &self,
        dir_fd: &OwnedFd,
        pin: &StorePin,
        ssh_keygen: &Path,
        runtime: &Path,
    ) -> u64 {
        match manifest::verify_manifest(
            dir_fd,
            &self.dir,
            &self.store_name,
            &pin.manifest_verify_key,
            ssh_keygen,
            runtime,
        ) {
            Ok(m) => m.counter,
            Err(_) => manifest::read_unverified_manifest(dir_fd, &self.dir, &self.store_name)
                .map_or(0, |m| m.counter),
        }
    }

    /// Rebuild and re-sign `<dir>/MANIFEST` + `<dir>/MANIFEST.sig` under the
    /// directory manifest lock. When `prev_counter_override` is `Some(c)`,
    /// increments `c` directly; otherwise reads the previous counter via
    /// `previous_manifest_counter` (used by `secrit sign` recovery).
    pub fn sign_current_manifest(
        &self,
        dir_fd: &OwnedFd,
        pin: &StorePin,
        expected_hashes: Option<&EntryHashes>,
        prev_counter_override: Option<u64>,
    ) -> Result<Manifest, BackendError> {
        let ssh_keygen = self
            .ssh_keygen
            .as_deref()
            .ok_or_else(|| BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: "ssh-keygen is required to sign the gated store manifest".into(),
            })?;
        let sign_key = self.require_manifest_sign_key()?;
        let runtime = self.runtime_dir.as_path()?;
        let prev_counter = prev_counter_override
            .unwrap_or_else(|| self.previous_manifest_counter(dir_fd, pin, ssh_keygen, runtime));
        let next_counter =
            prev_counter
                .checked_add(1)
                .ok_or_else(|| BackendError::PinMismatch {
                    store: self.store_name.clone(),
                    reason: "manifest counter overflow (u64::MAX reached)".into(),
                })?;
        let (hashes, stray) = self.hash_all_yaml_entries(dir_fd, pin)?;
        if !stray.is_empty() {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "refusing to sign manifest: stray file(s) in store directory: {}",
                    stray.join(", ")
                ),
            });
        }
        if let Some(expected) = expected_hashes
            && *expected != hashes
        {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: "store files changed while waiting for confirmation; refusing to sign"
                    .into(),
            });
        }
        let entries: BTreeMap<String, String> =
            hashes.into_iter().map(|(k, (_, hex))| (k, hex)).collect();
        let next = Manifest {
            store: self.store_name.clone(),
            counter: next_counter,
            entries,
        };
        let bytes = manifest::serialize(&next);
        if let Ok(tty) = tty::open() {
            let _ = tty::say(
                &tty,
                &format!(
                    "secrit: touch your key to sign manifest for {} (1 of 1)\n",
                    escape(&self.store_name)
                ),
            );
        }
        let sig = manifest::sign_manifest_bytes(
            &bytes,
            sign_key,
            ssh_keygen,
            self.runner.keys().timeout(),
            &self.store_name,
        )?;
        manifest::write_manifest_and_sig(dir_fd, &self.dir, &bytes, &sig)?;
        manifest::verify_manifest(
            dir_fd,
            &self.dir,
            &self.store_name,
            &pin.manifest_verify_key,
            ssh_keygen,
            runtime,
        )
    }

    /// Enforce §6.7.2 rules 5 & 6 (refuse under agent detection or no `/dev/tty`).
    fn check_gated_decrypt_gate(&self) -> Result<(), BackendError> {
        if !self.is_gated() {
            return Ok(());
        }
        let tty_opens = agent::tty_opens();
        match agent::gated_decrypt(agent::detect_tty(tty_opens), tty_opens) {
            GatedDecrypt::Allow => Ok(()),
            GatedDecrypt::RefuseNoTty => Err(BackendError::Unsafe {
                path: self.dir.clone(),
                reason: "a gated store decrypt needs /dev/tty; this process has no terminal".into(),
            }),
            GatedDecrypt::RefuseAgent(a) => Err(BackendError::Unsafe {
                path: self.dir.clone(),
                reason: format!(
                    "an agent was detected ({a}); every decrypt of a gated store is refused with no typed-name path"
                ),
            }),
        }
    }

    /// Verify the root pin, stray-file absence, signed manifest, and that
    /// every on-disk `<NAME>.yaml` is covered by the manifest before reading
    /// any secret file on a gated store.
    fn preflight_gated_read(
        &self,
        dir_fd: &OwnedFd,
    ) -> Result<Option<(StorePin, Level, Manifest)>, BackendError> {
        if !self.is_gated() {
            return Ok(None);
        }
        let (pin, effective) = self.load_gated_pin_for(dir_fd)?;
        self.check_pin_recipients(&pin)?;
        let (names, stray) = self.scan_entries_in(dir_fd)?;
        if !stray.is_empty() {
            return Err(BackendError::PinMismatch {
                store: self.store_name.clone(),
                reason: format!(
                    "refusing gated read: stray file(s) in store directory: {}",
                    stray.join(", ")
                ),
            });
        }
        let manifest = self.verify_gated_manifest(dir_fd, &pin)?;
        manifest::check_all_covered(&manifest, &names, &self.store_name)?;
        Ok(Some((pin, effective, manifest)))
    }

    /// Print the touch count before a multi-name read on a gated store (6.7.6).
    fn announce_gated_touches(&self, count: usize) {
        if !self.is_gated() || count <= 1 {
            return;
        }
        let line = format!(
            "{count} names in {}: {count} touches\n",
            escape(&self.store_name)
        );
        if let Ok(tty) = tty::open() {
            let _ = tty::say(&tty, &line);
        } else {
            eprint!("{line}");
        }
    }

    /// Enforce that a gated backup directory never lands inside the store
    /// directory (v0.2 plan 6.1.6, S8b), resolving symlinks and `..` via
    /// canonical paths and ancestor `(st_dev, st_ino)` checks against `dir_fd`.
    fn check_backup_outside_store(
        &self,
        dir_fd: &OwnedFd,
        store: &FileStore,
    ) -> Result<(), BackendError> {
        if !self.is_gated() {
            return Ok(());
        }
        let Some(bdir) = store.backup_dir() else {
            return Err(BackendError::NoBackupDir);
        };
        if path_is_inside_store(dir_fd, &self.dir, bdir) {
            return Err(BackendError::Unsafe {
                path: bdir.to_path_buf(),
                reason: "gated store backups must live outside the store directory".into(),
            });
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn format(&self) -> SopsFormat {
        self.format
    }

    pub fn sops_config(&self) -> Option<&Path> {
        self.runner.sops_config()
    }

    pub fn age_key_file(&self) -> Option<&Path> {
        self.age_key_file.as_deref()
    }

    pub fn sops_version(&self) -> Result<(u64, u64, u64), BackendError> {
        self.runner.version()
    }

    pub fn checked_version(&self) -> Result<(u64, u64, u64), BackendError> {
        self.runner.checked_version()
    }

    pub fn check_sops_config(&self) -> Result<(), BackendError> {
        self.runner.check_sops_config()
    }

    /// Extension without the leading dot (`bin` or `yaml`).
    fn ext(&self) -> &'static str {
        match self.format {
            SopsFormat::Binary => "bin",
            SopsFormat::YamlDir => "yaml",
            _ => unreachable!("SopsDirBackend only handles binary and yaml-dir"),
        }
    }

    /// Path to the sops file for `name`.
    pub fn entry_path(&self, name: &Name) -> PathBuf {
        self.dir.join(format!("{}.{}", name.as_str(), self.ext()))
    }

    /// Whether a creation rule in `.sops.yaml` covers files in this store
    /// directory.
    pub fn rule_matches(&self) -> Result<bool, BackendError> {
        if self.sops_config().is_none() {
            return Ok(false);
        }
        let sample = self.dir.join(format!("secrit-probe.{}", self.ext()));
        let out = self
            .runner
            .encrypt_empty(self.format, &sample, 0, self.target(None))?;
        if out.status.success() {
            return Ok(true);
        }
        if String::from_utf8_lossy(&out.stderr).contains("no matching creation rules") {
            return Ok(false);
        }
        Err(self.runner.failed("encrypt", self.target(None), &out, &[]))
    }

    fn file_store(&self, name: &Name) -> Result<FileStore, BackendError> {
        FileStore::new(
            self.entry_path(name),
            self.runtime_dir.clone(),
            self.backup_root.as_deref(),
            self.lock_timeout,
        )
    }

    fn target(&self, name: Option<&Name>) -> Target {
        Target {
            location: self.location.clone(),
            name: name.cloned(),
        }
    }

    fn validation(&self, name: Option<&Name>, reason: impl Into<String>) -> BackendError {
        BackendError::Validation {
            target: self.target(name),
            reason: reason.into(),
        }
    }

    fn exists_error(&self, name: &Name) -> BackendError {
        BackendError::Exists {
            name: name.clone(),
            location: self.location.clone(),
        }
    }

    fn missing_error(&self, name: &Name) -> BackendError {
        BackendError::Missing {
            name: name.clone(),
            location: self.location.clone(),
        }
    }

    /// Open and check the store directory (owned by us, not group/world
    /// writable, not a symlink).
    fn open_store_dir(&self) -> Result<OwnedFd, BackendError> {
        let dir = openat(
            rustix::fs::CWD,
            &self.dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| match e {
            Errno::NOENT => BackendError::NoStoreDir(self.dir.clone()),
            Errno::LOOP | Errno::NOTDIR => BackendError::Unsafe {
                path: self.dir.clone(),
                reason: "the store directory is a symlink or not a directory".into(),
            },
            e => io_err("open the store directory", &self.dir, e),
        })?;
        check_dir_fd(&dir, &self.dir)?;
        Ok(dir)
    }

    fn entry_exists(&self, dir_fd: &OwnedFd, name: &Name) -> Result<bool, BackendError> {
        let base = format!("{}.{}", name.as_str(), self.ext());
        match rustix::fs::statat(dir_fd, &base, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(io_err("stat", &self.entry_path(name), e)),
        }
    }

    /// Scan `<dir>` for valid entry files (`<NAME>.<ext>`) and stray files.
    /// Never decrypts anything and only returns regular files whose stem is
    /// a valid one-segment `Name`.
    fn scan_entries(&self) -> Result<(Vec<String>, Vec<String>), BackendError> {
        let dir = self.open_store_dir()?;
        self.scan_entries_in(&dir)
    }

    /// Scan an already-opened store directory fd (`dir_fd`) for valid entry
    /// files and stray files, without re-opening by path.
    fn scan_entries_in(
        &self,
        dir_fd: &OwnedFd,
    ) -> Result<(Vec<String>, Vec<String>), BackendError> {
        let dir = openat(
            dir_fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io_err("open the store directory", &self.dir, e))?;
        let suffix = format!(".{}", self.ext());
        let mut names = Vec::new();
        let mut stray = Vec::new();
        let iter = Dir::new(dir).map_err(|e| io_err("read the store directory", &self.dir, e))?;
        for entry in iter {
            let entry = entry.map_err(|e| io_err("read the store directory", &self.dir, e))?;
            let raw = entry.file_name();
            if raw == c"." || raw == c".." {
                continue;
            }
            let Ok(fname) = raw.to_str() else {
                stray.push(escape(&raw.to_string_lossy()).into_owned());
                continue;
            };
            // Skip secrit temp files from stray detection (temp check handles them).
            if fname.starts_with('.') && fname.contains(".secrit-") {
                continue;
            }
            // For gated yaml-dir stores, MANIFEST and MANIFEST.sig are
            // expected alongside `<NAME>.yaml`.
            if self.is_gated() && (fname == MANIFEST_FILE || fname == MANIFEST_SIG_FILE) {
                continue;
            }
            let is_reg = entry.file_type() == FileType::RegularFile
                || (entry.file_type() == FileType::Unknown
                    && rustix::fs::statat(dir_fd, fname, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(
                        |st| FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                    ));
            if is_reg
                && let Some(stem) = fname.strip_suffix(&suffix)
                && let Ok(parsed) = Name::parse(stem)
                && !parsed.is_nested()
            {
                names.push(parsed.as_str().to_owned());
            } else {
                stray.push(escape(fname).into_owned());
            }
        }
        names.sort();
        stray.sort();
        Ok((names, stray))
    }

    /// Parse and validate a single `yaml-dir` file against its expected
    /// `name` BEFORE any sops run (T67: name binding).
    fn check_yaml_dir_doc(name: &Name, bytes: &[u8], path: &Path) -> Result<SopsDoc, BackendError> {
        validate_yaml_dir_doc(name, bytes, path)
    }

    /// Parse and validate a binary sops file's outer JSON envelope without
    /// decrypting it.
    fn check_binary_doc(&self, bytes: &[u8], path: &Path) -> Result<SopsDoc, BackendError> {
        let doc = self.format.parse(bytes, path)?;
        if !has_recipients(&doc.meta) {
            return Err(BackendError::Parse {
                location: Location::File(path.to_path_buf()),
                format: "sops binary file",
                what: "the sops block has no recipients".into(),
            });
        }
        match doc.entries.get("data") {
            Some(Value::String(s)) if s.is_empty() || s.starts_with("ENC[") => {}
            _ => {
                return Err(BackendError::Parse {
                    location: Location::File(path.to_path_buf()),
                    format: "sops binary file",
                    what: "the 'data' entry is missing or not encrypted".into(),
                });
            }
        }
        Ok(doc)
    }

    /// Probe the `.sops.yaml` creation rule for `entry_path` by encrypting
    /// an empty document. Returns `Ok(None)` only when `.sops.yaml` exists
    /// and sops explicitly reports no matching creation rules; propagates
    /// unsafe config, parse, and other tool failures.
    fn try_probe_rule_meta(
        &self,
        entry_path: &Path,
        name: &Name,
    ) -> Result<Option<Map<String, Value>>, BackendError> {
        if self.sops_config().is_none() {
            return Err(BackendError::NoSopsConfig(entry_path.to_path_buf()));
        }
        let out = self.runner.encrypt_empty(
            self.format,
            entry_path,
            MAX_NEW_FILE_BYTES,
            self.target(Some(name)),
        )?;
        if !out.status.success() {
            if String::from_utf8_lossy(&out.stderr).contains("no matching creation rules") {
                return Ok(None);
            }
            return Err(self
                .runner
                .failed("encrypt", self.target(Some(name)), &out, &[]));
        }
        let doc = self.format.parse(&out.stdout, entry_path)?;
        if !has_recipients(&doc.meta) {
            return Err(self.validation(
                Some(name),
                "the creation rule produced a file with no recipients",
            ));
        }
        Ok(Some(doc.meta))
    }

    /// Probe the `.sops.yaml` creation rule for `entry_path` by encrypting
    /// an empty document. Returns the parsed sops metadata from the rule.
    fn probe_rule_meta(
        &self,
        entry_path: &Path,
        name: &Name,
    ) -> Result<Map<String, Value>, BackendError> {
        if self.sops_config().is_none() {
            return Err(BackendError::NoSopsConfig(entry_path.to_path_buf()));
        }
        let out = self.runner.encrypt_empty(
            self.format,
            entry_path,
            MAX_NEW_FILE_BYTES,
            self.target(Some(name)),
        )?;
        if !out.status.success() {
            return Err(self
                .runner
                .failed("encrypt", self.target(Some(name)), &out, &[]));
        }
        let doc = self.format.parse(&out.stdout, entry_path)?;
        if !has_recipients(&doc.meta) {
            return Err(self.validation(
                Some(name),
                "the creation rule produced a file with no recipients",
            ));
        }
        Ok(doc.meta)
    }

    /// Resolve the explicit age recipients for a `yaml-dir` write (v0.2
    /// plan 6.1.6):
    /// 1. For a plugin identity: the stub's recipient (and any existing
    ///    file's recipients if replacing), always checked with
    ///    `plugin.check_recipients`. Never reads `.sops.yaml`.
    /// 2. For a replace with an existing file: the existing file's age
    ///    recipients (checked against `.sops.yaml` if one is configured and
    ///    no plugin identity is used).
    /// 3. For a non-plugin create: probe `.sops.yaml` if present; otherwise
    ///    read the public recipients from the configured `age_key_file`
    ///    (`# public key:` lines).
    fn resolve_yaml_dir_recipients(
        &self,
        name: &Name,
        existing_meta: Option<&Map<String, Value>>,
    ) -> Result<Vec<String>, BackendError> {
        // Gated / plugin identity store: take recipients strictly from the
        // root-owned pin, never from `.sops.yaml` (plan 6.1.6, 6.7.8).
        if self.is_gated() {
            let (pin, effective) = self.load_gated_pin()?;
            self.check_pin_recipients(&pin)?;
            if let Some(plugin) = self.runner.keys().plugin() {
                plugin.check_level_at(effective)?;
            }
            if let Some(meta) = existing_meta {
                self.check_gated_recipients(meta, &pin, &self.entry_path(name))?;
            }
            return Ok(pin.recipients);
        }

        if let Some(meta) = existing_meta {
            let existing_recips =
                age_only_recipients(meta).ok_or_else(|| BackendError::Unsafe {
                    path: self.entry_path(name),
                    reason: "yaml-dir files require age-only recipients".into(),
                })?;
            // If a .sops.yaml rule exists, ensure it has not drifted (T53).
            // Only fall back when sops reports no matching creation rules;
            // propagate unsafe config, parse, and other tool failures.
            if self.sops_config().is_some()
                && let Some(rule_meta) = self.try_probe_rule_meta(&self.entry_path(name), name)?
                && recipient_fingerprint(&rule_meta) != recipient_fingerprint(meta)
            {
                return Err(BackendError::Unsafe {
                    path: self.entry_path(name),
                    reason: "the recipients in .sops.yaml differ from the existing file; run 'sops updatekeys' first".into(),
                });
            }
            return Ok(existing_recips);
        }

        // Create on a non-plugin yaml-dir store: prefer .sops.yaml rule,
        // fallback to public key comment(s) in age_key_file.
        if self.sops_config().is_some() {
            let rule_meta = self.probe_rule_meta(&self.entry_path(name), name)?;
            return age_only_recipients(&rule_meta).ok_or_else(|| BackendError::Unsafe {
                path: self.entry_path(name),
                reason: "yaml-dir creation rule must specify age recipients only".into(),
            });
        }

        if let Some(key_file) = self.age_key_file() {
            let recips = read_age_public_keys(key_file)?;
            if !recips.is_empty() {
                return Ok(recips);
            }
        }

        Err(BackendError::NoSopsConfig(self.entry_path(name)))
    }

    /// Check name rules for `yaml-dir`: `sops` is reserved, and
    /// `_unencrypted` suffix is refused so sops never leaves the value in
    /// cleartext.
    fn check_yaml_dir_name(name: &Name) -> Result<(), BackendError> {
        if name.as_str() == RESERVED {
            return Err(NameError::Reserved.into());
        }
        if name.as_str().ends_with(DEFAULT_UNENCRYPTED_SUFFIX) {
            return Err(NameError::UnencryptedSuffix {
                name: name.to_string(),
                suffix: DEFAULT_UNENCRYPTED_SUFFIX.to_owned(),
            }
            .into());
        }
        Ok(())
    }

    /// Build, read back via one-time key, strip the one-time stanza, and
    /// validate the final ciphertext bytes for a `binary` entry.
    fn build_binary_entry(
        &self,
        name: &Name,
        value: &SecretValue,
        existing_meta: Option<&Map<String, Value>>,
        runtime_dir: &Path,
    ) -> Result<Vec<u8>, BackendError> {
        let entry_path = self.entry_path(name);
        let rule_meta = self.probe_rule_meta(&entry_path, name)?;
        // T53: on replace, the new file's recipients must equal the old
        // file's recipients.
        if let Some(old_meta) = existing_meta
            && recipient_fingerprint(&rule_meta) != recipient_fingerprint(old_meta)
        {
            return Err(BackendError::Unsafe {
                path: entry_path,
                reason: "the recipients in .sops.yaml differ from the existing file; run 'sops updatekeys' on the file first".into(),
            });
        }

        let target = self.target(Some(name));
        let secrets = [value.expose()];

        if let Some(expected_recips) = age_only_recipients(&rule_meta) {
            // Token-free path: encrypt to expected_recips + one-time
            // ephemeral X25519 recipient, read back using the ephemeral key,
            // strip the ephemeral stanza, and verify the recipient set.
            let ephemeral = EphemeralAgeKey::generate()?;
            let mut all_recips = expected_recips;
            all_recips.push(ephemeral.recipient.clone());
            let encrypted = self.runner.encrypt_binary_age(
                &all_recips,
                value.expose(),
                target.clone(),
                &secrets,
            )?;
            self.readback_ephemeral(
                SopsFormat::Binary,
                &encrypted,
                None,
                &ephemeral,
                runtime_dir,
                value,
                &target,
                &secrets,
            )?;
            let stripped = strip_json_age_recipient(&encrypted, &ephemeral.recipient)
                .map_err(|reason| self.validation(Some(name), reason))?;
            let final_doc = self.check_binary_doc(&stripped, &entry_path)?;
            if recipient_fingerprint(&final_doc.meta) != recipient_fingerprint(&rule_meta) {
                return Err(self.validation(
                    Some(name),
                    "final recipients differ from expected recipients after removing the one-time stanza",
                ));
            }
            if let Some(old_meta) = existing_meta
                && recipient_fingerprint(&final_doc.meta) != recipient_fingerprint(old_meta)
            {
                return Err(self.validation(
                    Some(name),
                    "final recipients differ from the old file's recipients",
                ));
            }
            Ok(stripped)
        } else {
            // Non-age recipients (e.g., KMS/PGP/key_groups): encrypt through
            // `.sops.yaml` directly and read back with the store's own key.
            let encrypted = self.runner.encrypt_binary_with_config(
                &entry_path,
                value.expose(),
                target.clone(),
                &secrets,
            )?;
            let final_doc = self.check_binary_doc(&encrypted, &entry_path)?;
            if let Some(old_meta) = existing_meta
                && recipient_fingerprint(&final_doc.meta) != recipient_fingerprint(old_meta)
            {
                return Err(BackendError::Unsafe {
                    path: entry_path,
                    reason: "the recipients in .sops.yaml differ from the existing file; run 'sops updatekeys' on the file first".into(),
                });
            }
            let got =
                self.runner
                    .decrypt_binary(&encrypted, "readback decrypt", target, &secrets)?;
            if !value.ct_eq(got.expose()) {
                return Err(self.validation(
                    Some(name),
                    "the value read back from the new file differs from the input",
                ));
            }
            Ok(encrypted.to_vec())
        }
    }

    /// Build, read back via one-time key, strip the one-time stanza, and
    /// validate the final ciphertext bytes for a `yaml-dir` entry (v0.2
    /// plan 6.1.6).
    fn build_yaml_dir_entry(
        &self,
        name: &Name,
        value: &SecretValue,
        existing_meta: Option<&Map<String, Value>>,
        runtime_dir: &Path,
    ) -> Result<Vec<u8>, BackendError> {
        let entry_path = self.entry_path(name);
        let expected_recips = self.resolve_yaml_dir_recipients(name, existing_meta)?;
        let target = self.target(Some(name));
        let (json_doc, json_val) = build_yaml_dir_json_doc(name, value, &target)?;
        let inner = &json_val[1..json_val.len() - 1];

        let ephemeral = EphemeralAgeKey::generate()?;
        // Place plugin recipients (`age1<plugin>1...`) before native `age1...`
        // recipients so `sops decrypt` tries the token stanza first instead of
        // spawning the age plugin once per preceding non-plugin stanza.
        let mut all_recips = expected_recips.clone();
        all_recips.sort_by_key(|r| {
            let is_plugin = r
                .strip_prefix("age1")
                .is_some_and(|rest| rest.contains('1'));
            (!is_plugin, r.clone())
        });
        all_recips.push(ephemeral.recipient.clone());

        let secrets = [value.expose(), inner];
        let encrypted =
            self.runner
                .encrypt_yaml_age(&all_recips, &json_doc, target.clone(), &secrets)?;
        drop(json_doc);

        // Read back with the ephemeral key (never touches the token / real key).
        self.readback_ephemeral(
            SopsFormat::YamlDir,
            &encrypted,
            Some(name),
            &ephemeral,
            runtime_dir,
            value,
            &target,
            &secrets,
        )?;

        // Strip the one-time stanza from the YAML text.
        let stripped = strip_yaml_age_recipient(&encrypted, &ephemeral.recipient)
            .map_err(|reason| self.validation(Some(name), reason))?;

        verify_yaml_dir_output(name, &stripped, &entry_path, &expected_recips, &target)?;
        Ok(stripped)
    }

    /// Decrypt `encrypted` using `ephemeral` held in a private temporary
    /// key file and compare against `value` in constant time.
    #[allow(clippy::too_many_arguments, reason = "internal readback helper")]
    fn readback_ephemeral(
        &self,
        format: SopsFormat,
        encrypted: &[u8],
        name: Option<&Name>,
        ephemeral: &EphemeralAgeKey,
        runtime_dir: &Path,
        value: &SecretValue,
        target: &Target,
        secrets: &[&[u8]],
    ) -> Result<(), BackendError> {
        let key_file = EphemeralKeyFile::write(&ephemeral.secret_key, runtime_dir)?;
        let got = self.runner.decrypt_with_ephemeral_key(
            format,
            encrypted,
            name,
            key_file.path(),
            target.clone(),
            secrets,
        )?;
        drop(key_file);
        if !value.ct_eq(got.expose()) {
            return Err(self.validation(
                name,
                "the value read back from the new file differs from the input",
            ));
        }
        Ok(())
    }

    /// Build the final ciphertext bytes for `name` (create when
    /// `existing_meta` is `None`, replace when `Some`).
    fn build_entry(
        &self,
        name: &Name,
        value: &SecretValue,
        existing_meta: Option<&Map<String, Value>>,
        runtime_dir: &Path,
    ) -> Result<Vec<u8>, BackendError> {
        match self.format {
            SopsFormat::Binary => self.build_binary_entry(name, value, existing_meta, runtime_dir),
            SopsFormat::YamlDir => {
                self.build_yaml_dir_entry(name, value, existing_meta, runtime_dir)
            }
            _ => unreachable!(),
        }
    }

    /// One replace attempt under the lock, re-verifying the on-disk snapshot
    /// right before backup + `renameat` (PLAN 8.1, step 11). Returns
    /// `Ok(None)` when the entry changed externally and the caller should
    /// retry.
    #[allow(clippy::too_many_arguments, reason = "locked replace attempt")]
    fn replace_attempt(
        &self,
        dir_fd: &OwnedFd,
        store: &FileStore,
        file: &Path,
        base: &OsString,
        name: &Name,
        value: &SecretValue,
        runtime_dir: &Path,
    ) -> Result<Option<WriteReport>, BackendError> {
        check_dir_fd(dir_fd, &self.dir)?;
        let snap = store.read_in(dir_fd, true)?;
        let old_doc = match self.format {
            SopsFormat::Binary => self.check_binary_doc(&snap.bytes, file)?,
            SopsFormat::YamlDir => Self::check_yaml_dir_doc(name, &snap.bytes, file)?,
            _ => unreachable!(),
        };
        let final_bytes = self.build_entry(name, value, Some(&old_doc.meta), runtime_dir)?;
        let tmp = NamedTemp::create(
            dir_fd,
            &self.dir,
            base,
            self.ext(),
            &final_bytes,
            snap.mode(),
        )?;
        if !store.read_in(dir_fd, true)?.same_as(&snap) {
            return Ok(None);
        }
        testhook::hook("before-rename");
        if signals::pending() {
            return Err(BackendError::Interrupted);
        }
        self.check_backup_outside_store(dir_fd, store)?;
        let backup = store.backup(&snap.bytes)?;
        if let Err(e) = renameat(dir_fd, &tmp.name, dir_fd, base) {
            backup.discard();
            return Err(io_err("rename the new store file into place", file, e));
        }
        tmp.disarm();
        atomic::sync(dir_fd).map_err(|e| io_err("fsync the store directory", &self.dir, e))?;
        backup.prune();
        Ok(Some(WriteReport {
            backup: Some(backup.path),
        }))
    }

    /// Put (create or replace) one entry under a per-name lock.
    fn put_locked(
        &self,
        name: &Name,
        value: &SecretValue,
        mode: PutMode,
    ) -> Result<WriteReport, BackendError> {
        let store = self.file_store(name)?;
        let file = store.file().to_path_buf();
        let base = file.file_name().unwrap_or_default().to_os_string();
        let runtime = self.runtime_dir.as_path()?;
        let dir_fd = self.open_store_dir()?;
        let dst = fstat(&dir_fd).map_err(|e| io_err("stat the store directory", &self.dir, e))?;
        let lock_key = if self.is_gated() {
            OsString::from(MANIFEST_FILE)
        } else {
            base.clone()
        };
        let lock_path = lock::lock_path(runtime, dst.st_dev, dst.st_ino, &lock_key);
        signals::defer().map_err(|e| BackendError::Io {
            step: "install signal handlers",
            path: file.clone(),
            source: e,
        })?;
        let _critical = signals::Critical::enter();
        let _lock = lock::acquire_in(&self.runtime_dir, &lock_path, self.lock_timeout)?;
        testhook::hook("after-lock");

        // Re-check directory under the lock.
        check_dir_fd(&dir_fd, &self.dir)?;
        let gated_state = if self.is_gated() {
            Some(self.preflight_gated_write(&dir_fd)?)
        } else {
            None
        };

        let report = match store.read_in(&dir_fd, true) {
            Ok(_) => {
                if mode == PutMode::CreateOnly {
                    return Err(self.exists_error(name));
                }
                let mut done = None;
                for _ in 0..=MAX_RETRIES {
                    if let Some(report) =
                        self.replace_attempt(&dir_fd, &store, &file, &base, name, value, runtime)?
                    {
                        done = Some(report);
                        break;
                    }
                }
                done.ok_or(BackendError::Changed(file))?
            }
            Err(BackendError::NoStoreFile(_)) => {
                // Create path: build bytes and materialize with NOREPLACE.
                let final_bytes = self.build_entry(name, value, None, runtime)?;
                if signals::pending() {
                    return Err(BackendError::Interrupted);
                }
                create_entry_noreplace(
                    &dir_fd,
                    &self.dir,
                    &base,
                    self.ext(),
                    &final_bytes,
                    &store,
                )?;
                WriteReport::default()
            }
            Err(e) => return Err(e),
        };

        if let Some((pin, prev_counter)) = gated_state {
            self.sign_current_manifest(&dir_fd, &pin, None, Some(prev_counter))?;
        }
        Ok(report)
    }

    /// One remove attempt under the lock, re-verifying the on-disk snapshot
    /// right before backup + `unlinkat`. Returns `Ok(None)` when the entry
    /// changed externally and the caller should retry.
    fn remove_attempt(
        &self,
        dir_fd: &OwnedFd,
        store: &FileStore,
        file: &Path,
        base: &OsString,
        name: &Name,
    ) -> Result<Option<WriteReport>, BackendError> {
        check_dir_fd(dir_fd, &self.dir)?;
        let snap = store.read_in(dir_fd, true).map_err(|e| match e {
            BackendError::NoStoreFile(_) => self.missing_error(name),
            e => e,
        })?;
        // T67: verify name binding on yaml-dir before backup/remove.
        if self.format == SopsFormat::YamlDir {
            Self::check_yaml_dir_doc(name, &snap.bytes, file)?;
        }
        let current = store.read_in(dir_fd, true).map_err(|e| match e {
            BackendError::NoStoreFile(_) => self.missing_error(name),
            e => e,
        })?;
        if !current.same_as(&snap) {
            return Ok(None);
        }
        self.check_backup_outside_store(dir_fd, store)?;
        let backup = store.backup(&snap.bytes)?;
        if signals::pending() {
            backup.discard();
            return Err(BackendError::Interrupted);
        }
        if let Err(e) = unlinkat(dir_fd, base, AtFlags::empty()) {
            backup.discard();
            return Err(io_err("remove", file, e));
        }
        atomic::sync(dir_fd).map_err(|e| io_err("fsync the store directory", &self.dir, e))?;
        backup.prune();
        Ok(Some(WriteReport {
            backup: Some(backup.path),
        }))
    }

    /// Remove one entry under a per-name lock: back up, then `unlinkat`.
    fn remove_locked(&self, name: &Name) -> Result<WriteReport, BackendError> {
        let store = self.file_store(name)?;
        let file = store.file().to_path_buf();
        let base = file.file_name().unwrap_or_default().to_os_string();
        let runtime = self.runtime_dir.as_path()?;
        let dir_fd = self.open_store_dir()?;
        let st = fstat(&dir_fd).map_err(|e| io_err("stat the store directory", &self.dir, e))?;
        let lock_key = if self.is_gated() {
            OsString::from(MANIFEST_FILE)
        } else {
            base.clone()
        };
        let lock_path = lock::lock_path(runtime, st.st_dev, st.st_ino, &lock_key);
        signals::defer().map_err(|e| BackendError::Io {
            step: "install signal handlers",
            path: file.clone(),
            source: e,
        })?;
        let _critical = signals::Critical::enter();
        let _lock = lock::acquire_in(&self.runtime_dir, &lock_path, self.lock_timeout)?;
        testhook::hook("after-lock");

        let gated_state = if self.is_gated() {
            Some(self.preflight_gated_write(&dir_fd)?)
        } else {
            None
        };

        let mut done = None;
        for _ in 0..=MAX_RETRIES {
            if let Some(report) = self.remove_attempt(&dir_fd, &store, &file, &base, name)? {
                done = Some(report);
                break;
            }
        }
        let report = done.ok_or(BackendError::Changed(file))?;
        if let Some((pin, prev_counter)) = gated_state {
            self.sign_current_manifest(&dir_fd, &pin, None, Some(prev_counter))?;
        }
        Ok(report)
    }
}

impl Backend for SopsDirBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Sops
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            nested_names: false,
            backups: true,
            binary_values: self.format == SopsFormat::Binary,
            gated: self.is_gated(),
        }
    }

    fn location(&self) -> &Location {
        &self.location
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        let dir_fd = self.open_store_dir()?;
        if self.is_gated() {
            let _ = self.load_gated_pin_for(&dir_fd)?;
        }
        let (names, _) = self.scan_entries_in(&dir_fd)?;
        Ok(names)
    }

    fn exists(&self, name: &Name) -> Result<bool, BackendError> {
        let dir_fd = self.open_store_dir()?;
        if self.is_gated() {
            let _ = self.load_gated_pin_for(&dir_fd)?;
        }
        self.entry_exists(&dir_fd, name)
    }

    fn check_put(&self, name: &Name, mode: PutMode, kind: ValueKind) -> Result<(), BackendError> {
        self.capabilities().check_value_kind(kind, &self.location)?;
        self.pending_create_recipients.replace(None);
        let dir_fd = self.open_store_dir()?;
        if self.format == SopsFormat::YamlDir {
            Self::check_yaml_dir_name(name)?;
        }
        let store = self.file_store(name)?;
        let entry_path = self.entry_path(name);
        let snap = match store.read_in(&dir_fd, true) {
            Ok(s) => {
                if mode == PutMode::CreateOnly {
                    return Err(self.exists_error(name));
                }
                Some(s)
            }
            Err(BackendError::NoStoreFile(_)) => None,
            Err(e) => return Err(e),
        };
        match self.format {
            SopsFormat::Binary => {
                // Binary create and replace both validate the creation rule
                // up front; on create we also record the recipients for the
                // write-gate prompt (v0.2 plan 4.2, 6.1.4).
                let rule_meta = self.probe_rule_meta(&entry_path, name)?;
                if let Some(snap) = snap {
                    let old_doc = self.check_binary_doc(&snap.bytes, &entry_path)?;
                    if recipient_fingerprint(&rule_meta) != recipient_fingerprint(&old_doc.meta) {
                        return Err(BackendError::Unsafe {
                            path: entry_path,
                            reason: "the recipients in .sops.yaml differ from the existing file; run 'sops updatekeys' on the file first".into(),
                        });
                    }
                } else {
                    self.pending_create_recipients
                        .replace(Some(recipient_labels(&rule_meta)));
                }
            }
            SopsFormat::YamlDir => {
                let existing_meta = if let Some(snap) = snap {
                    let doc = Self::check_yaml_dir_doc(name, &snap.bytes, &entry_path)?;
                    Some(doc.meta)
                } else {
                    None
                };
                // Verify we can resolve explicit recipients (and the root pin
                // if gated) before reading input.
                let recips = self.resolve_yaml_dir_recipients(name, existing_meta.as_ref())?;
                if self.is_gated() && existing_meta.is_none() {
                    self.pending_create_recipients.replace(Some(recips));
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn create_recipients(&self) -> Option<Vec<String>> {
        self.pending_create_recipients.borrow().clone()
    }

    fn check_remove(&self, name: &Name) -> Result<(), BackendError> {
        let dir_fd = self.open_store_dir()?;
        let gated_pin = if self.is_gated() {
            let (pin, effective) = self.load_gated_pin_for(&dir_fd)?;
            self.check_pin_recipients(&pin)?;
            if let Some(plugin) = self.runner.keys().plugin() {
                plugin.check_level_at(effective)?;
            }
            Some(pin)
        } else {
            None
        };
        let snap = self
            .file_store(name)?
            .read_in(&dir_fd, true)
            .map_err(|e| match e {
                BackendError::NoStoreFile(_) => self.missing_error(name),
                e => e,
            })?;
        if self.format == SopsFormat::YamlDir {
            let path = self.entry_path(name);
            let doc = Self::check_yaml_dir_doc(name, &snap.bytes, &path)?;
            if let Some(pin) = &gated_pin {
                self.check_gated_recipients(&doc.meta, pin, &path)?;
            }
        }
        Ok(())
    }

    fn get_many(&self, names: &[Name]) -> Result<Vec<(Name, SecretValue)>, BackendError> {
        // Check agent/tty gate before opening store directory so refusals
        // never leak directory existence or touch the token (6.7.2 rules 5-6).
        self.check_gated_decrypt_gate()?;
        let dir_fd = self.open_store_dir()?;
        let gated_state = self.preflight_gated_read(&dir_fd)?;
        // Read and validate every requested file BEFORE running sops (T67).
        let mut snapshots = Vec::with_capacity(names.len());
        for n in names {
            let store = self.file_store(n)?;
            let snap = store.read_in(&dir_fd, false).map_err(|e| match e {
                BackendError::NoStoreFile(_) => self.missing_error(n),
                e => e,
            })?;
            let path = self.entry_path(n);
            let doc = match self.format {
                SopsFormat::Binary => self.check_binary_doc(&snap.bytes, &path)?,
                SopsFormat::YamlDir => Self::check_yaml_dir_doc(n, &snap.bytes, &path)?,
                _ => unreachable!(),
            };
            if let Some((pin, effective, manifest)) = &gated_state {
                self.check_gated_recipients(&doc.meta, pin, &path)?;
                manifest::check_covered(manifest, n, &snap.bytes, &self.store_name)?;
                if let Some(plugin) = self.runner.keys().plugin() {
                    plugin.check_level_at(*effective)?;
                }
            }
            self.runner.keys().preflight(&doc.meta)?;
            snapshots.push((n, snap));
        }
        self.announce_gated_touches(names.len());
        self.runner.keys().plan(names.len());
        snapshots
            .into_iter()
            .map(|(n, snap)| {
                let value = match self.format {
                    SopsFormat::Binary => self.runner.decrypt_binary(
                        &snap.bytes,
                        "decrypt",
                        self.target(Some(n)),
                        &[],
                    )?,
                    SopsFormat::YamlDir => self.runner.decrypt_one(
                        SopsFormat::Yaml,
                        &snap.bytes,
                        n,
                        "decrypt",
                        self.target(Some(n)),
                        &[],
                    )?,
                    _ => unreachable!(),
                };
                Ok((n.clone(), value))
            })
            .collect()
    }

    fn put(
        &self,
        name: &Name,
        value: &SecretValue,
        mode: PutMode,
    ) -> Result<WriteReport, BackendError> {
        self.put_locked(name, value, mode)
    }

    fn remove(&self, name: &Name) -> Result<WriteReport, BackendError> {
        self.remove_locked(name)
    }

    fn doctor(&self, report: &mut Report, ctx: &DoctorCtx<'_>) {
        dir_doctor_rows(report, self, ctx);
    }

    fn wire_source(&self, name: &Name) -> Option<WireSource> {
        Some(WireSource::SopsFile {
            file: self.entry_path(name),
            format: self.format,
            key: None,
        })
    }

    fn commit_hint(&self, name: &Name) -> Option<PathBuf> {
        Some(self.entry_path(name))
    }
}

/// `doctor` rows for a `binary` or `yaml-dir` sops store.
#[allow(clippy::too_many_lines, reason = "doctor rows of one store")]
fn dir_doctor_rows(r: &mut Report, backend: &SopsDirBackend, ctx: &DoctorCtx<'_>) {
    if ctx.tool_found && ctx.tool_version {
        match backend.sops_version() {
            Ok((a, b, c)) if (a, b) >= MIN_SOPS => {
                r.add("sops version", Status::Ok, format!("{a}.{b}.{c}"));
            }
            Ok((a, b, c)) => r.add(
                "sops version",
                Status::Fail,
                format!(
                    "{a}.{b}.{c}; secrit needs {}.{} or newer",
                    MIN_SOPS.0, MIN_SOPS.1
                ),
            ),
            Err(e) => r.add("sops version", Status::Fail, e.to_string()),
        }
    }
    let store = ctx.store;
    let name = |what: &str| format!("store {store}: {what}");
    sops_doctor::key_source_rows_for(r, &name, backend.runner.keys());

    match backend.scan_entries() {
        Ok((names, stray)) => {
            r.add(
                name("directory"),
                Status::Ok,
                format!(
                    "{} ({}, {} names)",
                    backend.dir().display(),
                    backend.format().name(),
                    names.len()
                ),
            );
            if stray.is_empty() {
                r.add(name("stray files"), Status::Ok, "none");
            } else {
                r.add(
                    name("stray files"),
                    Status::Warn,
                    format!(
                        "unexpected entries in store directory: {}",
                        stray.join(", ")
                    ),
                );
            }
        }
        Err(BackendError::NoStoreDir(p)) => r.add(
            name("directory"),
            Status::Fail,
            format!("{} does not exist; run 'secrit init'", p.display()),
        ),
        Err(e) => r.add(name("directory"), Status::Fail, e.to_string()),
    }

    // .sops.yaml check: required for binary stores, optional for yaml-dir
    // (and unused for gated plugin stores).
    if backend.runner.keys().plugin().is_none() {
        match backend.sops_config() {
            None if backend.format() == SopsFormat::Binary => r.add(
                name(".sops.yaml"),
                Status::Fail,
                format!(
                    "none found upward from {}; a binary store needs a creation rule",
                    backend.dir().display()
                ),
            ),
            None => r.add(
                name(".sops.yaml"),
                Status::Info,
                "none found; yaml-dir writes use explicit age recipients",
            ),
            Some(p) => {
                if let Err(e) = backend.check_sops_config() {
                    r.add(name(".sops.yaml"), Status::Fail, e.to_string());
                } else if !ctx.tool_found {
                    r.add(
                        name(".sops.yaml"),
                        Status::Info,
                        format!("{} (rules not checked: no sops)", p.display()),
                    );
                } else {
                    match backend.rule_matches() {
                        Ok(true) => r.add(
                            name(".sops.yaml"),
                            Status::Ok,
                            format!(
                                "{} (a creation rule covers {}/*.{})",
                                p.display(),
                                backend.dir().display(),
                                backend.ext()
                            ),
                        ),
                        Ok(false) => r.add(
                            name(".sops.yaml"),
                            if backend.format() == SopsFormat::Binary {
                                Status::Fail
                            } else {
                                Status::Warn
                            },
                            format!(
                                "{} has no creation rule for {}/*.{}",
                                p.display(),
                                backend.dir().display(),
                                backend.ext()
                            ),
                        ),
                        Err(e) => r.add(
                            name(".sops.yaml"),
                            Status::Warn,
                            format!("{}: {e}", p.display()),
                        ),
                    }
                }
            }
        }
    }

    // Stale temp files in the store directory.
    dir_temp_files_check(r, &name("temp files"), backend.dir());

    // Gated store checks: pin, recipients (plain key = fail), plugin,
    // manifest (uncovered / modified / stray files), .sops.yaml plain-key
    // warning, level, file domain, and host boundary conditions (6.7.1, 6.7.8).
    if backend.is_gated() {
        gated_doctor_rows(r, &name, backend, ctx);
    }

    // Git checks.
    if let Ok(Some(repo)) = Repo::open(backend.dir(), ctx.env) {
        let root = repo.root.display();
        let sample = atomic::temp_sample(
            &backend.dir().join(format!("sample.{}", backend.ext())),
            backend.format().temp_ext(),
        );
        match repo.is_ignored(&sample) {
            Ok(true) => r.add(
                name("git ignore"),
                Status::Ok,
                format!("{root} ignores secrit temp copies"),
            ),
            Ok(false) => r.add(
                name("git ignore"),
                Status::Warn,
                format!(
                    "{root} does not ignore temp copies; add '{}' to its .gitignore",
                    atomic::temp_ignore()
                ),
            ),
            Err(e) => r.add(name("git ignore"), Status::Info, e.to_string()),
        }
        if let Ok((names, _)) = backend.scan_entries() {
            let untracked: Vec<PathBuf> = names
                .iter()
                .map(|n| backend.dir().join(format!("{n}.{}", backend.ext())))
                .filter(|p| repo.is_tracked(p).is_ok_and(|t| !t))
                .collect();
            if untracked.is_empty() {
                r.add(
                    name("git"),
                    Status::Ok,
                    format!("store files in {root} are tracked"),
                );
            } else {
                let hint = git_add_hint(&repo, &untracked[0]);
                r.add(
                    name("git"),
                    if repo.is_flake() {
                        Status::Warn
                    } else {
                        Status::Info
                    },
                    format!(
                        "{} untracked file(s) in {root}; e.g. {hint}",
                        untracked.len()
                    ),
                );
            }
        }
    } else {
        r.add(
            name("git"),
            Status::Info,
            "the store directory is not in a git repository",
        );
    }
}

fn dir_temp_files_check(r: &mut Report, check: &str, dir: &Path) {
    const STALE: Duration = Duration::from_secs(3600);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let (mut stale, mut fresh) = (Vec::new(), Vec::new());
    for entry in entries.filter_map(Result::ok) {
        let n = entry.file_name().to_string_lossy().into_owned();
        if !(n.starts_with('.')
            && n.contains(".secrit-")
            && Path::new(&n)
                .extension()
                .is_some_and(SopsFormat::is_temp_ext))
        {
            continue;
        }
        let age = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|m| now.duration_since(m).ok());
        if age.is_some_and(|a| a >= STALE) {
            stale.push(escape(&n).into_owned());
        } else {
            fresh.push(escape(&n).into_owned());
        }
    }
    if !stale.is_empty() {
        r.add(
            check,
            Status::Warn,
            format!(
                "left by a crash or SIGKILL (ciphertext only); remove them when no secrit runs: {}",
                stale.join(", ")
            ),
        );
    }
    if !fresh.is_empty() {
        r.add(
            check,
            Status::Info,
            format!("a write may be running: {}", fresh.join(", ")),
        );
    }
    if stale.is_empty() && fresh.is_empty() {
        r.add(check, Status::Ok, "none");
    }
}

/// Gated-store `doctor` rows (v0.2 plan 6.7.1, 6.7.7, 6.7.8, 6.7.9, S8b).
/// Read-only and decrypts nothing (touch count = 0).
fn gated_doctor_rows(
    r: &mut Report,
    name: &dyn Fn(&str) -> String,
    backend: &SopsDirBackend,
    ctx: &DoctorCtx<'_>,
) {
    let pin_res = backend.load_gated_pin();
    let pin = match &pin_res {
        Ok((pin, effective)) => {
            r.add(
                name("pin"),
                Status::Ok,
                format!(
                    "{} ({} recipients, min_level {}, effective level {})",
                    pin.dir.display(),
                    pin.recipients.len(),
                    pin.min_level.as_str(),
                    effective.as_str()
                ),
            );
            Some((pin.clone(), *effective))
        }
        Err(e) => {
            r.add(name("pin"), Status::Fail, e.to_string());
            None
        }
    };

    if let Some((pin, effective)) = &pin {
        gated_doctor_recipients_and_level(r, name, backend, pin, *effective);
        gated_doctor_manifest(r, name, backend, pin);
    }

    // Warn if a `.sops.yaml` rule covering this gated store directory lists
    // a plain user key, because a later `sops updatekeys` would add it back
    // (6.7.9 rule 7).
    gated_doctor_sops_yaml(r, name, backend, ctx);

    // File domain: your uid owns the store directory, so same-uid agents can
    // reach the directory until the uid split lands (6.7.1).
    let uid = rustix::process::getuid().as_raw();
    r.add(
        name("file domain"),
        Status::Info,
        format!(
            "uid {uid} owns {}; same-uid agent gates are accident gates until the uid split (see README 'What secrit does not protect against')",
            backend.dir().display()
        ),
    );

    // Card hardening reminder (6.7.9): management key not PIN-protected and
    // PUK distinct from PIN.
    r.add(
        name("card hardening"),
        Status::Info,
        "ensure the YubiKey management key is not PIN-protected and the PUK differs from the PIN (ykman piv access change-management-key / change-puk)",
    );

    // Backup directory check: must live outside the gated store directory.
    match &backend.backup_root {
        Some(b) if path_is_inside_store_path(backend.dir(), b) => r.add(
            name("backups"),
            Status::Fail,
            format!(
                "backup root {} lies inside the gated store directory {}",
                b.display(),
                backend.dir().display()
            ),
        ),
        Some(b) => r.add(
            name("backups"),
            Status::Ok,
            format!("outside store directory ({})", b.display()),
        ),
        None => r.add(
            name("backups"),
            Status::Warn,
            "neither XDG_STATE_HOME nor HOME is absolute; writes that need a backup fail",
        ),
    }
}

fn gated_doctor_recipients_and_level(
    r: &mut Report,
    name: &dyn Fn(&str) -> String,
    backend: &SopsDirBackend,
    pin: &StorePin,
    effective: Level,
) {
    if let Err(e) = backend.check_pin_recipients(pin) {
        r.add(name("recipients"), Status::Fail, e.to_string());
    } else if pin.recipients.len() < 2 {
        r.add(
            name("recipients"),
            Status::Warn,
            format!(
                "{} pinned recipient(s); a gated store should include a backup recipient (6.7.2 rule 8)",
                pin.recipients.len()
            ),
        );
    } else {
        r.add(
            name("recipients"),
            Status::Ok,
            format!(
                "{} pinned age recipients (no plain user key)",
                pin.recipients.len()
            ),
        );
    }

    r.add(
        name("plugin"),
        Status::Ok,
        format!("pinned at {}", pin.plugin.display()),
    );

    if let Some(plugin) = backend.plugin() {
        match plugin.check_level_at(effective) {
            Ok(()) => r.add(
                name("level"),
                Status::Ok,
                format!(
                    "effective level '{}' (min_level '{}')",
                    effective.as_str(),
                    pin.min_level.as_str()
                ),
            ),
            Err(e) => r.add(name("level"), Status::Fail, e.to_string()),
        }
    }
}

fn gated_doctor_manifest(
    r: &mut Report,
    name: &dyn Fn(&str) -> String,
    backend: &SopsDirBackend,
    pin: &StorePin,
) {
    let dir_fd = match backend.open_store_dir() {
        Ok(fd) => fd,
        Err(e) => {
            r.add(name("manifest"), Status::Fail, e.to_string());
            return;
        }
    };
    let manifest = match backend.verify_gated_manifest(&dir_fd, pin) {
        Ok(m) => m,
        Err(e) => {
            r.add(name("manifest"), Status::Fail, e.to_string());
            return;
        }
    };
    match backend.hash_all_yaml_entries(&dir_fd, pin) {
        Ok((hashes, stray)) => {
            let diff = manifest::diff_entries(&hashes, Some(&manifest));
            if !stray.is_empty() {
                r.add(
                    name("manifest"),
                    Status::Fail,
                    format!(
                        "stray file(s) in gated store directory: {}",
                        stray.join(", ")
                    ),
                );
            } else if diff.is_empty() {
                r.add(
                    name("manifest"),
                    Status::Ok,
                    format!(
                        "verified (counter {}, {} entries)",
                        manifest.counter,
                        manifest.entries.len()
                    ),
                );
            } else {
                let mut parts = Vec::new();
                if !diff.added.is_empty() {
                    let list: Vec<&str> = diff.added.iter().map(|e| e.name.as_str()).collect();
                    parts.push(format!("uncovered: {}", list.join(", ")));
                }
                if !diff.changed.is_empty() {
                    let list: Vec<&str> = diff.changed.iter().map(|e| e.name.as_str()).collect();
                    parts.push(format!("modified: {}", list.join(", ")));
                }
                if !diff.removed.is_empty() {
                    parts.push(format!("missing: {}", diff.removed.join(", ")));
                }
                r.add(
                    name("manifest"),
                    Status::Fail,
                    format!(
                        "counter {} out of sync ({}); run 'secrit sign --store {}'",
                        manifest.counter,
                        parts.join("; "),
                        backend.store_name()
                    ),
                );
            }
        }
        Err(e) => r.add(name("manifest"), Status::Fail, e.to_string()),
    }
}

fn gated_doctor_sops_yaml(
    r: &mut Report,
    name: &dyn Fn(&str) -> String,
    backend: &SopsDirBackend,
    ctx: &DoctorCtx<'_>,
) {
    let Some(cfg) = backend.sops_config() else {
        r.add(
            name(".sops.yaml"),
            Status::Ok,
            "none found (gated writes use pinned recipients directly)",
        );
        return;
    };
    if let Err(e) = backend.check_sops_config() {
        r.add(name(".sops.yaml"), Status::Fail, e.to_string());
        return;
    }
    if !ctx.tool_found {
        r.add(
            name(".sops.yaml"),
            Status::Info,
            format!("{} (not checked: no sops)", cfg.display()),
        );
        return;
    }
    let sample = backend.dir().join("secrit-probe.yaml");
    match backend.try_probe_rule_meta(
        &sample,
        &Name::parse("secrit-probe").unwrap_or_else(|_| unreachable!()),
    ) {
        Ok(Some(meta)) => {
            if let Some(plugin) = backend.plugin()
                && plugin.check_recipients(&meta).is_err()
            {
                r.add(
                    name(".sops.yaml"),
                    Status::Warn,
                    format!(
                        "{} has a creation rule for {} that lists a plain key or non-age recipient; a later 'sops updatekeys' would add it back",
                        cfg.display(),
                        backend.dir().display()
                    ),
                );
                return;
            }
            r.add(
                name(".sops.yaml"),
                Status::Ok,
                format!("{} (no plain key in matching rule)", cfg.display()),
            );
        }
        Ok(None) => r.add(
            name(".sops.yaml"),
            Status::Ok,
            format!(
                "{} (no rule for gated store; writes use pinned recipients)",
                cfg.display()
            ),
        ),
        Err(e) => r.add(
            name(".sops.yaml"),
            Status::Warn,
            format!("{}: {e}", cfg.display()),
        ),
    }
}

// ---------------------------------------------------------------------------
// File materialisation: O_TMPFILE + linkat on Linux, atomic FileStore /
// named-temp fallback on non-Linux or filesystems without O_TMPFILE.
// ---------------------------------------------------------------------------

/// Create a new entry file without overwriting an existing one.
/// Uses Linux `O_TMPFILE` + `linkat(/proc/self/fd/N, AT_SYMLINK_FOLLOW)`
/// when available (so the file is never visible until completely written and
/// fsynced), falling back to [`FileStore::create_new`] on non-Linux or when
/// `O_TMPFILE` returns `EOPNOTSUPP` / `EINVAL` / `EISDIR`.
fn create_entry_noreplace(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    base: &OsString,
    ext: &str,
    bytes: &[u8],
    store: &FileStore,
) -> Result<(), BackendError> {
    #[cfg(target_os = "linux")]
    {
        match create_via_o_tmpfile(dir_fd, dir_path, base, bytes) {
            Ok(()) => return Ok(()),
            Err(TmpfileResult::Unsupported) => {}
            Err(TmpfileResult::Err(e)) => return Err(e),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (dir_fd, dir_path, base);
    store.create_new(ext, || Ok(bytes))
}

#[cfg(target_os = "linux")]
enum TmpfileResult {
    Unsupported,
    Err(BackendError),
}

#[cfg(target_os = "linux")]
fn create_via_o_tmpfile(
    dir_fd: &OwnedFd,
    dir_path: &Path,
    base: &OsString,
    bytes: &[u8],
) -> Result<(), TmpfileResult> {
    use std::os::fd::AsRawFd;

    let fd = match openat(
        dir_fd,
        ".",
        OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(Errno::OPNOTSUPP | Errno::INVAL | Errno::ISDIR | Errno::NOENT) => {
            return Err(TmpfileResult::Unsupported);
        }
        Err(e) => return Err(TmpfileResult::Err(io_err("create temp file", dir_path, e))),
    };
    let mut f = File::from(fd);
    let target_path = dir_path.join(base);
    if let Err(e) = f.write_all(bytes) {
        return Err(TmpfileResult::Err(BackendError::Io {
            step: "write the new store file",
            path: target_path,
            source: e,
        }));
    }
    if let Err(e) = atomic::sync(&f) {
        return Err(TmpfileResult::Err(io_err(
            "fsync the new store file",
            &target_path,
            e,
        )));
    }
    if let Err(e) = fchmod(&f, Mode::from_raw_mode(0o600)) {
        return Err(TmpfileResult::Err(io_err(
            "chmod the new store file",
            &target_path,
            e,
        )));
    }
    if signals::pending() {
        return Err(TmpfileResult::Err(BackendError::Interrupted));
    }
    let proc_fd = format!("/proc/self/fd/{}", f.as_raw_fd());
    match rustix::fs::linkat(
        rustix::fs::CWD,
        &proc_fd,
        dir_fd,
        base,
        AtFlags::SYMLINK_FOLLOW,
    ) {
        Ok(()) => {}
        // Some sandboxes hide /proc or disallow AT_SYMLINK_FOLLOW linkat.
        Err(Errno::NOENT | Errno::OPNOTSUPP | Errno::PERM | Errno::ACCESS) => {
            return Err(TmpfileResult::Unsupported);
        }
        Err(Errno::EXIST) => {
            return Err(TmpfileResult::Err(BackendError::Unsafe {
                path: target_path,
                reason: "it appeared while secrit created it; nothing was replaced".into(),
            }));
        }
        Err(e) => {
            return Err(TmpfileResult::Err(io_err(
                "link the new store file into place",
                &target_path,
                e,
            )));
        }
    }
    atomic::sync(dir_fd)
        .map_err(|e| TmpfileResult::Err(io_err("fsync the store directory", dir_path, e)))
}

/// A named temp file in `dir` with the requested `mode`, unlinked on drop
/// unless disarmed.
struct NamedTemp {
    dir: OwnedFd,
    name: OsString,
    armed: bool,
}

impl NamedTemp {
    fn create(
        dir: &OwnedFd,
        dir_path: &Path,
        base: &OsString,
        ext: &str,
        bytes: &[u8],
        mode: RawMode,
    ) -> Result<Self, BackendError> {
        let dup = dir.try_clone().map_err(|e| BackendError::Io {
            step: "duplicate the directory handle",
            path: dir_path.to_path_buf(),
            source: e,
        })?;
        for _ in 0..8 {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd).map_err(|_| BackendError::Io {
                step: "name the temp copy",
                path: dir_path.to_path_buf(),
                source: std::io::Error::other("no randomness for the temp name"),
            })?;
            let mut name = OsString::from(".");
            name.push(base);
            name.push(format!(".secrit-{}.{ext}", lock::hex(&rnd)));
            let path = dir_path.join(&name);
            match openat(
                dir,
                &name,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(fd) => {
                    let guard = Self {
                        dir: dup,
                        name,
                        armed: true,
                    };
                    let mut f = File::from(fd);
                    f.write_all(bytes).map_err(|e| BackendError::Io {
                        step: "write the temp copy",
                        path: path.clone(),
                        source: e,
                    })?;
                    atomic::sync(&f).map_err(|e| io_err("fsync the temp copy", &path, e))?;
                    fchmod(&f, Mode::from_raw_mode(mode))
                        .map_err(|e| io_err("chmod the temp copy", &path, e))?;
                    return Ok(guard);
                }
                Err(Errno::EXIST) => {}
                Err(e) => return Err(io_err("create the temp copy", &path, e)),
            }
        }
        Err(BackendError::Io {
            step: "create the temp copy",
            path: dir_path.to_path_buf(),
            source: std::io::Error::other("could not find a free temp file name"),
        })
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for NamedTemp {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat(&self.dir, &self.name, AtFlags::empty());
        }
    }
}

fn stat_dev_ino(st: &rustix::fs::Stat) -> (u64, u64) {
    #[allow(
        clippy::cast_sign_loss,
        clippy::unnecessary_cast,
        reason = "dev_t is i32 on macOS (sign-extended to u64 by MetadataExt::dev) and u64 on Linux"
    )]
    let dev = st.st_dev as u64;
    #[allow(
        clippy::unnecessary_cast,
        reason = "ino_t width varies across Unix targets"
    )]
    let ino = st.st_ino as u64;
    (dev, ino)
}

fn path_is_inside_store(dir_fd: &OwnedFd, store_dir: &Path, candidate: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if path_is_inside_store_path(store_dir, candidate) {
        return true;
    }
    let Ok(st) = fstat(dir_fd) else {
        return true;
    };
    let target_id = stat_dev_ino(&st);
    let mut cur = Some(candidate);
    while let Some(p) = cur {
        if let Ok(meta) = std::fs::metadata(p)
            && (meta.dev(), meta.ino()) == target_id
        {
            return true;
        }
        cur = p.parent();
    }
    false
}

fn path_is_inside_store_path(store_dir: &Path, candidate: &Path) -> bool {
    let Ok(canon_store) = std::fs::canonicalize(store_dir) else {
        return candidate.starts_with(store_dir);
    };
    let mut cur = Some(candidate);
    while let Some(p) = cur {
        if let Ok(canon) = std::fs::canonicalize(p) {
            return canon.starts_with(&canon_store);
        }
        cur = p.parent();
    }
    candidate.starts_with(store_dir) || candidate.starts_with(&canon_store)
}

fn check_dir_fd(dir: &OwnedFd, path: &Path) -> Result<(), BackendError> {
    let st = fstat(dir).map_err(|e| io_err("stat the store directory", path, e))?;
    let unsafe_ = |reason: &str| BackendError::Unsafe {
        path: path.to_path_buf(),
        reason: reason.into(),
    };
    if st.st_uid != rustix::process::getuid().as_raw() {
        return Err(unsafe_("the store directory is owned by another user"));
    }
    if st.st_mode & 0o022 != 0 && st.st_mode & 0o1000 == 0 {
        return Err(unsafe_(
            "the store directory is writable by group or others",
        ));
    }
    Ok(())
}

fn io_err(step: &'static str, path: &Path, e: Errno) -> BackendError {
    BackendError::Io {
        step,
        path: path.to_path_buf(),
        source: e.into(),
    }
}

/// Read `# public key: age1...` lines from an age identity file (without
/// exposing or copying any secret key lines).
fn read_age_public_keys(path: &Path) -> Result<Vec<String>, BackendError> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| BackendError::Io {
        step: "read the age key file",
        path: path.to_path_buf(),
        source: e,
    })?);
    let mut recips = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(pk) = line.strip_prefix("# public key:") {
            let pk = pk.trim();
            if pk.starts_with("age1") && pk.chars().all(|c| c.is_ascii_alphanumeric()) {
                recips.push(pk.to_owned());
            }
        }
    }
    recips.sort();
    recips.dedup();
    Ok(recips)
}

// ---------------------------------------------------------------------------
// One-time X25519 age key pair (RFC 7748 + BIP 173 Bech32, pure safe Rust)
// and ephemeral key file for readback without touching the owner's key.
// ---------------------------------------------------------------------------

struct EphemeralAgeKey {
    /// `AGE-SECRET-KEY-1...`, zeroized on drop.
    secret_key: Zeroizing<String>,
    /// `age1...` public recipient string.
    recipient: String,
}

impl EphemeralAgeKey {
    fn generate() -> Result<Self, BackendError> {
        let mut scalar = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *scalar).map_err(|_| BackendError::Io {
            step: "generate one-time readback key",
            path: PathBuf::from("/dev/urandom"),
            source: std::io::Error::other("OS randomness failed"),
        })?;
        let pub_bytes = x25519_base(&scalar);
        let mut secret_key = bech32_encode("age-secret-key-", &*scalar);
        secret_key.make_ascii_uppercase();
        let recipient = String::from(&*bech32_encode("age", &pub_bytes));
        Ok(Self {
            secret_key,
            recipient,
        })
    }
}

/// Holds the one-time age secret key in a private 0600 file inside a private
/// 0700 directory so `sops decrypt` can read it through `SOPS_AGE_KEY_FILE`.
/// Overwrites and truncates through the open file fd, then unlinks through
/// the directory fd before removing the directory on drop.
struct EphemeralKeyFile {
    dir_fd: OwnedFd,
    file_fd: Option<OwnedFd>,
    dir_path: PathBuf,
    file_path: PathBuf,
    len: usize,
}

impl EphemeralKeyFile {
    const KEY_NAME: &'static str = "key.txt";

    fn write(secret_key: &str, runtime_dir: &Path) -> Result<Self, BackendError> {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|_| BackendError::Io {
            step: "create one-time key directory",
            path: runtime_dir.to_path_buf(),
            source: std::io::Error::other("no randomness"),
        })?;
        let dir_path = runtime_dir.join(format!("secrit-otk-{}", lock::hex(&rnd)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir_path)
            .map_err(|e| BackendError::Io {
                step: "create one-time key directory",
                path: dir_path.clone(),
                source: e,
            })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &dir_path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            let _ = std::fs::remove_dir(&dir_path);
            io_err("open one-time key directory", &dir_path, e)
        })?;
        let st = fstat(&dir_fd).map_err(|e| {
            let _ = std::fs::remove_dir(&dir_path);
            io_err("stat one-time key directory", &dir_path, e)
        })?;
        if st.st_uid != rustix::process::getuid().as_raw() || st.st_mode & 0o077 != 0 {
            let _ = std::fs::remove_dir(&dir_path);
            return Err(BackendError::Unsafe {
                path: dir_path,
                reason: "one-time key directory must be owned by you with mode 0700".into(),
            });
        }
        let file_path = dir_path.join(Self::KEY_NAME);
        let mut content = Zeroizing::new(Vec::with_capacity(secret_key.len() + 1));
        content.extend_from_slice(secret_key.as_bytes());
        content.push(b'\n');
        let len = content.len();
        let fd = openat(
            &dir_fd,
            Self::KEY_NAME,
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| {
            let _ = std::fs::remove_dir(&dir_path);
            io_err("create one-time key file", &file_path, e)
        })?;
        let mut f = File::from(fd);
        if let Err(e) = f.write_all(&content) {
            let zeros = vec![0u8; len];
            let _ = f.seek(SeekFrom::Start(0));
            let _ = f.write_all(&zeros);
            let _ = ftruncate(&f, 0);
            drop(f);
            let _ = unlinkat(&dir_fd, Self::KEY_NAME, AtFlags::empty());
            let _ = std::fs::remove_dir(&dir_path);
            return Err(BackendError::Io {
                step: "write one-time key file",
                path: file_path,
                source: e,
            });
        }
        Ok(Self {
            dir_fd,
            file_fd: Some(OwnedFd::from(f)),
            dir_path,
            file_path,
            len,
        })
    }

    fn path(&self) -> &Path {
        &self.file_path
    }
}

impl Drop for EphemeralKeyFile {
    fn drop(&mut self) {
        if let Some(fd) = self.file_fd.take() {
            let mut f = File::from(fd);
            let zeros = vec![0u8; self.len];
            let _ = f.seek(SeekFrom::Start(0));
            let _ = f.write_all(&zeros);
            let _ = ftruncate(&f, 0);
        }
        let _ = unlinkat(&self.dir_fd, Self::KEY_NAME, AtFlags::empty());
        let _ = std::fs::remove_dir(&self.dir_path);
    }
}

/// Remove the age stanza for `recipient` from a sops binary JSON envelope.
/// sops MAC does not cover key stanzas (verified against sops 3.13.3).
fn strip_json_age_recipient(bytes: &[u8], recipient: &str) -> Result<Vec<u8>, String> {
    let mut doc: Value =
        serde_json::from_slice(bytes).map_err(|_| "encrypted output is not valid JSON")?;
    let age = doc
        .get_mut("sops")
        .and_then(|s| s.get_mut("age"))
        .and_then(Value::as_array_mut)
        .ok_or("encrypted output has no sops.age list")?;
    let before = age.len();
    age.retain(|item| item.get("recipient").and_then(Value::as_str) != Some(recipient));
    if age.len() + 1 != before {
        return Err("one-time recipient stanza was not found once in sops.age".into());
    }
    if age.is_empty() {
        return Err("removing one-time recipient left no recipients".into());
    }
    let mut out =
        serde_json::to_vec_pretty(&doc).map_err(|_| "could not serialize sops binary JSON")?;
    out.push(b'\n');
    Ok(out)
}

/// Remove the age stanza for `recipient` from sops YAML output without
/// touching the encrypted value or MAC lines.
///
/// sops emits `sops.age` as a YAML sequence of mappings where each item
/// begins with `<indent>- ` (e.g. `        - enc: |` followed by
/// `          recipient: age1...`). This function finds the `sops:` ->
/// `age:` sequence, locates the exact item whose `recipient:` matches
/// `recipient`, and omits only that item's lines.
#[allow(
    clippy::too_many_lines,
    reason = "line-preserving YAML stanza stripper"
)]
fn strip_yaml_age_recipient(bytes: &[u8], recipient: &str) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "encrypted YAML is not UTF-8")?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();

    // Find top-level `sops:` line.
    let sops_idx = lines
        .iter()
        .position(|l| l.trim_end_matches(['\r', '\n']) == "sops:")
        .ok_or("encrypted YAML has no sops block")?;

    // Find `age:` child directly inside `sops:`.
    let mut age_idx = None;
    let mut sops_child_indent = None;
    for (i, line) in lines.iter().enumerate().skip(sops_idx + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = leading_spaces(line);
        if indent == 0 {
            break;
        }
        let child_indent = *sops_child_indent.get_or_insert(indent);
        if indent == child_indent && trimmed == "age:" {
            age_idx = Some((i, indent));
            break;
        }
    }
    let (age_line, age_indent) = age_idx.ok_or("encrypted YAML has no sops.age block")?;

    // Collect each sequence item under `age:`.
    let mut item_indent: Option<usize> = None;
    let mut items: Vec<(usize, usize)> = Vec::new();
    let mut i = age_line + 1;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= age_indent {
            break;
        }
        let seq_indent = *item_indent.get_or_insert(indent);
        if indent == seq_indent && trimmed.starts_with("- ") {
            let start = i;
            i += 1;
            while i < lines.len() {
                let next = lines[i];
                let next_trimmed = next.trim();
                if next_trimmed.is_empty() {
                    i += 1;
                    continue;
                }
                let next_indent = leading_spaces(next);
                if next_indent <= seq_indent {
                    break;
                }
                i += 1;
            }
            items.push((start, i));
        } else {
            return Err("unexpected structure in sops.age YAML sequence".into());
        }
    }

    let needle = format!("recipient: {recipient}");
    let double_quoted = format!("recipient: \"{recipient}\"");
    let single_quoted = format!("recipient: '{recipient}'");
    let mut matched = Vec::new();
    for (start, end) in &items {
        let has_recipient = lines[*start..*end].iter().any(|l| {
            let t = l.trim().trim_start_matches("- ").trim();
            t == needle || t == double_quoted || t == single_quoted
        });
        if has_recipient {
            matched.push((*start, *end));
        }
    }
    if matched.len() != 1 {
        return Err("one-time recipient stanza was not found once in sops.age".into());
    }
    if items.len() <= 1 {
        return Err("removing one-time recipient left no recipients".into());
    }

    let (drop_start, drop_end) = matched[0];
    let mut out = Vec::with_capacity(bytes.len());
    for (idx, line) in lines.iter().enumerate() {
        if idx >= drop_start && idx < drop_end {
            continue;
        }
        out.extend_from_slice(line.as_bytes());
    }
    Ok(out)
}

fn leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

/// Check `yaml-dir` name rules: one segment only, not reserved `sops`, and no
/// `_unencrypted` suffix (v0.2 plan 6.1.6, 6.7.10).
pub fn check_yaml_dir_seal_name(name: &Name) -> Result<(), BackendError> {
    if name.is_nested() {
        return Err(BackendError::Capability {
            location: Location::File(PathBuf::from(format!("{name}.yaml"))),
            what: "nested names (a name with '/')",
        });
    }
    SopsDirBackend::check_yaml_dir_name(name)
}

/// Parse and validate a single `yaml-dir` document against its expected
/// `name` BEFORE any decrypt (T67: name binding).
fn validate_yaml_dir_doc(name: &Name, bytes: &[u8], path: &Path) -> Result<SopsDoc, BackendError> {
    let doc = SopsFormat::YamlDir.parse(bytes, path)?;
    if doc.entries.len() != 1 || !doc.entries.contains_key(name.as_str()) {
        let found: Vec<String> = doc.entries.keys().map(|k| escape(k).into_owned()).collect();
        return Err(BackendError::Unsafe {
            path: path.to_path_buf(),
            reason: format!(
                "expected a single YAML key '{}' matching the file name, found [{}]; refusing before decrypt (name-binding check)",
                name,
                found.join(", ")
            ),
        });
    }
    let val = &doc.entries[name.as_str()];
    if let Some(kind) = non_string_kind(val) {
        return Err(BackendError::NotString {
            name: name.to_string(),
            kind,
        });
    }
    if has_plaintext(val) {
        return Err(BackendError::CleartextRule {
            path: path.to_path_buf(),
            reason: format!("entry '{name}' is not encrypted"),
        });
    }
    Ok(doc)
}

/// Pair of zeroized JSON buffers: the full `{"NAME":...}\n` document and the
/// encoded JSON string value.
type ZeroizedJsonPair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

/// Build the single-key JSON input `{"NAME":<json_string>}\n` inside a
/// zeroized buffer so `sops encrypt --input-type json --output-type yaml`
/// binds the value to `name`.
fn build_yaml_dir_json_doc(
    name: &Name,
    value: &SecretValue,
    target: &Target,
) -> Result<ZeroizedJsonPair, BackendError> {
    let json_val = value
        .to_json_string()
        .map_err(|_| BackendError::Validation {
            target: target.clone(),
            reason: "the value is not UTF-8".into(),
        })?;
    let mut json_doc = Zeroizing::new(Vec::with_capacity(name.as_str().len() + json_val.len() + 6));
    json_doc.extend_from_slice(b"{\"");
    json_doc.extend_from_slice(name.as_str().as_bytes());
    json_doc.extend_from_slice(b"\":");
    json_doc.extend_from_slice(&json_val);
    json_doc.extend_from_slice(b"}\n");
    Ok((json_doc, json_val))
}

/// Validate a freshly produced `yaml-dir` ciphertext: single top-level key
/// equal to `name`, encrypted string value, and age-only recipients equal to
/// `expected_recips`.
fn verify_yaml_dir_output(
    name: &Name,
    bytes: &[u8],
    path: &Path,
    expected_recips: &[String],
    target: &Target,
) -> Result<(), BackendError> {
    let final_doc = validate_yaml_dir_doc(name, bytes, path)?;
    if !is_encrypted_string(&final_doc.entries[name.as_str()]) {
        return Err(BackendError::Validation {
            target: target.clone(),
            reason: format!("'{name}' is not stored as an encrypted string"),
        });
    }
    let final_recips =
        age_only_recipients(&final_doc.meta).ok_or_else(|| BackendError::Validation {
            target: target.clone(),
            reason: "final yaml-dir file has invalid recipients".into(),
        })?;
    let expected_set: BTreeSet<&str> = expected_recips.iter().map(String::as_str).collect();
    let final_set: BTreeSet<&str> = final_recips.iter().map(String::as_str).collect();
    if final_set != expected_set {
        return Err(BackendError::Validation {
            target: target.clone(),
            reason: "final recipients differ from expected recipients".into(),
        });
    }
    Ok(())
}

/// Encrypt `name` = `value` as a per-name `yaml-dir` sops document to explicit
/// age `recipients` with `--config /dev/null` and no decryption identity
/// (`secrit seal`, v0.2 plan 6.7.10, slice S8c).
///
/// Never reads `.sops.yaml`, never requires a decryption key or `/dev/tty`,
/// and validates that the produced YAML has exact keys `{NAME, sops}` and
/// exact age-only `recipients`.
pub fn seal_yaml_entry(
    sops: PathBuf,
    plugin_dir: Option<PathBuf>,
    name: &Name,
    value: &SecretValue,
    recipients: &[String],
    out_label: &Path,
) -> Result<Vec<u8>, BackendError> {
    check_yaml_dir_seal_name(name)?;
    if recipients.is_empty() {
        return Err(BackendError::Unsafe {
            path: out_label.to_path_buf(),
            reason: "recipients must not be empty".into(),
        });
    }
    let target = Target {
        location: Location::File(out_label.to_path_buf()),
        name: Some(name.clone()),
    };
    let (json_doc, json_val) = build_yaml_dir_json_doc(name, value, &target)?;
    let inner = &json_val[1..json_val.len() - 1];
    let secrets = [value.expose(), inner];
    let runner = Runner::new(
        sops,
        None,
        KeySources::encrypt_only(plugin_dir),
        PathBuf::from("/"),
    );
    // Place plugin recipients (`age1<plugin>1...`) before native `age1...`
    // recipients so `sops decrypt` tries the token stanza first.
    let mut ordered_recips = recipients.to_vec();
    ordered_recips.sort_by_key(|r| {
        let is_plugin = r
            .strip_prefix("age1")
            .is_some_and(|rest| rest.contains('1'));
        (!is_plugin, r.clone())
    });
    let encrypted =
        runner.encrypt_yaml_age(&ordered_recips, &json_doc, target.clone(), &secrets)?;
    drop(json_doc);
    drop(json_val);

    let out = encrypted.to_vec();
    verify_yaml_dir_output(name, &out, out_label, recipients, &target)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure safe-Rust RFC 7748 X25519 scalar multiplication by basepoint 9,
// using radix-2^51 (5-limb) field arithmetic over GF(2^255 - 19), plus
// BIP 173 Bech32 encoding. Zero external crates needed.
// ---------------------------------------------------------------------------

/// Field element mod `p = 2^255 - 19` in 5 limbs of 51 bits each (radix 2^51).
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl Fe {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    /// `self - rhs + 2p` (keeps every limb positive when `rhs` limbs < 2^52).
    /// `2 * (2^51 - 19) = 0x000f_ffff_ffff_ffda` for limb 0,
    /// `2 * (2^51 - 1)  = 0x000f_ffff_ffff_fffe` for limbs 1..4.
    fn sub(self, rhs: Self) -> Self {
        Self([
            (self.0[0] + 0x000f_ffff_ffff_ffda) - rhs.0[0],
            (self.0[1] + 0x000f_ffff_ffff_fffe) - rhs.0[1],
            (self.0[2] + 0x000f_ffff_ffff_fffe) - rhs.0[2],
            (self.0[3] + 0x000f_ffff_ffff_fffe) - rhs.0[3],
            (self.0[4] + 0x000f_ffff_ffff_fffe) - rhs.0[4],
        ])
    }

    #[allow(
        clippy::cast_possible_truncation,
        reason = "each limb is masked to 51 bits before cast to u64"
    )]
    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let a0 = u128::from(a[0]);
        let a1 = u128::from(a[1]);
        let a2 = u128::from(a[2]);
        let a3 = u128::from(a[3]);
        let a4 = u128::from(a[4]);
        let b0 = u128::from(b[0]);
        let b1 = u128::from(b[1]);
        let b2 = u128::from(b[2]);
        let b3 = u128::from(b[3]);
        let b4 = u128::from(b[4]);
        let b1_19 = b1 * 19;
        let b2_19 = b2 * 19;
        let b3_19 = b3 * 19;
        let b4_19 = b4 * 19;

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        t1 += t0 >> 51;
        t0 &= u128::from(MASK51);
        t2 += t1 >> 51;
        t1 &= u128::from(MASK51);
        t3 += t2 >> 51;
        t2 &= u128::from(MASK51);
        t4 += t3 >> 51;
        t3 &= u128::from(MASK51);
        t0 += (t4 >> 51) * 19;
        t4 &= u128::from(MASK51);
        t1 += t0 >> 51;
        t0 &= u128::from(MASK51);

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn sq(self) -> Self {
        self.mul(self)
    }

    fn pow2k(self, k: u32) -> Self {
        let mut r = self;
        for _ in 0..k {
            r = r.sq();
        }
        r
    }

    /// `self^(p - 2) mod p` (multiplicative inverse via standard Curve25519
    /// addition chain).
    fn invert(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.pow2k(2);
        let t1 = self.mul(t1);
        let t0 = t0.mul(t1);
        let t2 = t0.sq();
        let t1 = t1.mul(t2);
        let t2 = t1.pow2k(5);
        let t1 = t2.mul(t1);
        let t2 = t1.pow2k(10);
        let t2 = t2.mul(t1);
        let t3 = t2.pow2k(20);
        let t2 = t3.mul(t2);
        let t2 = t2.pow2k(10);
        let t1 = t2.mul(t1);
        let t2 = t1.pow2k(50);
        let t2 = t2.mul(t1);
        let t3 = t2.pow2k(100);
        let t2 = t3.mul(t2);
        let t2 = t2.pow2k(50);
        let t1 = t2.mul(t1);
        let t1 = t1.pow2k(5);
        t1.mul(t0)
    }

    /// Canonical 32-byte little-endian encoding mod `p = 2^255 - 19`.
    fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        for _ in 0..2 {
            h[1] += h[0] >> 51;
            h[0] &= MASK51;
            h[2] += h[1] >> 51;
            h[1] &= MASK51;
            h[3] += h[2] >> 51;
            h[2] &= MASK51;
            h[4] += h[3] >> 51;
            h[3] &= MASK51;
            h[0] += (h[4] >> 51) * 19;
            h[4] &= MASK51;
        }
        // Conditional subtraction of p = 2^255 - 19: compute h + 19 and check carry out of bit 255.
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;
        h[0] += 19 * q;
        h[1] += h[0] >> 51;
        h[0] &= MASK51;
        h[2] += h[1] >> 51;
        h[1] &= MASK51;
        h[3] += h[2] >> 51;
        h[2] &= MASK51;
        h[4] += h[3] >> 51;
        h[3] &= MASK51;
        h[4] &= MASK51;

        let mut out = [0u8; 32];
        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    /// Constant-time conditional swap when `choice == 1`.
    fn cswap(a: &mut Self, b: &mut Self, choice: u64) {
        let mask = 0u64.wrapping_sub(choice);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

/// RFC 7748 X25519 scalar multiplication of the standard basepoint `u = 9`.
#[allow(clippy::many_single_char_names)]
fn x25519_base(secret: &[u8; 32]) -> [u8; 32] {
    let mut k = *secret;
    k[0] &= 0xf8;
    k[31] &= 0x7f;
    k[31] |= 0x40;

    let x_1 = Fe([9, 0, 0, 0, 0]);
    let mut x_2 = Fe::ONE;
    let mut z_2 = Fe::ZERO;
    let mut x_3 = x_1;
    let mut z_3 = Fe::ONE;
    let a24 = Fe([121_665, 0, 0, 0, 0]);
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = u64::from((k[t >> 3] >> (t & 7)) & 1);
        swap ^= k_t;
        Fe::cswap(&mut x_2, &mut x_3, swap);
        Fe::cswap(&mut z_2, &mut z_3, swap);
        swap = k_t;

        let a = x_2.add(z_2);
        let aa = a.sq();
        let b = x_2.sub(z_2);
        let bb = b.sq();
        let e = aa.sub(bb);
        let c = x_3.add(z_3);
        let d = x_3.sub(z_3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x_3 = da.add(cb).sq();
        z_3 = x_1.mul(da.sub(cb).sq());
        x_2 = aa.mul(bb);
        z_2 = e.mul(aa.add(a24.mul(e)));
    }
    Fe::cswap(&mut x_2, &mut x_3, swap);
    Fe::cswap(&mut z_2, &mut z_3, swap);
    k.zeroize();
    x_2.mul(z_2.invert()).to_bytes()
}

/// BIP 173 lower-case Bech32 encoding (used for `age1...` and
/// `AGE-SECRET-KEY-1...`). Intermediate buffers and the returned string are
/// zeroized on drop so encoding a secret key leaves no plaintext copies on
/// the heap.
#[allow(
    clippy::cast_possible_truncation,
    reason = "masked to 5 bits (< 32) before cast to u8"
)]
fn bech32_encode(hrp: &str, data: &[u8]) -> Zeroizing<String> {
    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut five_bit = Zeroizing::new(Vec::with_capacity((data.len() * 8).div_ceil(5) + 6));
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            five_bit.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        five_bit.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut chk_input = Zeroizing::new(Vec::with_capacity(hrp.len() * 2 + 1 + five_bit.len() + 6));
    for b in hrp.bytes() {
        chk_input.push(b >> 5);
    }
    chk_input.push(0);
    for b in hrp.bytes() {
        chk_input.push(b & 31);
    }
    chk_input.extend_from_slice(&five_bit);
    chk_input.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&chk_input) ^ 1;
    let mut out = Zeroizing::new(String::with_capacity(hrp.len() + 1 + five_bit.len() + 6));
    out.push_str(hrp);
    out.push('1');
    for &v in five_bit.iter() {
        out.push(char::from(CHARSET[usize::from(v)]));
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(char::from(CHARSET[idx]));
    }
    out
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7748 §6.1 Alice test vector + age Bech32 encoding check.
    #[test]
    fn x25519_and_bech32_match_rfc7748_and_age() {
        let alice_priv: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let want_pub: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        assert_eq!(x25519_base(&alice_priv), want_pub);
        // Verified against `age-keygen -y` in the S9 lab.
        assert_eq!(
            bech32_encode("age", &want_pub).as_str(),
            "age1s5s0qzvfxzn4gayt0hwtg0hhtgxm7wsdycup4a8t5j5ca25mfe4qt4hs7q"
        );
        let mut sk = bech32_encode("age-secret-key-", &alice_priv);
        sk.make_ascii_uppercase();
        assert!(sk.starts_with("AGE-SECRET-KEY-1"));
        // Decode round-trip via keys::bech32_decode.
        let (hrp, decoded) = super::super::keys::bech32_decode(&sk.to_ascii_lowercase()).unwrap();
        assert_eq!(hrp, "age-secret-key-");
        assert_eq!(decoded, alice_priv);
    }

    #[test]
    fn strip_yaml_removes_only_the_ephemeral_stanza() {
        let sample = "\
mykey: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]
sops:
    age:
        - enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            AAAA
            -----END AGE ENCRYPTED FILE-----
          recipient: age1real0000000000000000000000000000000000000000000000000000
        - enc: |
            -----BEGIN AGE ENCRYPTED FILE-----
            BBBB
            -----END AGE ENCRYPTED FILE-----
          recipient: age1ephem000000000000000000000000000000000000000000000000000
    lastmodified: \"2026-12-06T00:00:00Z\"
    mac: ENC[AES256_GCM,data:x,iv:y,tag:z,type:str]
    version: 3.13.3
";
        let out = strip_yaml_age_recipient(
            sample.as_bytes(),
            "age1ephem000000000000000000000000000000000000000000000000000",
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("age1real0000"), "{text}");
        assert!(!text.contains("age1ephem0000"), "{text}");
        assert!(!text.contains("BBBB"), "{text}");
        assert!(text.contains("AAAA"), "{text}");
        assert!(text.contains("lastmodified:"), "{text}");
        let parsed = SopsFormat::YamlDir
            .parse(text.as_bytes(), Path::new("/s/mykey.yaml"))
            .unwrap();
        assert_eq!(
            age_only_recipients(&parsed.meta).unwrap(),
            ["age1real0000000000000000000000000000000000000000000000000000"]
        );
    }

    #[test]
    fn strip_json_removes_only_the_ephemeral_stanza() {
        let sample = r#"{
  "data": "ENC[AES256_GCM,data:x,iv:y,tag:z,type:str]",
  "sops": {
    "age": [
      {"enc": "A", "recipient": "age1real"},
      {"enc": "B", "recipient": "age1ephem"}
    ],
    "mac": "ENC[AES256_GCM,data:m,iv:n,tag:o,type:str]"
  }
}"#;
        let out = strip_json_age_recipient(sample.as_bytes(), "age1ephem").unwrap();
        let parsed = SopsFormat::Binary
            .parse(&out, Path::new("/s/x.bin"))
            .unwrap();
        assert_eq!(age_only_recipients(&parsed.meta).unwrap(), ["age1real"]);
    }
}
