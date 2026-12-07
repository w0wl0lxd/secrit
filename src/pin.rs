//! Root-owned pin file for gated stores (v0.2 plan 6.7.8, slice S8b).
//!
//! Pins live at compile-time root-owned paths:
//! - `/etc/secrit/pins.toml` (single file with `[pins.<store>]` tables), and/or
//! - `/etc/secrit/pins/<store>.toml` (one file per store, rendered by the
//!   `NixOS` module `programs.secrit.pins`).
//!
//! Every pin file and every directory/symlink leading to it (including a
//! `/nix/store` target) must pass [`crate::trust::check_root_file`].
//!
//! At run time, secrit keys pins by both store name and directory `(st_dev,
//! st_ino)`:
//! - A gated store with no pin is refused (`BackendError::PinMismatch`, exit 3).
//! - A pinned store name configured with a different directory is refused.
//! - An unpinned store name whose directory matches any pinned directory
//!   (including a bind-mount alias with the same `(st_dev, st_ino)`) is
//!   refused so user config cannot step around a pin by renaming the store.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::backend::BackendError;
use crate::config::Level;
use crate::display::escape_path;
use crate::trust::{self, TrustError};

/// Compile-time path for the combined pin file.
pub const SYSTEM_PIN_FILE: &str = "/etc/secrit/pins.toml";
/// Compile-time path for per-store pin files (`<store>.toml`).
pub const SYSTEM_PIN_DIR: &str = "/etc/secrit/pins";
const MAX_PIN_BYTES: u64 = 256 * 1024;

/// A validated pin for one gated store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorePin {
    pub store: String,
    pub dir: PathBuf,
    pub recipients: Vec<String>,
    pub plugin: PathBuf,
    pub min_level: Level,
    pub attestation_digest: Option<String>,
    pub manifest_verify_key: String,
}

impl StorePin {
    /// Sorted unique set of pinned recipients.
    #[must_use]
    pub fn recipient_set(&self) -> BTreeSet<&str> {
        self.recipients.iter().map(String::as_str).collect()
    }
}

/// Every loaded pin, indexed by store name.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PinSet {
    pub pins: BTreeMap<String, StorePin>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPinFile {
    #[serde(default)]
    pins: BTreeMap<String, RawStorePin>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorePin {
    dir: String,
    recipients: Vec<String>,
    plugin: String,
    #[serde(default = "default_min_level")]
    min_level: Level,
    attestation_digest: Option<String>,
    manifest_verify_key: String,
}

fn default_min_level() -> Level {
    Level::Touch
}

/// The active pin sources: test-hook overrides when compiled with
/// `test-hooks` and set, else the compile-time system paths.
fn pin_sources() -> (Option<PathBuf>, Option<PathBuf>) {
    let test_file = crate::testhook::pin_file();
    let test_dir = crate::testhook::pin_dir();
    if test_file.is_some() || test_dir.is_some() {
        return (test_file, test_dir);
    }
    (
        Some(PathBuf::from(SYSTEM_PIN_FILE)),
        Some(PathBuf::from(SYSTEM_PIN_DIR)),
    )
}

/// Load all root-owned pins. Missing system files/directories yield an empty
/// [`PinSet`]; an existing file or directory that fails root ownership, mode,
/// or parse checks returns [`BackendError::PinMismatch`] (exit 3).
pub fn load_all(store_for_error: &str) -> Result<PinSet, BackendError> {
    let (file_path, dir_path) = pin_sources();
    let mut pins = BTreeMap::new();

    if let Some(file) = file_path {
        load_combined_file(&file, store_for_error, &mut pins)?;
    }
    if let Some(dir) = dir_path {
        load_pin_dir(&dir, store_for_error, &mut pins)?;
    }
    Ok(PinSet { pins })
}

fn pin_err(store: &str, reason: impl Into<String>) -> BackendError {
    BackendError::PinMismatch {
        store: store.to_owned(),
        reason: reason.into(),
    }
}

fn load_combined_file(
    path: &Path,
    store_for_error: &str,
    out: &mut BTreeMap<String, StorePin>,
) -> Result<(), BackendError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(pin_err(
                store_for_error,
                format!("cannot stat pin file {}: {e}", escape_path(path)),
            ));
        }
        Ok(_) => {}
    }
    let text = read_root_pin_file(path, store_for_error)?;
    let raw: RawPinFile = toml::from_str(&text).map_err(|e| {
        pin_err(
            store_for_error,
            format!("invalid pin file {}: {}", escape_path(path), e.message()),
        )
    })?;
    for (name, entry) in raw.pins {
        let pin = validate_raw_pin(&name, entry, path)?;
        insert_unique(out, pin, store_for_error)?;
    }
    Ok(())
}

fn load_pin_dir(
    dir: &Path,
    store_for_error: &str,
    out: &mut BTreeMap<String, StorePin>,
) -> Result<(), BackendError> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(pin_err(
                store_for_error,
                format!("cannot stat pin directory {}: {e}", escape_path(dir)),
            ));
        }
        Ok(_) => {}
    }
    trust::check_root_dir(dir).map_err(|e| {
        pin_err(
            store_for_error,
            format!(
                "refusing pin directory {}: {}",
                escape_path(dir),
                trust_reason(&e)
            ),
        )
    })?;
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| {
            pin_err(
                store_for_error,
                format!("cannot read pin directory {}: {e}", escape_path(dir)),
            )
        })?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    files.sort();
    for file in files {
        let Some(stem) = file.file_stem().and_then(|s| s.to_str()) else {
            return Err(pin_err(
                store_for_error,
                format!("pin file {} has a non-UTF-8 name", escape_path(&file)),
            ));
        };
        let text = read_root_pin_file(&file, store_for_error)?;
        let raw: RawStorePin = toml::from_str(&text).map_err(|e| {
            pin_err(
                store_for_error,
                format!("invalid pin file {}: {}", escape_path(&file), e.message()),
            )
        })?;
        let pin = validate_raw_pin(stem, raw, &file)?;
        insert_unique(out, pin, store_for_error)?;
    }
    Ok(())
}

fn insert_unique(
    out: &mut BTreeMap<String, StorePin>,
    pin: StorePin,
    store_for_error: &str,
) -> Result<(), BackendError> {
    if out.contains_key(&pin.store) {
        return Err(pin_err(
            store_for_error,
            format!("duplicate pin definition for store '{}'", pin.store),
        ));
    }
    out.insert(pin.store.clone(), pin);
    Ok(())
}

fn trust_reason(e: &TrustError) -> String {
    match e {
        TrustError::Unsafe(r) => (*r).to_owned(),
        TrustError::Io(io) => io.to_string(),
    }
}

fn read_root_pin_file(path: &Path, store_for_error: &str) -> Result<String, BackendError> {
    let target = trust::check_root_file(path).map_err(|e| {
        pin_err(
            store_for_error,
            format!(
                "refusing pin file {}: {}",
                escape_path(path),
                trust_reason(&e)
            ),
        )
    })?;
    let f = std::fs::File::open(&target).map_err(|e| {
        pin_err(
            store_for_error,
            format!("cannot open pin file {}: {e}", escape_path(path)),
        )
    })?;
    let meta = f.metadata().map_err(|e| {
        pin_err(
            store_for_error,
            format!("cannot stat pin file {}: {e}", escape_path(path)),
        )
    })?;
    if meta.len() > MAX_PIN_BYTES {
        return Err(pin_err(
            store_for_error,
            format!(
                "pin file {} is larger than {MAX_PIN_BYTES} bytes",
                escape_path(path)
            ),
        ));
    }
    let mut text = String::new();
    f.take(MAX_PIN_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| {
            pin_err(
                store_for_error,
                format!("cannot read pin file {}: {e}", escape_path(path)),
            )
        })?;
    Ok(text)
}

fn validate_raw_pin(name: &str, raw: RawStorePin, source: &Path) -> Result<StorePin, BackendError> {
    let bad = |msg: &str| pin_err(name, format!("pin file {}: {msg}", escape_path(source)));
    let dir = PathBuf::from(&raw.dir);
    if !dir.is_absolute() {
        return Err(bad("dir must be an absolute path"));
    }
    let plugin = PathBuf::from(&raw.plugin);
    if !plugin.is_absolute() {
        return Err(bad("plugin must be an absolute path"));
    }
    if raw.recipients.is_empty() {
        return Err(bad("recipients must not be empty"));
    }
    let mut recipients = Vec::with_capacity(raw.recipients.len());
    for r in raw.recipients {
        let trimmed = r.trim();
        if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
            return Err(bad("recipient must be a single non-empty line"));
        }
        recipients.push(trimmed.to_owned());
    }
    recipients.sort();
    recipients.dedup();

    let verify_key = raw.manifest_verify_key.trim();
    if verify_key.is_empty() || verify_key.contains('\n') || verify_key.contains('\r') {
        return Err(bad("manifest_verify_key must be a single non-empty line"));
    }
    if raw.min_level < Level::Touch {
        return Err(bad("min_level for a gated store must be at least 'touch'"));
    }
    if let Some(d) = &raw.attestation_digest {
        let trimmed = d.trim();
        if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
            return Err(bad("attestation_digest must be a single non-empty line"));
        }
    }
    Ok(StorePin {
        store: name.to_owned(),
        dir,
        recipients,
        plugin,
        min_level: raw.min_level,
        attestation_digest: raw.attestation_digest.map(|d| d.trim().to_owned()),
        manifest_verify_key: verify_key.to_owned(),
    })
}

/// Device and inode pair of `path`, following symlinks (or `None` if `path`
/// cannot be stated).
fn dev_ino(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

impl PinSet {
    /// Enforce the store-selection pin rules of v0.2 plan 6.7.8 for a gated
    /// store (`store_name`, `store_dir`, `plugin_dir`, `configured_level`):
    ///
    /// 1. The store name must have a root-owned pin.
    /// 2. The configured directory's `(st_dev, st_ino)` must match the
    ///    pinned directory's `(st_dev, st_ino)`.
    /// 3. The pinned `plugin` binary must sit inside `plugin_dir` (canonical
    ///    parent match) and pass [`trust::check_executable`].
    /// 4. Returns the effective level `max(configured_level, pin.min_level)`
    ///    together with the matched [`StorePin`].
    pub fn check_gated_store(
        &self,
        store_name: &str,
        store_dir: &Path,
        plugin_dir: &Path,
        configured_level: Option<Level>,
    ) -> Result<(&StorePin, Level), BackendError> {
        let Some(pin) = self.pins.get(store_name) else {
            return Err(pin_err(
                store_name,
                format!(
                    "no root-owned pin for gated store '{store_name}' in {SYSTEM_PIN_FILE} or {SYSTEM_PIN_DIR}/"
                ),
            ));
        };
        let actual_id = dev_ino(store_dir).ok_or_else(|| {
            pin_err(
                store_name,
                format!("cannot stat store directory {}", escape_path(store_dir)),
            )
        })?;
        let pinned_id = dev_ino(&pin.dir).ok_or_else(|| {
            pin_err(
                store_name,
                format!("cannot stat pinned directory {}", escape_path(&pin.dir)),
            )
        })?;
        if actual_id != pinned_id {
            return Err(pin_err(
                store_name,
                format!(
                    "configured directory {} does not match pinned directory {} (different device/inode)",
                    escape_path(store_dir),
                    escape_path(&pin.dir)
                ),
            ));
        }
        let canon_plugin = trust::check_executable(&pin.plugin).map_err(|e| {
            pin_err(
                store_name,
                format!(
                    "pinned plugin {} failed trust check: {}",
                    escape_path(&pin.plugin),
                    trust_reason(&e)
                ),
            )
        })?;
        let canon_plugin_dir = std::fs::canonicalize(plugin_dir).map_err(|e| {
            pin_err(
                store_name,
                format!(
                    "cannot canonicalize plugin_dir {}: {e}",
                    escape_path(plugin_dir)
                ),
            )
        })?;
        let plugin_in_dir = pin
            .plugin
            .parent()
            .is_some_and(|p| std::fs::canonicalize(p).is_ok_and(|cp| cp == canon_plugin_dir))
            || canon_plugin.parent() == Some(canon_plugin_dir.as_path());
        if !plugin_in_dir {
            return Err(pin_err(
                store_name,
                format!(
                    "pinned plugin {} is not inside configured identity.plugin_dir {}",
                    escape_path(&pin.plugin),
                    escape_path(plugin_dir)
                ),
            ));
        }
        let effective = match configured_level {
            Some(c) if c > pin.min_level => c,
            _ => pin.min_level,
        };
        Ok((pin, effective))
    }

    /// Enforce that a non-gated (or differently named) store does not point
    /// at a directory that is pinned under another store name, and does not
    /// reuse a pinned store name without being gated (v0.2 plan 6.7.8).
    pub fn check_unpinned_store(
        &self,
        store_name: &str,
        store_dir: &Path,
    ) -> Result<(), BackendError> {
        if self.pins.contains_key(store_name) {
            return Err(pin_err(
                store_name,
                format!(
                    "store '{store_name}' is pinned as a gated store; user config cannot redefine it without a plugin identity on format = \"yaml-dir\""
                ),
            ));
        }
        let Some(actual_id) = dev_ino(store_dir) else {
            return Ok(());
        };
        for (pinned_name, pin) in &self.pins {
            if dev_ino(&pin.dir) == Some(actual_id) {
                return Err(pin_err(
                    store_name,
                    format!(
                        "directory {} is pinned as gated store '{pinned_name}'; cannot open it under unpinned store name '{store_name}'",
                        escape_path(store_dir)
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Format a `NixOS` `programs.secrit.pins.<store>` snippet for
/// `secrit init --gated` (v0.2 plan 6.7.9).
#[must_use]
pub fn nix_pin_snippet(
    store: &str,
    dir: &Path,
    recipients: &[String],
    plugin: &Path,
    min_level: Level,
    attestation_digest: Option<&str>,
    manifest_verify_key: &str,
) -> String {
    use std::fmt::Write as _;
    let mut out = format!(
        "programs.secrit.pins.\"{store}\" = {{\n  dir = \"{}\";\n  recipients = [\n",
        dir.display()
    );
    for r in recipients {
        let _ = writeln!(out, "    \"{r}\"");
    }
    let _ = writeln!(
        out,
        "  ];\n  plugin = \"{}\";\n  min_level = \"{}\";",
        plugin.display(),
        min_level.as_str()
    );
    if let Some(d) = attestation_digest {
        let _ = writeln!(out, "  attestation_digest = \"{d}\";");
    }
    let _ = writeln!(
        out,
        "  manifest_verify_key = \"{manifest_verify_key}\";\n}};"
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn parse_and_validate_pin_fields() {
        let dir = tempfile::tempdir().unwrap();
        chmod(dir.path(), 0o755);
        let store_dir = dir.path().join("vault");
        let plugin_dir = dir.path().join("plugins");
        std::fs::create_dir(&store_dir).unwrap();
        std::fs::create_dir(&plugin_dir).unwrap();
        let plugin = plugin_dir.join("age-plugin-yubikey");
        std::fs::write(&plugin, "#!/bin/sh\n").unwrap();
        chmod(&plugin, 0o755);

        let raw = RawStorePin {
            dir: store_dir.display().to_string(),
            recipients: vec!["age1b".into(), "age1a".into(), "age1a".into()],
            plugin: plugin.display().to_string(),
            min_level: Level::Touch,
            attestation_digest: Some("sha256:abc".into()),
            manifest_verify_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI".into(),
        };
        let pin = validate_raw_pin("vault", raw, Path::new("/etc/secrit/pins.toml")).unwrap();
        assert_eq!(pin.recipients, vec!["age1a", "age1b"]);
        assert_eq!(pin.min_level, Level::Touch);

        let mut set = PinSet::default();
        set.pins.insert("vault".into(), pin);

        let (_, eff) = set
            .check_gated_store("vault", &store_dir, &plugin_dir, None)
            .unwrap();
        assert_eq!(eff, Level::Touch);

        // User config can raise level, never lower it.
        let (_, eff) = set
            .check_gated_store("vault", &store_dir, &plugin_dir, Some(Level::Open))
            .unwrap();
        assert_eq!(eff, Level::Touch);
        let (_, eff) = set
            .check_gated_store("vault", &store_dir, &plugin_dir, Some(Level::Session))
            .unwrap();
        assert_eq!(eff, Level::Session);

        // Wrong directory inode is refused.
        let other_dir = dir.path().join("other");
        std::fs::create_dir(&other_dir).unwrap();
        assert!(matches!(
            set.check_gated_store("vault", &other_dir, &plugin_dir, None),
            Err(BackendError::PinMismatch { .. })
        ));

        // Aliasing a pinned directory under another store name is refused.
        assert!(matches!(
            set.check_unpinned_store("alias", &store_dir),
            Err(BackendError::PinMismatch { .. })
        ));
        // Redefining a pinned store name as unpinned is refused.
        assert!(matches!(
            set.check_unpinned_store("vault", &other_dir),
            Err(BackendError::PinMismatch { .. })
        ));
        // Unrelated store & dir passes.
        assert!(set.check_unpinned_store("main", &other_dir).is_ok());
    }

    #[test]
    fn min_level_below_touch_is_refused() {
        let raw = RawStorePin {
            dir: "/vault".into(),
            recipients: vec!["age1a".into()],
            plugin: "/bin/age-plugin-yubikey".into(),
            min_level: Level::Open,
            attestation_digest: None,
            manifest_verify_key: "ssh-ed25519 AAAA".into(),
        };
        assert!(matches!(
            validate_raw_pin("vault", raw, Path::new("/etc/secrit/pins.toml")),
            Err(BackendError::PinMismatch { .. })
        ));
    }
}
