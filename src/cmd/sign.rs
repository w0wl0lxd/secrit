//! `secrit sign [--store NAME]` (v0.2 plan 6.7.7, slice S8b).
//!
//! Lists every file in a gated `yaml-dir` store that differs from the signed
//! manifest (added, modified, or removed): name, size, SHA-256 prefix, and
//! recipient check status. Escapes control characters, escapes, and
//! bidirectional marks on every printed field.
//!
//! Under agent detection, requires the operator to type the store name on
//! `/dev/tty` (refuses with no `/dev/tty`). On confirmation, re-hashes the
//! directory under the manifest lock, refuses if anything changed since the
//! list was printed, and signs `MANIFEST` -> `MANIFEST.sig` with one touch.

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

use crate::backend::sops::SopsDirBackend;
use crate::config::{Config, config_path, home};
use crate::display::escape;
use crate::error::Error;
use crate::lock;
use crate::manifest::{self, MANIFEST_FILE};
use crate::paths;
use crate::signals;
use crate::tools;

pub fn run(config_flag: Option<&Path>, store_flag: Option<&str>, quiet: bool) -> Result<(), Error> {
    let env = |k: &str| std::env::var_os(k);
    let (cfg_path, source) = config_path(config_flag, &env)?;
    super::note_config_source(&cfg_path, source, quiet);
    let config = Config::load(&cfg_path, &home(&env)?)?;
    let store = config.store(store_flag)?;
    let sops_store = store.require_sops()?;
    if !sops_store.is_gated() {
        return Err(Error::Refused(format!(
            "store '{}' is not a gated store (needs format = \"yaml-dir\" with a plugin identity)",
            escape(&store.name)
        )));
    }
    let path_env = env("PATH");
    let sops = tools::resolve(tools::SOPS, &config.tools.sops, path_env.as_deref())?;
    let ssh_keygen = tools::resolve(
        tools::SSH_KEYGEN,
        &config.tools.ssh_keygen,
        path_env.as_deref(),
    )?;
    let backend = SopsDirBackend::new(sops_store, sops.path, config.lock_timeout, &env)
        .with_store_name(&store.name)
        .with_ssh_keygen(Some(ssh_keygen.path));

    // Check root pin against the opened dir_fd and compute current hashes + diff before prompting.
    let dir_fd = open_store_dir(&backend)?;
    let (pin, _) = backend.load_gated_pin_for(&dir_fd)?;
    let old_manifest = backend.verify_gated_manifest(&dir_fd, &pin).ok();
    let (initial_hashes, stray) = backend.hash_all_yaml_entries(&dir_fd, &pin)?;
    if !stray.is_empty() {
        return Err(Error::Refused(format!(
            "refusing to sign '{}': stray file(s) in store directory: {}",
            escape(&store.name),
            stray.join(", ")
        )));
    }
    let diff = manifest::diff_entries(&initial_hashes, old_manifest.as_ref());
    if !quiet {
        print_diff(&store.name, &diff, old_manifest.is_some())?;
    }

    // Write gate: asks for typed store name under agent detection and refuses
    // with no `/dev/tty` (6.7.7).
    super::write_gate(
        |agent| {
            format!(
                "an agent runs secrit ({agent}). To sign the manifest for store '{}', type the store name: ",
                escape(&store.name)
            )
        },
        &store.name,
    )?;

    // Acquire the manifest lock, re-hash, refuse if anything changed since
    // the list was printed, and sign with one touch.
    let runtime_dir = paths::runtime_dir(&env);
    let runtime = runtime_dir
        .as_path()
        .map_err(crate::backend::BackendError::from)?;
    let st = rustix::fs::fstat(&dir_fd)
        .map_err(|e| Error::Failed(format!("stat {}: {e}", backend.dir().display())))?;
    let lock_path = lock::lock_path(
        runtime,
        st.st_dev,
        st.st_ino,
        &OsString::from(MANIFEST_FILE),
    );
    signals::defer().map_err(|source| Error::SignalSetup { source })?;
    let _critical = signals::Critical::enter();
    let _lock = lock::acquire_in(&runtime_dir, &lock_path, config.lock_timeout)
        .map_err(crate::backend::BackendError::from)?;

    tracing::info!(
        store = %store.name,
        entries = initial_hashes.len(),
        "signing gated store manifest"
    );
    let signed = backend.sign_current_manifest(&dir_fd, &pin, Some(&initial_hashes), None)?;
    if !quiet {
        eprintln!(
            "signed manifest for {} (counter {}, {} entries)",
            escape(&store.name),
            signed.counter,
            signed.entries.len()
        );
    }
    Ok(())
}

fn open_store_dir(backend: &SopsDirBackend) -> Result<std::os::fd::OwnedFd, Error> {
    use rustix::fs::{Mode, OFlags, openat};
    let dir = openat(
        rustix::fs::CWD,
        backend.dir(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        Error::Failed(format!(
            "open store directory {}: {e}",
            backend.dir().display()
        ))
    })?;
    Ok(dir)
}

fn print_diff(
    store: &str,
    diff: &manifest::ManifestDiff,
    had_valid_manifest: bool,
) -> Result<(), Error> {
    let mut err = std::io::stderr().lock();
    let escaped_store = escape(store);
    if !had_valid_manifest {
        writeln!(
            err,
            "manifest for {escaped_store} is missing or unverified; signing all entries:"
        )
        .map_err(|e| Error::Failed(format!("write stderr: {e}")))?;
    } else if diff.is_empty() {
        writeln!(
            err,
            "manifest for {escaped_store}: no file changes; re-signing increments the counter"
        )
        .map_err(|e| Error::Failed(format!("write stderr: {e}")))?;
        return Ok(());
    }
    for e in &diff.added {
        let prefix = e.sha256.get(..16).unwrap_or(&e.sha256);
        writeln!(
            err,
            "  + {} ({} bytes, sha256:{prefix}, recipients ok)",
            escape(&e.name),
            e.size
        )
        .map_err(|e| Error::Failed(format!("write stderr: {e}")))?;
    }
    for e in &diff.changed {
        let prefix = e.sha256.get(..16).unwrap_or(&e.sha256);
        writeln!(
            err,
            "  ~ {} ({} bytes, sha256:{prefix}, recipients ok)",
            escape(&e.name),
            e.size
        )
        .map_err(|e| Error::Failed(format!("write stderr: {e}")))?;
    }
    for name in &diff.removed {
        writeln!(err, "  - {}", escape(name))
            .map_err(|e| Error::Failed(format!("write stderr: {e}")))?;
    }
    Ok(())
}
