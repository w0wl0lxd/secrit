//! `secrit init` (PLAN section 4.6). Sets up what is missing: the age key,
//! the `.sops.yaml` (only with `--write-sops-config`), the store file and the
//! config. It never replaces or edits a file that exists.

use std::ffi::OsString;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde::Serialize;

use super::{interrupted, shell_path};
use crate::backend::atomic;
#[cfg(target_os = "macos")]
use crate::backend::keychain::KeychainBackend;
use crate::backend::pass::PassBackend;
use crate::backend::secret_service::SecretServiceBackend;
use crate::backend::sops::{SopsBackend, SopsDirBackend, SopsFormat};
use crate::child;
use crate::config::{
    BackendConfig, BackendKind, Config, ConfigError, DEFAULT_COLLECTION, Env, PassStore, PassValue,
    Pinentry, SecretServiceStore, SopsStore, StoreConfig, ToolsConfig, Unlock, config_path, home,
};
#[cfg(target_os = "macos")]
use crate::config::{KeychainStore, default_keychain_service};
use crate::display::{escape, escape_path};
use crate::error::{Error, Exit};
use crate::git::{Repo, find_root};
use crate::signals;
use crate::tools;

const DEFAULT_STORE: &str = "main";
/// `age-keygen -y` prints one recipient per identity.
const MAX_RECIPIENTS_BYTES: usize = 64 * 1024;

/// The flags of `secrit init`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent CLI flag"
)]
#[derive(Debug)]
pub struct InitArgs {
    /// `None`: the backend of the store in the config, else sops.
    pub backend: Option<BackendKind>,
    pub pass_dir: Option<PathBuf>,
    pub sops_file: Option<PathBuf>,
    pub sops_dir: Option<PathBuf>,
    /// The store file format; written to the config as `format`.
    pub format: Option<SopsFormat>,
    pub sops_config: Option<PathBuf>,
    pub age_key: Option<PathBuf>,
    pub write_sops_config: bool,
    pub gated: bool,
    pub identity_file: Option<PathBuf>,
    pub plugin_dir: Option<PathBuf>,
    pub host_recipient: Option<String>,
    pub backup_recipient: Option<String>,
    pub manifest_sign_key: Option<PathBuf>,
    pub manifest_verify_key: Option<String>,
    pub dry_run: bool,
}

struct Out {
    quiet: bool,
    dry_run: bool,
}

impl Out {
    fn step(&self, msg: &str) {
        if !self.quiet {
            eprintln!("{}{msg}", if self.dry_run { "would: " } else { "" });
        }
    }

    fn note(&self, msg: &str) {
        if !self.quiet {
            eprintln!("{msg}");
        }
    }
}

pub fn run(
    config_flag: Option<&Path>,
    store_flag: Option<&str>,
    quiet: bool,
    args: &InitArgs,
) -> Result<(), Error> {
    // An earlier step may have made a file, so "nothing was changed" (and
    // the backend's "the original file is untouched") would be false here.
    steps(config_flag, store_flag, quiet, args).map_err(|e| {
        if e.exit() == Exit::Interrupted {
            Error::InitInterrupted
        } else {
            e
        }
    })
}

fn steps(
    config_flag: Option<&Path>,
    store_flag: Option<&str>,
    quiet: bool,
    args: &InitArgs,
) -> Result<(), Error> {
    let env = |k: &str| std::env::var_os(k);
    let out = Out {
        quiet,
        dry_run: args.dry_run,
    };
    let home = home(&env)?;
    let (config_file, source) = config_path(config_flag, &env)?;
    // Before step 1: the config names the tools that init runs.
    super::note_config_source(&config_file, source, quiet);
    let existing = match Config::load(&config_file, &home) {
        Ok(c) => Some(c),
        Err(ConfigError::NotFound(_)) => None,
        Err(e) => return Err(e.into()),
    };
    let name = store_name(store_flag, existing.as_ref());
    let configured = existing.as_ref().and_then(|c| c.stores.get(&name));
    let kind = args
        .backend
        .or(configured.map(StoreConfig::kind))
        .unwrap_or(BackendKind::Sops);
    if let Some(have) = configured
        && have.kind() != kind
    {
        return Err(Error::Usage(format!(
            "the config already names store '{name}' with the {} backend; init never edits the config. Pass --store with a new name, or edit the config first",
            have.kind().name()
        )));
    }
    if let Some(done) = other_backend_steps(
        kind,
        &config_file,
        existing.as_ref(),
        name.clone(),
        args,
        &out,
    ) {
        return done;
    }
    if args.gated {
        return gated_init_steps(&config_file, existing.as_ref(), &name, &env, args, &out);
    }
    let store = store_config(args, store_flag, existing.as_ref())?;
    let sops_store = store.require_sops()?;
    let tools_config = existing
        .as_ref()
        .map_or_else(ToolsConfig::default, |c| c.tools.clone());
    let lock_timeout = existing
        .as_ref()
        .map_or(Duration::from_secs(30), |c| c.lock_timeout);

    // 1. Tools.
    let path_env = env("PATH");
    let sops = tools::resolve(tools::SOPS, &tools_config.sops, path_env.as_deref())?;
    let keygen = tools::resolve(
        tools::AGE_KEYGEN,
        &tools_config.age_keygen,
        path_env.as_deref(),
    )?;

    if sops_store.is_dir() {
        return sops_dir_steps(
            &config_file,
            existing.as_ref(),
            &store,
            sops_store,
            &sops.path,
            &keygen.path,
            lock_timeout,
            &env,
            args,
            &out,
        );
    }

    sops_file_steps(
        &config_file,
        existing.as_ref(),
        &store,
        sops_store,
        &sops.path,
        &keygen.path,
        lock_timeout,
        &env,
        args,
        &out,
    )
}

/// `init` for a single-file sops store (YAML, JSON, dotenv, INI).
#[allow(clippy::too_many_arguments, reason = "one init branch, called once")]
fn sops_file_steps(
    config_file: &Path,
    existing: Option<&Config>,
    store: &StoreConfig,
    sops_store: &SopsStore,
    sops_path: &Path,
    keygen_path: &Path,
    lock_timeout: Duration,
    env: &Env,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    let backend = SopsBackend::new(sops_store, sops_path.to_path_buf(), lock_timeout, env)?;
    // Before any file is made: sops must read the file name in the
    // store's format.
    backend.check_file_name()?;
    let (a, b, c) = backend.checked_version()?;
    out.note(&format!(
        "sops {a}.{b}.{c} at {}; age-keygen at {}",
        escape(&sops_path.to_string_lossy()),
        escape(&keygen_path.to_string_lossy())
    ));

    // The gate lists the store file only when it is absent now.
    let store_planned = !sops_store.file.exists();

    // 2. Age key, and the write gate before the first write.
    let recipients = key_and_gate(
        backend.age_key_file(),
        keygen_path,
        sops_store,
        &store.name,
        config_file,
        existing.is_none(),
        args,
        out,
    )?;

    // 3 and 4. The store file, and the .sops.yaml it needs when it is new.
    if sops_store.file.exists() {
        let facts = backend.inspect()?;
        out.note(&format!(
            "store file {} exists ({} names); unchanged",
            escape_path(&sops_store.file),
            facts.names
        ));
    } else {
        if !store_planned && !args.dry_run {
            // The write gate did not list this file: it was removed after the
            // plan. A new gate decision must cover it.
            return Err(Error::Failed(format!(
                "the store file {} was removed while init ran; run 'secrit init' again",
                escape_path(&sops_store.file)
            )));
        }
        let backend = sops_config(
            backend,
            sops_store,
            env,
            args,
            &recipients,
            lock_timeout,
            out,
        )?;
        interrupted()?;
        new_store_file(&backend, out)?;
    }
    interrupted()?;

    // 5. Config.
    write_config(config_file, existing, store, args, out)?;
    interrupted()?;

    // 6. Next steps.
    next_steps(sops_store, env, out)?;
    interrupted()
}

/// Step 2 of `init`: the age key and its recipients, with the write gate
/// asked once before the first write.
#[allow(clippy::too_many_arguments, reason = "one step of init, called once")]
fn key_and_gate(
    age_key_path: Option<&Path>,
    keygen: &Path,
    sops_store: &SopsStore,
    store_name: &str,
    config_file: &Path,
    config_is_new: bool,
    args: &InitArgs,
    out: &Out,
) -> Result<Vec<String>, Error> {
    let Some(key) = age_key_path.map(Path::to_path_buf) else {
        return Err(Error::Usage(
            "no age key path: pass --age-key, or set HOME or XDG_CONFIG_HOME".into(),
        ));
    };
    // An existing key is only read, so its recipients can go into the
    // question of the write gate, which comes before the first write.
    let key_exists = !matches!(
        std::fs::symlink_metadata(&key),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    );
    let known = if key_exists {
        Some(existing_key(keygen, &key, Some(out))?)
    } else {
        None
    };
    interrupted()?;
    if !args.dry_run {
        let store_exists = if sops_store.is_dir() {
            !matches!(
                std::fs::symlink_metadata(&sops_store.file),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            )
        } else {
            sops_store.file.exists()
        };
        let plan = WritePlan {
            key: (!key_exists).then_some(key.as_path()),
            store_file: (!store_exists).then_some(sops_store.file.as_path()),
            is_dir: sops_store.is_dir(),
            sops_config: args.write_sops_config,
            config: config_is_new.then_some(config_file),
        };
        gate(store_name, &plan, known.as_deref())?;
    }
    let recipients = match known {
        // The gate waited on the operator: the key must still be the one
        // that the question showed.
        Some(shown) => {
            let now = existing_key(keygen, &key, None)?;
            if now != shown {
                return Err(Error::Failed(format!(
                    "the age key {} changed while init waited for the confirmation; run 'secrit init' again",
                    escape_path(&key)
                )));
            }
            now
        }
        None => age_key(keygen, &key, out)?,
    };
    interrupted()?;
    Ok(recipients)
}

/// The files that this run creates, for the write gate question.
struct WritePlan<'a> {
    key: Option<&'a Path>,
    store_file: Option<&'a Path>,
    /// True for `binary` and `yaml-dir` directory stores.
    is_dir: bool,
    /// `--write-sops-config`: a `.sops.yaml` when none covers the store.
    sops_config: bool,
    config: Option<&'a Path>,
}

impl WritePlan<'_> {
    fn creates(&self) -> Vec<String> {
        let mut c = Vec::new();
        if let Some(k) = self.key {
            c.push(format!("the age key {}", escape_path(k)));
        }
        if let Some(f) = self.store_file {
            let what = if self.is_dir {
                "the store directory"
            } else {
                "the store file"
            };
            c.push(format!("{what} {}", escape_path(f)));
        }
        if self.sops_config && (self.is_dir || self.store_file.is_some()) {
            let target = if self.is_dir {
                "the store directory"
            } else {
                "the store file"
            };
            c.push(format!("a .sops.yaml when none covers {target}"));
        }
        if let Some(p) = self.config {
            c.push(format!("the config {}", escape_path(p)));
        }
        c
    }
}

/// The steps of a backend other than sops; `None` for a sops store.
fn other_backend_steps(
    kind: BackendKind,
    config_file: &Path,
    existing: Option<&Config>,
    name: String,
    args: &InitArgs,
    out: &Out,
) -> Option<Result<(), Error>> {
    if kind == BackendKind::Pass {
        return Some(pass_steps(config_file, existing, name, args, out));
    }
    if args.pass_dir.is_some() {
        return Some(Err(Error::Usage(
            "--pass-dir needs --backend pass, or a pass store in the config".into(),
        )));
    }
    if kind == BackendKind::SecretService {
        return Some(secret_service_steps(config_file, existing, name, args, out));
    }
    if kind == BackendKind::Keychain {
        return Some(keychain_steps(config_file, existing, name, args, out));
    }
    None
}

/// The write gate of `init` (PLAN-v0.2 4.1): once, before the first write,
/// and only when the run writes a file. The question lists the files and
/// the recipients, because `.sops.yaml` decides the recipients of a new
/// store file (4.2, step 3). The answer is the store name.
fn gate(store: &str, plan: &WritePlan<'_>, recipients: Option<&[String]>) -> Result<(), Error> {
    let creates = plan.creates();
    if creates.is_empty() {
        return Ok(());
    }
    let mut keys = match recipients {
        Some(r) => format!("the age key has the recipients {}", r.join(", ")),
        None => "a new age key becomes the recipient".to_owned(),
    };
    if plan.store_file.is_some() {
        keys.push_str(
            "; the creation rule in .sops.yaml decides the recipients of the new store file",
        );
    }
    super::write_gate(
        |agent| {
            format!(
                "an agent runs secrit ({agent}). init will create {}. Recipients: {keys}. To set up store '{}', type the store name: ",
                creates.join(", "),
                escape(store)
            )
        },
        store,
    )
    .map(|_| ())
}

/// The name of the store that this run sets up.
fn store_name(store_flag: Option<&str>, existing: Option<&Config>) -> String {
    store_flag
        .or(existing.and_then(|c| c.default_store.as_deref()))
        .unwrap_or(DEFAULT_STORE)
        .to_owned()
}

/// Refuse before resolving external tools when the write gate would refuse
/// anyway (no controlling terminal).
fn refuse_if_no_tty_gate() -> Result<(), Error> {
    if crate::testhook::gate_open() {
        return Ok(());
    }
    let tty_opens = crate::agent::tty_opens();
    if matches!(
        crate::agent::write_gate(crate::agent::detect_tty(tty_opens), tty_opens),
        crate::agent::WriteGate::Refuse
    ) {
        return Err(Error::Refused(crate::agent::NO_TTY_REFUSAL.into()));
    }
    Ok(())
}

fn resolve_pass_store(
    existing: Option<&Config>,
    name: &str,
    args: &InitArgs,
) -> Result<PassStore, Error> {
    let configured_pass = match existing
        .and_then(|c| c.stores.get(name))
        .map(|s| &s.backend)
    {
        Some(BackendConfig::Pass(p)) => Some(p),
        Some(other) => {
            return Err(Error::Usage(format!(
                "the config names store '{name}' with the {} backend; pass --store with a new name",
                other.kind().name()
            )));
        }
        None => None,
    };
    let absolute = |p: &Path| {
        std::path::absolute(p).map_err(|e| Error::Usage(format!("{}: {e}", p.display())))
    };
    match (&args.pass_dir, configured_pass) {
        (Some(d), Some(have)) => {
            let dir = absolute(d)?;
            if dir != have.dir {
                return Err(Error::Usage(format!(
                    "the config already names store '{name}', and --pass-dir differs (the config has dir = {}); init never edits the config. Drop the flag, pass --store with a new name, or edit the config first",
                    escape(&have.dir.to_string_lossy())
                )));
            }
            Ok(have.clone())
        }
        (None, Some(have)) => Ok(have.clone()),
        (Some(d), None) => Ok(PassStore {
            dir: absolute(d)?,
            prefix: None,
            gnupg_home: None,
            value: PassValue::default(),
            pinentry: Pinentry::default(),
        }),
        (None, None) => Err(Error::Usage(format!(
            "no config names store '{name}'; pass --pass-dir PATH"
        ))),
    }
}

/// `init` for a pass store (v0.2 plan 6.4). secrit does not create a
/// password store: `pass init` or `gopass init` does, with its git setup.
/// init checks the directory, the `.gpg-id` and that each recipient key is
/// in the keyring, then writes or prints the config section.
fn pass_steps(
    config_file: &Path,
    existing: Option<&Config>,
    name: String,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    if args.sops_file.is_some()
        || args.sops_dir.is_some()
        || args.sops_config.is_some()
        || args.age_key.is_some()
        || args.write_sops_config
        || args.gated
    {
        return Err(Error::Usage(
            "--sops-file, --sops-dir, --sops-config, --age-key, --write-sops-config and --gated are for a sops store, not a pass store".into(),
        ));
    }
    let env = |k: &str| std::env::var_os(k);
    let store = resolve_pass_store(existing, &name, args)?;
    let tools_config = existing.map_or_else(ToolsConfig::default, |c| c.tools.clone());
    let lock_timeout = existing.map_or(Duration::from_secs(30), |c| c.lock_timeout);
    // When creating a new config, refuse an ungated agent with no terminal
    // before resolving gpg. Under a terminal, keep the interactive gate
    // prompt after the read-only checks.
    if !args.dry_run && existing.is_none() {
        refuse_if_no_tty_gate()?;
    }
    let path_env = env("PATH");
    let gpg = tools::resolve(tools::GPG, &tools_config.gpg, path_env.as_deref())?;
    let backend = PassBackend::new(&store, gpg.path.clone(), lock_timeout, &env)?;
    let (a, b, c) = backend.gpg_version()?;
    out.note(&format!(
        "gpg {a}.{b}.{c} at {}",
        escape(&gpg.path.to_string_lossy())
    ));
    let (gpg_id, recipients) = backend.check_setup()?;
    out.note(&format!(
        "store directory {} exists; unchanged",
        escape_path(&store.dir)
    ));
    out.note(&format!(
        "{}: recipients: {}",
        escape_path(&gpg_id),
        recipients
            .iter()
            .map(|(line, fpr)| format!("{} ({fpr})", escape(line)))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    interrupted()?;
    // The only write step is a new config file, and the write gate comes
    // before it (PLAN-v0.2 4.1, Q21). The password store gets no write.
    if !args.dry_run && existing.is_none() {
        super::write_gate(
            |agent| {
                format!(
                    "an agent runs secrit ({agent}). init will create the config {}. To set up store '{}', type the store name: ",
                    escape_path(config_file),
                    escape(&name)
                )
            },
            &name,
        )?;
        interrupted()?;
    }
    let config = StoreConfig {
        name,
        wire_hint: false,
        backend: BackendConfig::Pass(store),
    };
    write_config(config_file, existing, &config, args, out)?;
    interrupted()?;
    out.note("next: 'secrit store NAME'. secrit never commits: it prints the git commands after each write");
    interrupted()
}

/// `init --backend secret-service` (v0.2 plan 6.3): check that the daemon
/// answers and that the collection exists and is unlocked, then write the
/// config. It creates nothing in the daemon.
fn secret_service_steps(
    config_file: &Path,
    existing: Option<&Config>,
    name: String,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    let sops_flags: Vec<&str> = [
        (args.sops_file.is_some(), "--sops-file"),
        (args.sops_dir.is_some(), "--sops-dir"),
        (args.sops_config.is_some(), "--sops-config"),
        (args.age_key.is_some(), "--age-key"),
        (args.write_sops_config, "--write-sops-config"),
        (args.format.is_some(), "--format"),
        (args.gated, "--gated"),
    ]
    .into_iter()
    .filter_map(|(set, flag)| set.then_some(flag))
    .collect();
    if !sops_flags.is_empty() {
        return Err(Error::Usage(format!(
            "{} apply only to a sops store",
            sops_flags.join(", ")
        )));
    }
    let env = |k: &str| std::env::var_os(k);
    let configured = existing.and_then(|c| c.stores.get(&name));
    let ss = match configured.map(|s| &s.backend) {
        Some(BackendConfig::SecretService(ss)) => ss.clone(),
        _ => SecretServiceStore {
            collection: DEFAULT_COLLECTION.to_owned(),
            unlock: Unlock::Refuse,
        },
    };
    let lock_timeout = existing.map_or(Duration::from_secs(30), |c| c.lock_timeout);
    let backend = SecretServiceBackend::new(&name, &ss, lock_timeout, &env);
    // A dry run changes nothing, so it never asks the daemon to unlock.
    let items = backend.check(!args.dry_run)?;
    out.note(&format!(
        "{} is reachable and unlocked ({items} secrit items)",
        crate::backend::Backend::location(&backend)
    ));
    interrupted()?;
    // The only write step is a new config file, and the write gate comes
    // before it (PLAN-v0.2 4.1, Q21). The daemon gets no write.
    if !args.dry_run && existing.is_none() {
        super::write_gate(
            |agent| {
                format!(
                    "an agent runs secrit ({agent}). init will create the config {}. To set up store '{}', type the store name: ",
                    escape_path(config_file),
                    escape(&name)
                )
            },
            &name,
        )?;
        interrupted()?;
    }
    let store = StoreConfig {
        wire_hint: false,
        name,
        backend: BackendConfig::SecretService(ss),
    };
    write_config(config_file, existing, &store, args, out)?;
    interrupted()?;
    out.note("next: 'secrit store NAME'; 'secret-tool lookup secrit-name NAME' reads it too");
    Ok(())
}

struct GatedInitInput {
    stub_path: PathBuf,
    plugin_name: String,
    dir: PathBuf,
    plugin_dir: PathBuf,
    recipients: Vec<String>,
    sign_key: Option<PathBuf>,
    verify_key: String,
}

fn validate_gated_init_args(
    name: &str,
    env: &Env,
    args: &InitArgs,
    out: &Out,
) -> Result<GatedInitInput, Error> {
    if args.format.is_some_and(|f| f != SopsFormat::YamlDir) {
        return Err(Error::Usage(
            "--gated requires format = \"yaml-dir\" (omit --format or pass --format yaml-dir)"
                .into(),
        ));
    }
    if args.sops_file.is_some() {
        return Err(Error::Usage(
            "--gated uses a yaml-dir store; pass --sops-dir PATH, not --sops-file".into(),
        ));
    }
    if !args.dry_run {
        refuse_if_no_tty_gate()?;
    }
    let Some(raw_stub) = &args.identity_file else {
        out.note(
            "generate a YubiKey PIV slot first (secrit never hands /dev/tty to a child):\n  age-plugin-yubikey --generate --touch-policy always --pin-policy never -o ~/.config/secrit/yubikey.identity",
        );
        return Err(Error::Failed(
            "missing --identity-file STUB; generate the token stub first and re-run with --identity-file"
                .into(),
        ));
    };
    let absolute = |p: &Path| {
        std::path::absolute(p).map_err(|e| Error::Usage(format!("{}: {e}", p.display())))
    };
    let stub_path = absolute(raw_stub)?;
    let dir = match &args.sops_dir {
        Some(d) => absolute(d)?,
        None => {
            return Err(Error::Usage(
                "--gated requires --sops-dir PATH for the yaml-dir store directory".into(),
            ));
        }
    };
    let plugin_dir = match &args.plugin_dir {
        Some(d) => absolute(d)?,
        None => {
            return Err(Error::Usage(
                "--gated requires --plugin-dir PATH (directory holding age-plugin-* executables)"
                    .into(),
            ));
        }
    };
    let host_r = require_recipient(
        args.host_recipient.as_deref(),
        "--gated requires --host-recipient R (a root-only host key for sops-nix at boot)",
    )?;
    let backup_r = require_recipient(
        args.backup_recipient.as_deref(),
        "--gated requires --backup-recipient R (6.7.2 rule 8: a backup recipient is required; there is no --no-backup)",
    )?;
    let stub_text = std::fs::read_to_string(&stub_path).map_err(|e| {
        Error::Failed(format!(
            "read identity stub {}: {e}",
            escape_path(&stub_path)
        ))
    })?;
    let stub = crate::backend::sops::parse_stub(&stub_text)
        .map_err(|r| Error::Refused(format!("refusing stub {}: {r}", escape_path(&stub_path))))?;
    let token_r = stub.recipient.as_deref().ok_or_else(|| {
        Error::Refused(format!(
            "identity stub {} has no '# Recipient:' comment line",
            escape_path(&stub_path)
        ))
    })?;
    let recipients =
        checked_gated_recipients(env, args.age_key.as_deref(), [token_r, host_r, backup_r])?;
    let _ = crate::pin::load_all(name)?;
    let sign_key = args
        .manifest_sign_key
        .as_deref()
        .map(absolute)
        .transpose()?;
    let verify_key =
        resolve_init_verify_key(args.manifest_verify_key.as_deref(), sign_key.as_deref());
    Ok(GatedInitInput {
        stub_path,
        plugin_name: stub.plugin,
        dir,
        plugin_dir,
        recipients,
        sign_key,
        verify_key,
    })
}

fn require_recipient<'a>(raw: Option<&'a str>, msg: &str) -> Result<&'a str, Error> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Usage(msg.into()))
}

fn checked_gated_recipients(
    env: &Env,
    extra_age_key: Option<&Path>,
    raw: [&str; 3],
) -> Result<Vec<String>, Error> {
    let plain = crate::backend::sops::user_plain_recipients(env, extra_age_key);
    let mut recipients: Vec<String> = raw.into_iter().map(str::to_owned).collect();
    for r in &recipients {
        if plain.contains(&crate::backend::sops::normalize_recipient(r)) {
            return Err(Error::Refused(
                "refusing plain user key as recipient of a gated store (6.7.2 rule 4): remove the default age key or SSH key from recipients"
                    .into(),
            ));
        }
    }
    recipients.sort();
    recipients.dedup();
    Ok(recipients)
}

/// `secrit init --gated` (v0.2 plan 6.7.9): set up a gated `yaml-dir` store.
fn gated_init_steps(
    config_file: &Path,
    existing: Option<&Config>,
    name: &str,
    env: &Env,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    let input = validate_gated_init_args(name, env, args, out)?;

    if !args.dry_run {
        super::write_gate(
            |agent| {
                format!(
                    "an agent runs secrit ({agent}). init --gated will set up {} with recipients {}. To set up store '{}', type the store name: ",
                    escape_path(&input.dir),
                    input.recipients.join(", "),
                    escape(name)
                )
            },
            name,
        )?;
    }

    if input.dir.exists() {
        out.note(&format!(
            "store directory {} exists; unchanged",
            escape_path(&input.dir)
        ));
    } else {
        out.step(&format!(
            "create the gated store directory {} (mode 0700)",
            escape_path(&input.dir)
        ));
        if !args.dry_run {
            make_dir(&input.dir)?;
        }
    }

    if let Some(sk) = &input.sign_key {
        sign_initial_empty_manifest(&input.dir, name, sk, existing, env, args, out)?;
    }

    let store = StoreConfig {
        name: name.to_owned(),
        wire_hint: false,
        backend: BackendConfig::Sops(SopsStore {
            file: input.dir.clone(),
            format: Some(SopsFormat::YamlDir),
            sops_config: None,
            age_key_file: None,
            keys: crate::config::SopsKeys {
                identity: Some(crate::config::Identity::Plugin {
                    stub: input.stub_path,
                    dir: input.plugin_dir.clone(),
                    level: Some(crate::config::Level::Touch),
                    touch_timeout_secs: crate::config::DEFAULT_TOUCH_TIMEOUT_SECS,
                    manifest_sign_key: input.sign_key,
                }),
                ..crate::config::SopsKeys::default()
            },
        }),
    };
    write_config(config_file, existing, &store, args, out)?;

    let plugin_bin = input
        .plugin_dir
        .join(format!("age-plugin-{}", input.plugin_name));
    let pin_snippet = crate::pin::nix_pin_snippet(
        name,
        &input.dir,
        &input.recipients,
        &plugin_bin,
        crate::config::Level::Touch,
        None,
        &input.verify_key,
    );
    out.note("add this root-owned pin to your NixOS configuration (or /etc/secrit/pins.toml):");
    print!("{pin_snippet}");
    out.note(
        "card hardening (6.7.9): ensure your YubiKey management key is not PIN-protected ('ykman piv access change-management-key' without --protect) and your PUK differs from your PIN ('ykman piv access change-puk')",
    );
    out.note(
        "note: this build defaults to level = \"touch\" (PIN never, touch always); level = \"session\" (PC/SC) waits for owner hardware lab tests LT1-LT8",
    );
    Ok(())
}

fn resolve_init_verify_key(explicit: Option<&str>, sign_key: Option<&Path>) -> String {
    if let Some(k) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return k.to_owned();
    }
    if let Some(sk) = sign_key {
        let mut pub_os = sk.as_os_str().to_owned();
        pub_os.push(".pub");
        let pub_path = PathBuf::from(pub_os);
        if let Ok(text) = std::fs::read_to_string(&pub_path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "sk-ssh-ed25519@openssh.com AAAA... # replace with your manifest signing public key".into()
}

fn sign_initial_empty_manifest(
    dir: &Path,
    store_name: &str,
    sign_key: &Path,
    existing: Option<&Config>,
    env: &Env,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    if dir.join(crate::manifest::MANIFEST_FILE).exists() {
        out.note("MANIFEST already exists; unchanged");
        return Ok(());
    }
    out.step(&format!(
        "sign initial empty manifest in {}",
        escape_path(dir)
    ));
    if args.dry_run {
        return Ok(());
    }
    let tools_cfg = existing.map_or_else(ToolsConfig::default, |c| c.tools.clone());
    let ssh_keygen = tools::resolve(
        tools::SSH_KEYGEN,
        &tools_cfg.ssh_keygen,
        env("PATH").as_deref(),
    )?;
    let empty = crate::manifest::Manifest {
        store: store_name.to_owned(),
        counter: 1,
        entries: std::collections::BTreeMap::new(),
    };
    let bytes = crate::manifest::serialize(&empty);
    let sig = crate::manifest::sign_manifest_bytes(
        &bytes,
        sign_key,
        &ssh_keygen.path,
        Duration::from_secs(crate::config::DEFAULT_TOUCH_TIMEOUT_SECS),
        store_name,
    )?;
    let dir_fd = rustix::fs::openat(
        rustix::fs::CWD,
        dir,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| Error::Failed(format!("open {}: {e}", dir.display())))?;
    crate::manifest::write_manifest_and_sig(&dir_fd, dir, &bytes, &sig)?;
    Ok(())
}

/// `init` for a per-name directory sops store (`format = "binary"` or
/// `format = "yaml-dir"`, v0.2 plan 6.1.4, 6.1.6). Creates the store
/// directory (mode 0700), ensures a `.sops.yaml` rule exists for binary
/// stores (or prints the `path_regex: <dir>/[^/]+\.bin$` rule), and writes
/// the config.
#[allow(clippy::too_many_arguments, reason = "one init branch, called once")]
fn sops_dir_steps(
    config_file: &Path,
    existing: Option<&Config>,
    store: &StoreConfig,
    sops_store: &SopsStore,
    sops_path: &Path,
    keygen_path: &Path,
    lock_timeout: Duration,
    env: &Env,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    let backend = SopsDirBackend::new(sops_store, sops_path.to_path_buf(), lock_timeout, env);
    let (a, b, c) = backend.checked_version()?;
    out.note(&format!(
        "sops {a}.{b}.{c} at {}; age-keygen at {}",
        escape(&sops_path.to_string_lossy()),
        escape(&keygen_path.to_string_lossy())
    ));

    let dir = backend.dir();
    let dir_existed = match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => true,
        Ok(_) => {
            return Err(Error::Refused(format!(
                "the store directory {} is a symlink or not a directory",
                escape_path(dir)
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(Error::Failed(format!("stat {}: {e}", dir.display()))),
    };

    let recipients = key_and_gate(
        backend.age_key_file(),
        keygen_path,
        sops_store,
        &store.name,
        config_file,
        existing.is_none(),
        args,
        out,
    )?;

    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {
            out.note(&format!(
                "store directory {} exists; unchanged",
                escape_path(dir)
            ));
        }
        Ok(_) => {
            return Err(Error::Refused(format!(
                "the store directory {} is a symlink or not a directory",
                escape_path(dir)
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if dir_existed && !args.dry_run {
                return Err(Error::Failed(format!(
                    "the store directory {} was removed while init ran; run 'secrit init' again",
                    escape_path(dir)
                )));
            }
            out.step(&format!(
                "create the store directory {} (mode 0700)",
                escape_path(dir)
            ));
            if !args.dry_run {
                make_dir(dir)?;
            }
        }
        Err(e) => return Err(Error::Failed(format!("stat {}: {e}", dir.display()))),
    }
    interrupted()?;

    // Binary stores need a `.sops.yaml` creation rule (`<dir>/[^/]+\.bin$`).
    // `yaml-dir` stores encrypt with explicit `--age` recipients, so a
    // `.sops.yaml` is optional unless `--write-sops-config` is requested.
    let fmt = sops_store.resolved_format();
    if fmt == SopsFormat::Binary || args.write_sops_config {
        sops_dir_config(&backend, sops_store, args, &recipients, out)?;
        interrupted()?;
    }

    write_config(config_file, existing, store, args, out)?;
    interrupted()?;

    next_steps(sops_store, env, out)?;
    interrupted()
}

/// Ensure `.sops.yaml` covers a binary or yaml-dir store directory, or
/// print the `path_regex: <dir>/[^/]+\.<ext>$` rule snippet.
fn sops_dir_config(
    backend: &SopsDirBackend,
    store: &SopsStore,
    args: &InitArgs,
    recipients: &[String],
    out: &Out,
) -> Result<(), Error> {
    let ext = store.resolved_format().temp_ext();
    if let Some(p) = backend.sops_config().map(Path::to_path_buf)
        && p.exists()
    {
        backend.check_sops_config()?;
        if backend.rule_matches()? {
            out.note(&format!(
                "{} has a creation rule for the store directory",
                escape(&p.to_string_lossy())
            ));
            return Ok(());
        }
        let dir = p.parent().unwrap_or(Path::new("/"));
        print_snippet(&dir_rule_snippet(dir, backend.dir(), ext, recipients));
        return Err(Error::Failed(format!(
            "{} has no creation rule for {}/*.{ext}; add the rule above (secrit never edits an existing .sops.yaml)",
            p.display(),
            backend.dir().display()
        )));
    }
    let target = backend.sops_config().map_or_else(
        || {
            let parent = backend.dir().parent().unwrap_or(Path::new("/"));
            find_root(parent)
                .unwrap_or_else(|| parent.to_path_buf())
                .join(".sops.yaml")
        },
        Path::to_path_buf,
    );
    let base_dir = target.parent().unwrap_or(Path::new("/"));
    let snippet = dir_rule_snippet(base_dir, backend.dir(), ext, recipients);
    if !args.write_sops_config {
        print_snippet(&snippet);
        return Err(Error::Failed(format!(
            "no .sops.yaml covers {}/*.{ext}; save the rule above as {}, or rerun with --write-sops-config",
            backend.dir().display(),
            target.display()
        )));
    }
    out.step(&format!(
        "create {} with one creation rule",
        escape(&target.to_string_lossy())
    ));
    if args.dry_run {
        return Ok(());
    }
    if !base_dir.exists() {
        make_dir(base_dir)?;
    }
    create_new(&target, snippet.as_bytes(), 0o644)
}

/// A `.sops.yaml` rule matching `<store_dir>/[^/]+\.<ext>$`, relative to
/// `base_dir` (v0.2 plan 6.1.4).
fn dir_rule_snippet(base_dir: &Path, store_dir: &Path, ext: &str, recipients: &[String]) -> String {
    let rel = store_dir.strip_prefix(base_dir).unwrap_or(store_dir);
    let escaped_ext = regex_escape(ext);
    let regex = if rel.as_os_str().is_empty() {
        format!("(^|/)[^/]+\\.{escaped_ext}$")
    } else {
        format!(
            "(^|/){}/[^/]+\\.{escaped_ext}$",
            regex_escape(&rel.to_string_lossy())
        )
    };
    let age = if recipients.is_empty() {
        "age1... # the recipient of your age key".to_owned()
    } else {
        recipients.join(",")
    };
    format!(
        "creation_rules:\n  - path_regex: '{}'\n    age: {age}\n",
        regex.replace('\'', "''")
    )
}

/// `init --backend keychain` (v0.2 plan 6.5, S18): check that the macOS
/// Keychain opens and responds, then write the config. Creates no items.
#[cfg(target_os = "macos")]
fn keychain_steps(
    config_file: &Path,
    existing: Option<&Config>,
    name: String,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    let sops_flags: Vec<&str> = [
        (args.sops_file.is_some(), "--sops-file"),
        (args.sops_dir.is_some(), "--sops-dir"),
        (args.sops_config.is_some(), "--sops-config"),
        (args.age_key.is_some(), "--age-key"),
        (args.write_sops_config, "--write-sops-config"),
        (args.format.is_some(), "--format"),
        (args.gated, "--gated"),
    ]
    .into_iter()
    .filter_map(|(set, flag)| set.then_some(flag))
    .collect();
    if !sops_flags.is_empty() {
        return Err(Error::Usage(format!(
            "{} apply only to a sops store",
            sops_flags.join(", ")
        )));
    }
    let env = |k: &str| std::env::var_os(k);
    let configured = existing.and_then(|c| c.stores.get(&name));
    let kc = match configured.map(|s| &s.backend) {
        Some(BackendConfig::Keychain(kc)) => kc.clone(),
        _ => KeychainStore {
            service: default_keychain_service(&name),
            keychain: None,
        },
    };
    let lock_timeout = existing.map_or(Duration::from_secs(30), |c| c.lock_timeout);
    let backend = KeychainBackend::new(&kc, lock_timeout, &env);
    let items = backend.check()?;
    out.note(&format!(
        "{} is reachable ({items} secrit items)",
        crate::backend::Backend::location(&backend)
    ));
    interrupted()?;
    if !args.dry_run && existing.is_none() {
        super::write_gate(
            |agent| {
                format!(
                    "an agent runs secrit ({agent}). init will create the config {}. To set up store '{}', type the store name: ",
                    escape_path(config_file),
                    escape(&name)
                )
            },
            &name,
        )?;
        interrupted()?;
    }
    let store = StoreConfig {
        wire_hint: false,
        name,
        backend: BackendConfig::Keychain(kc),
    };
    write_config(config_file, existing, &store, args, out)?;
    interrupted()?;
    out.note("next: 'secrit store NAME'");
    Ok(())
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::needless_pass_by_value, reason = "matches macOS signature")]
fn keychain_steps(
    _config_file: &Path,
    _existing: Option<&Config>,
    _name: String,
    _args: &InitArgs,
    _out: &Out,
) -> Result<(), Error> {
    Err(ConfigError::UnsupportedBackend {
        backend: BackendKind::Keychain.name(),
        platform: "macOS",
    }
    .into())
}

/// The store that this run sets up: the flags, else the config.
fn store_config(
    args: &InitArgs,
    store_flag: Option<&str>,
    existing: Option<&Config>,
) -> Result<StoreConfig, Error> {
    let name = store_name(store_flag, existing);
    let configured = existing.and_then(|c| c.stores.get(&name));
    // sops is the only backend that init sets up.
    let configured_sops = configured.map(StoreConfig::require_sops).transpose()?;
    let absolute = |p: &Path| {
        std::path::absolute(p).map_err(|e| Error::Usage(format!("{}: {e}", p.display())))
    };
    let format = args
        .format
        .or_else(|| configured_sops.and_then(|s| s.format));
    let is_dir = format.is_some_and(SopsFormat::is_dir);
    let file = if is_dir {
        if args.sops_file.is_some() {
            return Err(Error::Usage(
                "--sops-file does not apply to binary or yaml-dir stores; pass --sops-dir PATH"
                    .into(),
            ));
        }
        match (&args.sops_dir, configured_sops) {
            (Some(d), _) => absolute(d)?,
            (None, Some(s)) if s.is_dir() => s.file.clone(),
            (None, _) => {
                return Err(Error::Usage(format!(
                    "no config names directory store '{name}'; pass --sops-dir PATH"
                )));
            }
        }
    } else {
        if args.sops_dir.is_some() {
            return Err(Error::Usage(
                "--sops-dir requires --format binary or --format yaml-dir".into(),
            ));
        }
        match (&args.sops_file, configured_sops) {
            (Some(f), _) => absolute(f)?,
            (None, Some(s)) => s.file.clone(),
            (None, None) => {
                return Err(Error::Usage(format!(
                    "no config names store '{name}'; pass --sops-file PATH"
                )));
            }
        }
    };
    let sops = SopsStore {
        file,
        format,
        sops_config: match &args.sops_config {
            Some(p) => Some(absolute(p)?),
            None => configured_sops.and_then(|s| s.sops_config.clone()),
        },
        age_key_file: match &args.age_key {
            Some(p) => Some(absolute(p)?),
            None => configured_sops.and_then(|s| s.age_key_file.clone()),
        },
        keys: configured_sops.map(|s| s.keys.clone()).unwrap_or_default(),
    };
    if let Some(have) = configured_sops {
        refuse_a_differing_flag(have, &sops, &name)?;
    }
    Ok(StoreConfig {
        wire_hint: configured.is_some_and(|s| s.wire_hint),
        name,
        backend: BackendConfig::Sops(sops),
    })
}

/// init never edits the config, so a flag that names another file than the
/// configured store would set up files that the config does not use.
fn refuse_a_differing_flag(have: &SopsStore, store: &SopsStore, name: &str) -> Result<(), Error> {
    let shown = |p: Option<&Path>| {
        p.map_or_else(
            || "(not set)".to_owned(),
            |p| escape(&p.to_string_lossy()).into_owned(),
        )
    };
    let mut differ = Vec::new();
    if have.file != store.file {
        let (flag, key) = if have.is_dir() {
            ("--sops-dir", "dir")
        } else {
            ("--sops-file", "file")
        };
        differ.push(format!(
            "{flag} (the config has {key} = {})",
            shown(Some(&have.file))
        ));
    }
    // A flag that names the format the config already resolves to is not
    // a difference.
    if have.format != store.format && Some(have.resolved_format()) != store.format {
        differ.push(format!(
            "--format (the config has format = {})",
            have.format.map_or("(not set)", SopsFormat::name)
        ));
    }
    if have.sops_config != store.sops_config {
        differ.push(format!(
            "--sops-config (the config has sops_config = {})",
            shown(have.sops_config.as_deref())
        ));
    }
    if have.age_key_file != store.age_key_file {
        differ.push(format!(
            "--age-key (the config has age_key_file = {})",
            shown(have.age_key_file.as_deref())
        ));
    }
    if differ.is_empty() {
        return Ok(());
    }
    Err(Error::Usage(format!(
        "the config already names store '{}', and {} differs; init never edits the config. Drop the flag, pass --store with a new name, or edit the config first",
        name,
        differ.join(" and ")
    )))
}

fn new_store_file(backend: &SopsBackend, out: &Out) -> Result<(), Error> {
    let dir = backend.dir();
    if !dir.exists() {
        out.step(&format!(
            "create the directory {} (mode 0700)",
            escape(&dir.to_string_lossy())
        ));
        if !out.dry_run {
            make_dir(dir)?;
        }
    }
    out.step(&format!(
        "create the store file {} with no entries",
        escape(&backend.file().to_string_lossy())
    ));
    if !out.dry_run {
        backend.create_file()?;
    }
    Ok(())
}

/// `mkdir -p -m 700`. Directories that exist keep their mode.
fn make_dir(dir: &Path) -> Result<(), Error> {
    let _critical = signals::Critical::enter();
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| Error::Failed(format!("create {}: {e}", dir.display())))
}

fn keygen_command(keygen: &Path) -> Command {
    let mut cmd = Command::new(keygen);
    cmd.env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    cmd
}

fn run_keygen(cmd: Command, cap: usize, what: &str) -> Result<child::ChildOutput, Error> {
    let out = child::run(cmd, None, cap, child::timeout()).map_err(|e| match e {
        child::ChildError::Interrupted => Error::Interrupted,
        e => Error::Failed(format!("age-keygen {what}: {e}")),
    })?;
    if out.status.success() {
        Ok(out)
    } else {
        // age-keygen errors name the file, never key material.
        Err(Error::Failed(format!(
            "age-keygen {what} failed ({}): {}",
            out.status,
            escape(String::from_utf8_lossy(&out.stderr).trim())
        )))
    }
}

/// The checks on an existing age key file: a regular file of mine, mode 0600,
/// not empty.
fn check_key_file(key: &Path, shown: &str, m: &std::fs::Metadata) -> Result<(), Error> {
    if !m.is_file() {
        return Err(Error::Refused(format!(
            "the age key {shown} is a symlink or not a regular file"
        )));
    }
    if m.uid() != rustix::process::getuid().as_raw() || m.mode() & 0o077 != 0 {
        return Err(Error::Refused(format!(
            "the age key {shown} must be yours with mode 0600; run 'chmod 600 {}'",
            shell_path(key)
        )));
    }
    if m.len() == 0 {
        return Err(Error::Refused(format!(
            "the age key {shown} is empty, so it holds no key; remove it ('rm {}') and run 'secrit init' again",
            shell_path(key)
        )));
    }
    Ok(())
}

/// The recipients of an age key that must already exist. It never creates
/// the key, so it is safe before the write gate: a key that vanished is an
/// error, not a new key made with no confirmation.
fn existing_key(keygen: &Path, key: &Path, out: Option<&Out>) -> Result<Vec<String>, Error> {
    let shown = escape(&key.to_string_lossy()).into_owned();
    match std::fs::symlink_metadata(key) {
        Ok(m) => {
            check_key_file(key, &shown, &m)?;
            if let Some(out) = out {
                out.note(&format!("age key {shown} exists; unchanged"));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Failed(format!(
                "the age key {shown} was removed while init ran; run 'secrit init' again"
            )));
        }
        Err(e) => return Err(Error::Failed(format!("{shown}: {e}"))),
    }
    recipients_of(keygen, key, &shown, out)
}

/// Use the key at `key`, or create it. Returns its public recipients.
fn age_key(keygen: &Path, key: &Path, out: &Out) -> Result<Vec<String>, Error> {
    let shown = escape(&key.to_string_lossy()).into_owned();
    match std::fs::symlink_metadata(key) {
        Ok(m) => {
            check_key_file(key, &shown, &m)?;
            out.note(&format!("age key {shown} exists; unchanged"));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            out.step(&format!("create the age key {shown} (mode 0600)"));
            if out.dry_run {
                return Ok(Vec::new());
            }
            if let Some(dir) = key.parent()
                && !dir.exists()
            {
                make_dir(dir)?;
            }
            new_key(keygen, key)?;
            eprintln!(
                "secrit: warning: back up {shown} now. Without it, nobody can decrypt the secrets."
            );
        }
        Err(e) => return Err(Error::Failed(format!("{shown}: {e}"))),
    }
    recipients_of(keygen, key, &shown, Some(out))
}

fn recipients_of(
    keygen: &Path,
    key: &Path,
    shown: &str,
    out: Option<&Out>,
) -> Result<Vec<String>, Error> {
    let mut cmd = keygen_command(keygen);
    cmd.arg("-y").arg(key);
    let found = run_keygen(cmd, MAX_RECIPIENTS_BYTES, "-y")?;
    let recipients: Vec<String> = String::from_utf8_lossy(&found.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("age1") && l.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_owned)
        .collect();
    if recipients.is_empty() {
        return Err(Error::Failed(format!(
            "age-keygen -y found no age recipient in {shown}"
        )));
    }
    if let Some(out) = out {
        out.note(&format!("age recipient: {}", recipients.join(", ")));
    }
    Ok(recipients)
}

/// A directory that this run made next to the new key, removed with what is
/// left in it when it drops.
struct KeyTemp(PathBuf);

impl KeyTemp {
    /// `mkdir` with mode 0700 under a random name. `mkdir` fails on a name
    /// that exists, so the directory and all it holds are this run's.
    fn create(dir: &Path, base: &std::ffi::OsStr) -> Result<Self, Error> {
        for _ in 0..8 {
            let mut rnd = [0u8; 8];
            getrandom::fill(&mut rnd)
                .map_err(|_| Error::Failed("no randomness for a temp name".into()))?;
            let mut name = OsString::from(".");
            name.push(base);
            name.push(format!(".secrit-{}.tmp", crate::lock::hex(&rnd)));
            let path = dir.join(name);
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => {
                    return Err(Error::Failed(format!("create {}: {e}", path.display())));
                }
            }
        }
        Err(Error::Failed(format!(
            "could not find a free temp name in {}",
            dir.display()
        )))
    }
}

impl Drop for KeyTemp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `age-keygen -o` into a temp directory next to `key`, then a rename with
/// `RENAME_NOREPLACE`. age-keygen creates its output file before it writes
/// the key, so a run stopped in between must not leave that empty file at
/// `key`, where the next init would take it for the key.
fn new_key(keygen: &Path, key: &Path) -> Result<(), Error> {
    let shown = escape(&key.to_string_lossy()).into_owned();
    let (Some(dir), Some(base)) = (key.parent(), key.file_name()) else {
        return Err(Error::Usage(format!(
            "the age key path {shown} names no file"
        )));
    };
    // A signal must not end secrit while the temp directory holds the key.
    let _critical = signals::Critical::enter();
    let temp = KeyTemp::create(dir, base)?;
    let made = temp.0.join(base);
    let mut cmd = keygen_command(keygen);
    cmd.arg("-o").arg(&made);
    run_keygen(cmd, 0, "-o")?;
    let fail = |step: &str, e: &dyn std::fmt::Display| {
        Error::Failed(format!("{step} the new age key {shown}: {e}"))
    };
    atomic::sync_path(&made).map_err(|e| fail("fsync", &e))?;
    interrupted()?;
    atomic::rename_noreplace(rustix::fs::CWD, &made, rustix::fs::CWD, key).map_err(
        |e| match e {
            rustix::io::Errno::EXIST => Error::Refused(format!(
                "the age key {shown} appeared while init created it; nothing was replaced"
            )),
            e => fail("rename", &e),
        },
    )?;
    atomic::sync_path(dir).map_err(|e| fail("fsync the directory of", &e))
}

/// The `.sops.yaml` that covers a new store file. Returns the backend to
/// create the file with.
fn sops_config(
    backend: SopsBackend,
    store: &SopsStore,
    env: &Env,
    args: &InitArgs,
    recipients: &[String],
    lock_timeout: Duration,
    out: &Out,
) -> Result<SopsBackend, Error> {
    if let Some(p) = backend.sops_config().map(Path::to_path_buf)
        && p.exists()
    {
        backend.check_sops_config()?;
        if backend.rule_matches()? {
            out.note(&format!(
                "{} has a creation rule for the store file",
                escape(&p.to_string_lossy())
            ));
            return Ok(backend);
        }
        let dir = p.parent().unwrap_or(Path::new("/"));
        print_snippet(&rule_snippet(dir, &store.file, recipients));
        return Err(Error::Failed(format!(
            "{} has no creation rule for {}; add the rule above (secrit never edits an existing .sops.yaml)",
            p.display(),
            store.file.display()
        )));
    }
    let target = backend.sops_config().map_or_else(
        || {
            let dir = store.file.parent().unwrap_or(Path::new("/"));
            find_root(dir)
                .unwrap_or_else(|| dir.to_path_buf())
                .join(".sops.yaml")
        },
        Path::to_path_buf,
    );
    let dir = target.parent().unwrap_or(Path::new("/"));
    let snippet = rule_snippet(dir, &store.file, recipients);
    if !args.write_sops_config {
        print_snippet(&snippet);
        return Err(Error::Failed(format!(
            "no .sops.yaml covers {}; save the rule above as {}, or rerun with --write-sops-config",
            store.file.display(),
            target.display()
        )));
    }
    out.step(&format!(
        "create {} with one creation rule",
        escape(&target.to_string_lossy())
    ));
    if args.dry_run {
        return Ok(backend);
    }
    if !dir.exists() {
        make_dir(dir)?;
    }
    create_new(&target, snippet.as_bytes(), 0o644)?;
    let mut with_config = store.clone();
    with_config.sops_config = Some(target);
    Ok(SopsBackend::new(
        &with_config,
        backend.sops().to_path_buf(),
        lock_timeout,
        env,
    )?)
}

fn print_snippet(snippet: &str) {
    print!("{snippet}");
}

/// A `.sops.yaml` with one rule for `file`, matched relative to `dir`.
fn rule_snippet(dir: &Path, file: &Path, recipients: &[String]) -> String {
    let rel = file.strip_prefix(dir).unwrap_or(file);
    let regex = format!("(^|/){}$", regex_escape(&rel.to_string_lossy()));
    let age = if recipients.is_empty() {
        "age1... # the recipient of your age key".to_owned()
    } else {
        recipients.join(",")
    };
    format!(
        "creation_rules:\n  - path_regex: '{}'\n    age: {age}\n",
        regex.replace('\'', "''")
    )
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        if "\\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Create `path` with `O_EXCL` and `O_NOFOLLOW`, write `bytes` and fsync.
fn create_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Error> {
    atomic::create_new_noreplace(path, bytes, mode)
        .map_err(|e| Error::Failed(format!("create {}: {e}", path.display())))
}

#[derive(Serialize)]
struct NewConfig<'a> {
    default_store: &'a str,
    stores: std::collections::BTreeMap<&'a str, NewStore<'a>>,
}

#[derive(Serialize)]
struct NewStore<'a> {
    backend: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    format: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sops_config: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    age_key_file: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dir: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    collection: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keychain: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<NewIdentity<'a>>,
}

#[derive(Serialize)]
struct NewIdentity<'a> {
    kind: &'static str,
    stub: &'a Path,
    plugin_dir: &'a Path,
    #[serde(skip_serializing_if = "Option::is_none")]
    level: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_sign_key: Option<&'a Path>,
}

fn write_config(
    path: &Path,
    existing: Option<&Config>,
    store: &StoreConfig,
    args: &InitArgs,
    out: &Out,
) -> Result<(), Error> {
    let shown = escape(&path.to_string_lossy()).into_owned();
    if let Some(config) = existing {
        if config.stores.contains_key(&store.name) {
            // store_config refused every flag that differs from this store.
            out.note(&format!("config {shown} exists; unchanged"));
        } else {
            out.note(&format!(
                "config {shown} has no store '{}'; unchanged. Add it by hand:",
                store.name
            ));
            print!("{}", store_section(store, args)?);
        }
        return Ok(());
    }
    out.step(&format!("write the config {shown} (mode 0600)"));
    if args.dry_run {
        return Ok(());
    }
    let text = config_text(store, args)?;
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        make_dir(dir)?;
    }
    create_new(path, text.as_bytes(), 0o600)
}

/// Only the store's table, for an existing config: a top-level key appended
/// after its last table would land inside that table.
#[derive(Serialize)]
struct NewSection<'a> {
    stores: std::collections::BTreeMap<&'a str, NewStore<'a>>,
}

fn new_stores<'a>(
    store: &'a StoreConfig,
    args: &InitArgs,
) -> std::collections::BTreeMap<&'a str, NewStore<'a>> {
    let new = match &store.backend {
        BackendConfig::Sops(sops) if sops.is_dir() => {
            let identity = match &sops.keys.identity {
                Some(crate::config::Identity::Plugin {
                    stub,
                    dir,
                    level,
                    manifest_sign_key,
                    ..
                }) => Some(NewIdentity {
                    kind: "plugin",
                    stub,
                    plugin_dir: dir,
                    level: level.map(crate::config::Level::as_str),
                    manifest_sign_key: manifest_sign_key.as_deref(),
                }),
                _ => None,
            };
            NewStore {
                backend: "sops",
                file: None,
                format: sops.format.map(SopsFormat::name),
                sops_config: args.sops_config.as_ref().and(sops.sops_config.as_deref()),
                age_key_file: args.age_key.as_ref().and(sops.age_key_file.as_deref()),
                dir: Some(&sops.file),
                collection: None,
                service: None,
                keychain: None,
                identity,
            }
        }
        BackendConfig::Sops(sops) => NewStore {
            backend: "sops",
            file: Some(&sops.file),
            format: args.format.map(SopsFormat::name),
            sops_config: args.sops_config.as_ref().and(sops.sops_config.as_deref()),
            age_key_file: args.age_key.as_ref().and(sops.age_key_file.as_deref()),
            dir: None,
            collection: None,
            service: None,
            keychain: None,
            identity: None,
        },
        BackendConfig::Pass(pass) => NewStore {
            backend: "pass",
            file: None,
            format: None,
            sops_config: None,
            age_key_file: None,
            dir: Some(&pass.dir),
            collection: None,
            service: None,
            keychain: None,
            identity: None,
        },
        BackendConfig::SecretService(ss) => NewStore {
            backend: "secret-service",
            file: None,
            format: None,
            sops_config: None,
            age_key_file: None,
            dir: None,
            collection: Some(&ss.collection),
            service: None,
            keychain: None,
            identity: None,
        },
        #[cfg(target_os = "macos")]
        BackendConfig::Keychain(kc) => NewStore {
            backend: "keychain",
            file: None,
            format: None,
            sops_config: None,
            age_key_file: None,
            dir: None,
            collection: None,
            service: Some(&kc.service),
            keychain: kc.keychain.as_deref(),
            identity: None,
        },
    };
    let mut stores = std::collections::BTreeMap::new();
    stores.insert(store.name.as_str(), new);
    stores
}

fn to_toml(value: &impl Serialize) -> Result<String, Error> {
    toml::to_string(value).map_err(|e| Error::Failed(format!("could not write the config: {e}")))
}

fn config_text(store: &StoreConfig, args: &InitArgs) -> Result<String, Error> {
    to_toml(&NewConfig {
        default_store: &store.name,
        stores: new_stores(store, args),
    })
}

fn store_section(store: &StoreConfig, args: &InitArgs) -> Result<String, Error> {
    to_toml(&NewSection {
        stores: new_stores(store, args),
    })
}

fn next_steps(
    store: &SopsStore,
    env: &dyn Fn(&str) -> Option<OsString>,
    out: &Out,
) -> Result<(), Error> {
    let file = &store.file;
    let repo_dir = store.store_dir();
    if let Some(repo) = Repo::open(repo_dir, env).ok().flatten() {
        if let Some(hint) = super::ignore_hint(&repo, store)? {
            out.note(&format!("next: ignore temp copies: {hint}"));
        }
        if !store.is_dir() {
            let tracked = if file.exists() {
                repo.is_tracked(file)
            } else {
                Ok(true)
            };
            super::git_interrupted(&tracked)?;
            if tracked.is_ok_and(|t| !t) {
                out.note(&format!(
                    "next: {}",
                    super::doctor::git_add_hint(&repo, file)
                ));
                out.note(&format!("next: {}", super::spell_hint(&repo, file)));
            }
        }
    }
    out.note(
        "next: with home-manager, set programs.secrit.settings to the config (README, section 'Install')",
    );
    // sops-nix gives out a dotenv or an INI file only whole, so `wire`
    // refuses it.
    out.note(match store.resolved_format() {
        SopsFormat::Yaml | SopsFormat::Json | SopsFormat::YamlDir => {
            "next: 'secrit store NAME', then 'secrit wire NAME' for the sops-nix stanza"
        }
        SopsFormat::Binary => {
            "next: 'secrit store --binary NAME < FILE', then 'secrit wire NAME' for the sops-nix stanza"
        }
        SopsFormat::Dotenv => {
            "next: 'secrit store NAME'; a program reads the store with: sops exec-env FILE 'COMMAND'"
        }
        SopsFormat::Ini => {
            "next: 'secrit store SECTION/KEY'; a program reads the store with: sops decrypt FILE"
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_matches_the_relative_path() {
        let s = rule_snippet(
            Path::new("/etc/nixos"),
            Path::new("/etc/nixos/secrets/secrit.yaml"),
            &["age1abc".into()],
        );
        assert_eq!(
            s,
            "creation_rules:\n  - path_regex: '(^|/)secrets/secrit\\.yaml$'\n    age: age1abc\n"
        );
        let s = rule_snippet(Path::new("/x"), Path::new("/x/it's.yaml"), &[]);
        assert!(s.contains("path_regex: '(^|/)it''s\\.yaml$'"), "{s}");
        assert!(s.contains("age: age1..."), "{s}");
    }

    #[test]
    fn dir_rule_snippet_handles_same_base_and_subdir() {
        let same = dir_rule_snippet(
            Path::new("/s/bin"),
            Path::new("/s/bin"),
            "bin",
            &["age1abc".into()],
        );
        assert_eq!(
            same,
            "creation_rules:\n  - path_regex: '(^|/)[^/]+\\.bin$'\n    age: age1abc\n"
        );
        let sub = dir_rule_snippet(
            Path::new("/s"),
            Path::new("/s/bin"),
            "bin",
            &["age1abc".into()],
        );
        assert_eq!(
            sub,
            "creation_rules:\n  - path_regex: '(^|/)bin/[^/]+\\.bin$'\n    age: age1abc\n"
        );
    }

    #[test]
    fn write_plan_lists_sops_config_for_existing_dir_store() {
        let plan = WritePlan {
            key: None,
            store_file: None,
            is_dir: true,
            sops_config: true,
            config: None,
        };
        assert_eq!(
            plan.creates(),
            vec!["a .sops.yaml when none covers the store directory".to_owned()]
        );
    }

    /// `--format` differs from the config only when it names another
    /// format than the one that the config resolves to.
    #[test]
    fn a_differing_format_flag_is_refused() {
        let store = |file: &str, format| SopsStore {
            file: file.into(),
            format,
            sops_config: None,
            age_key_file: None,
            keys: crate::config::SopsKeys::default(),
        };
        let (json, yaml) = (Some(SopsFormat::Json), Some(SopsFormat::Yaml));
        for (have, flag) in [
            (store("/s.json", None), json),
            (store("/s.sops", json), json),
            (store("/s.yaml", None), yaml),
            (store("/s.json", None), None),
        ] {
            let with_flag = SopsStore {
                format: flag.or(have.format),
                ..have.clone()
            };
            assert!(refuse_a_differing_flag(&have, &with_flag, "m").is_ok());
        }
        for (have, flag, said) in [
            (store("/s.yaml", None), json, "format = (not set)"),
            (store("/s.json", None), yaml, "format = (not set)"),
            (store("/s.sops", json), yaml, "format = json"),
        ] {
            let with_flag = SopsStore {
                format: flag,
                ..have.clone()
            };
            let e = refuse_a_differing_flag(&have, &with_flag, "m").unwrap_err();
            assert!(
                e.to_string()
                    .contains(&format!("--format (the config has {said})")),
                "{e}"
            );
        }
    }
}
