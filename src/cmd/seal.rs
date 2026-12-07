//! `secrit seal NAME [--store X] [--recipients FILE] [--out PATH]`
//! (v0.2 plan 6.7.10, slice S8c).
//!
//! Encrypt-only production of a single per-name `yaml-dir` sops file
//! (`{NAME: value}`):
//!
//! - Needs no decryption identity, no `/dev/tty`, no write gate, and no
//!   hardware touch. Works under `no_tty()` and under agent detection
//!   (`CLAUDECODE=1`, etc.).
//! - Reads the UTF-8 text value from stdin into a [`crate::secret::SecretValue`]
//!   (zeroized on drop); binary values are refused with exit 3 because sops binary
//!   files have no key-path name binding.
//! - Takes explicit age recipients ONLY from `--recipients FILE` (trusted
//!   file, one recipient per line with `#` comments, validated strictly:
//!   age recipients only, no fido2-hmac v2, no plain user keys when checked
//!   against a gated store) OR from the root-owned pin of `--store X`
//!   (`src/pin.rs`). Never reads `.sops.yaml` or store metadata.
//! - Writes the ciphertext to stdout when `--out` is omitted, or creates a
//!   new file at `--out PATH` with `O_CREAT | O_EXCL | O_NOFOLLOW` (mode
//!   `0600`), fsyncing the file and its parent directory, and refusing to
//!   overwrite an existing file or follow a symlink (T62, exit 3).

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::backend::atomic;
use crate::backend::sops::{
    bech32_decode, check_yaml_dir_seal_name, fido2_hmac_version, normalize_recipient,
    seal_yaml_entry, user_plain_recipients,
};
use crate::cli::ARGV_VALUE_MESSAGE;
use crate::config::{Config, ConfigError, Env, Identity, ToolSetting, config_path, home};
use crate::display::{escape, escape_path};
use crate::error::Error;
use crate::name::Name;
use crate::pin;
use crate::secret::{InputMode, read_stdin};
use crate::tools;
use crate::trust::{self, TrustError};

const MAX_RECIPIENTS_BYTES: u64 = 64 * 1024;
const FIDO2_HMAC_HRP: &str = "age1fido2-hmac";

/// Arguments to `secrit seal`, after clap.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent flag of the command line"
)]
#[derive(Debug)]
pub struct SealArgs {
    pub name: String,
    pub recipients: Option<PathBuf>,
    pub out: Option<PathBuf>,
    pub multiline: bool,
    pub raw: bool,
    pub binary: bool,
    pub extra: Vec<OsString>,
}

/// Resolved inputs for one `seal` invocation (without reading stdin yet).
struct SealPlan {
    sops: PathBuf,
    plugin_dir: Option<PathBuf>,
    recipients: Vec<String>,
    /// Label used for error messages and YAML parse diagnostics.
    out_label: PathBuf,
}

/// Check argv, parse `NAME`, validate recipients and `--out` before reading
/// stdin, encrypt to `{NAME: value}` via sops, and write stdout or `--out`.
pub fn run(
    config_flag: Option<&Path>,
    store_flag: Option<&str>,
    quiet: bool,
    args: &SealArgs,
) -> Result<(), Error> {
    if !args.extra.is_empty() {
        return Err(Error::Usage(ARGV_VALUE_MESSAGE.into()));
    }
    if args.binary {
        return Err(Error::Refused(
            "binary values are refused by 'secrit seal' (gated stores require per-name YAML for key-path name binding)".into(),
        ));
    }
    let name = Name::parse(&args.name)?;
    check_yaml_dir_seal_name(&name)?;

    let env = |k: &str| std::env::var_os(k);
    let plan = build_plan(config_flag, store_flag, quiet, args, &env)?;

    // Fail fast on an existing `--out` path or symlink before reading stdin
    // or running sops (T62). `write_out_exclusive` still opens with
    // `O_CREAT | O_EXCL | O_NOFOLLOW` so races cannot overwrite either.
    if let Some(out) = &args.out {
        preflight_out(out)?;
    }

    let mode = InputMode {
        multiline: args.multiline || args.raw,
        raw: args.raw,
        binary: false,
    };
    let value = read_stdin(mode)?;
    let ciphertext = seal_yaml_entry(
        plan.sops,
        plan.plugin_dir,
        &name,
        &value,
        &plan.recipients,
        &plan.out_label,
    );
    drop(value);
    let ciphertext = ciphertext?;

    if let Some(out) = &args.out {
        write_out_exclusive(out, &ciphertext)?;
        if !quiet {
            eprintln!("sealed {name} to {}", escape_path(out));
        }
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(&ciphertext)
            .and_then(|()| stdout.flush())
            .map_err(|e| Error::Failed(format!("write ciphertext to stdout: {e}")))?;
    }
    Ok(())
}

/// Resolve `sops`, optional `plugin_dir`, and explicit age recipients without
/// touching any decryption identity or `.sops.yaml`.
fn build_plan(
    config_flag: Option<&Path>,
    store_flag: Option<&str>,
    quiet: bool,
    args: &SealArgs,
    env: &Env,
) -> Result<SealPlan, Error> {
    let config = load_optional_config(config_flag, args.recipients.is_some(), quiet, env)?;
    let sops_setting = config
        .as_ref()
        .map_or(&ToolSetting::Auto, |c| &c.tools.sops);
    let path_env = env("PATH");
    let sops = tools::resolve(tools::SOPS, sops_setting, path_env.as_deref())?.path;

    let out_label = args
        .out
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("{}.yaml", args.name)));

    if let Some(recip_file) = &args.recipients {
        let recipients = read_recipients_file(recip_file, env)?;
        let plugin_dir = optional_plugin_dir(config.as_ref(), store_flag);
        return Ok(SealPlan {
            sops,
            plugin_dir,
            recipients,
            out_label,
        });
    }

    // No `--recipients`: recipients must come from the root-owned pin for the
    // selected store (never from `.sops.yaml` or store metadata).
    let (store_name, plugin_dir) = resolve_pinned_store_name(config.as_ref(), store_flag)?;
    let pin_set = pin::load_all(&store_name)?;
    let Some(pin) = pin_set.pins.get(&store_name) else {
        return Err(Error::Refused(format!(
            "no root-owned pin for store '{}'; pass --recipients FILE or configure a root pin in {}",
            escape(&store_name),
            pin::SYSTEM_PIN_FILE
        )));
    };
    validate_age_recipients(&pin.recipients, Path::new(pin::SYSTEM_PIN_FILE), env)?;
    let plugin_dir = plugin_dir.or_else(|| pin.plugin.parent().map(Path::to_path_buf));
    Ok(SealPlan {
        sops,
        plugin_dir,
        recipients: pin.recipients.clone(),
        out_label,
    })
}

/// Load the user config when present. When `--recipients FILE` is passed and
/// `--config` is not explicitly given, a missing default config is allowed so
/// CI and remote producers need no secrit config file at all.
fn load_optional_config(
    config_flag: Option<&Path>,
    has_recipients_file: bool,
    quiet: bool,
    env: &Env,
) -> Result<Option<Config>, Error> {
    let (path, source) = match config_path(config_flag, env) {
        Ok(p) => p,
        Err(ConfigError::NoHome) if has_recipients_file && config_flag.is_none() => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    if has_recipients_file
        && config_flag.is_none()
        && matches!(
            std::fs::symlink_metadata(&path),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        )
    {
        return Ok(None);
    }
    super::note_config_source(&path, source, quiet);
    let h = match home(env) {
        Ok(h) => h,
        Err(ConfigError::NoHome) if has_recipients_file && config_flag.is_none() => {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    };
    match Config::load(&path, &h) {
        Ok(c) => Ok(Some(c)),
        Err(ConfigError::NotFound(_)) if has_recipients_file && config_flag.is_none() => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn optional_plugin_dir(config: Option<&Config>, store_flag: Option<&str>) -> Option<PathBuf> {
    let cfg = config?;
    let store = cfg.store(store_flag).ok()?;
    let sops = store.sops()?;
    match &sops.keys.identity {
        Some(Identity::Plugin { dir, .. }) => Some(dir.clone()),
        _ => sops.keys.age_plugin_dir.clone(),
    }
}

/// Pick the store name for root-pin lookup and (if configured) verify that
/// its config does not conflict with the pin.
fn resolve_pinned_store_name(
    config: Option<&Config>,
    store_flag: Option<&str>,
) -> Result<(String, Option<PathBuf>), Error> {
    if let Some(cfg) = config {
        let store = cfg.store(store_flag)?;
        let sops = store.require_sops()?;
        let plugin_dir = match &sops.keys.identity {
            Some(Identity::Plugin { dir, .. }) => Some(dir.clone()),
            _ => sops.keys.age_plugin_dir.clone(),
        };
        return Ok((store.name.clone(), plugin_dir));
    }
    if let Some(name) = store_flag {
        return Ok((name.to_owned(), None));
    }
    Err(Error::Refused(
        "pass --recipients FILE or --store NAME (with a root-owned pin)".into(),
    ))
}

/// Read and strictly validate `--recipients FILE`:
/// - Must pass [`trust::check_file`] (not in a group/world-writable dir,
///   owned by this user, root, or the Nix store, regular file).
/// - At most [`MAX_RECIPIENTS_BYTES`].
/// - Non-empty lines after trimming; blank lines and `#` comments ignored.
/// - Every entry must be a valid age recipient (bech32 `age1...` or
///   `age1<plugin>1...`), no fido2-hmac v2, and no plain user key readable by
///   this user (6.7.2 rule 4, 6.7.10).
pub fn read_recipients_file(path: &Path, env: &Env) -> Result<Vec<String>, Error> {
    let target = trust::check_file(path).map_err(|e| match e {
        TrustError::Unsafe(reason) => Error::Refused(format!(
            "refusing recipients file {}: {reason}",
            escape_path(path)
        )),
        TrustError::Io(io_err) => Error::Refused(format!(
            "cannot read recipients file {}: {io_err}",
            escape_path(path)
        )),
    })?;
    let f = std::fs::File::open(&target).map_err(|e| {
        Error::Refused(format!(
            "cannot open recipients file {}: {e}",
            escape_path(path)
        ))
    })?;
    let meta = f.metadata().map_err(|e| {
        Error::Refused(format!(
            "cannot stat recipients file {}: {e}",
            escape_path(path)
        ))
    })?;
    if meta.len() > MAX_RECIPIENTS_BYTES {
        return Err(Error::Refused(format!(
            "recipients file {} is larger than {MAX_RECIPIENTS_BYTES} bytes",
            escape_path(path)
        )));
    }
    let mut text = String::new();
    f.take(MAX_RECIPIENTS_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| {
            Error::Refused(format!(
                "cannot read recipients file {}: {e}",
                escape_path(path)
            ))
        })?;

    let mut raw = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        raw.push(trimmed.to_owned());
    }
    validate_age_recipients(&raw, path, env)?;
    let mut recips = raw;
    recips.sort();
    recips.dedup();
    Ok(recips)
}

/// Validate that `recipients` is non-empty and every entry is a valid age
/// recipient (`age1...` native X25519 or `age1<plugin>1...` plugin recipient),
/// rejecting non-age keys, invalid bech32, fido2-hmac v2 (T70), and plain
/// keys readable by this user (T59, 6.7.2 rule 4).
fn validate_age_recipients(recipients: &[String], source: &Path, env: &Env) -> Result<(), Error> {
    if recipients.is_empty() {
        return Err(Error::Refused(format!(
            "recipients source {} has no recipients",
            escape_path(source)
        )));
    }
    let plain = user_plain_recipients(env, None);
    for r in recipients {
        validate_one_age_recipient(r, source)?;
        let norm = normalize_recipient(r);
        if plain.contains(&norm) {
            return Err(Error::Refused(format!(
                "recipients source {} includes a plain key readable by this user; refusing (gated rule 6.7.2)",
                escape_path(source)
            )));
        }
    }
    Ok(())
}

/// Validate a single age recipient string:
/// - No whitespace or commas (so `--age` argument splitting cannot inject a
///   second recipient).
/// - Valid lowercase BIP-173 bech32 encoding.
/// - HRP is `"age"` (with a 32-byte X25519 public key) OR `"age1<plugin>"`
///   where `<plugin>` is non-empty ASCII lowercase alphanumeric / `-` / `_`.
/// - If HRP is `age1fido2-hmac`, format version must be 1 (v2 is refused, T70).
fn validate_one_age_recipient(recipient: &str, source: &Path) -> Result<(), Error> {
    let bad = |why: &str| {
        Error::Refused(format!(
            "invalid recipient in {}: {why}",
            escape_path(source)
        ))
    };
    if recipient.is_empty()
        || recipient.contains(',')
        || recipient
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(bad(
            "recipient must be a single age public key with no spaces or commas",
        ));
    }
    if recipient.starts_with(FIDO2_HMAC_HRP) {
        return match fido2_hmac_version(recipient) {
            Some(1) => Ok(()),
            Some(v) => Err(bad(&format!(
                "fido2-hmac recipient version {v} has a static key and is refused"
            ))),
            None => Err(bad("fido2-hmac recipient cannot be decoded")),
        };
    }
    let Some((hrp, payload)) = bech32_decode(recipient) else {
        return Err(bad("expected a valid bech32 age recipient (age1...)"));
    };
    if hrp == "age" {
        if payload.len() != 32 {
            return Err(bad("native age1 recipient must decode to 32 bytes"));
        }
        return Ok(());
    }
    if let Some(plugin) = hrp.strip_prefix("age1")
        && !plugin.is_empty()
        && plugin
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && !payload.is_empty()
    {
        return Ok(());
    }
    Err(bad(
        "expected an age recipient (age1... or age1<plugin>1...)",
    ))
}

/// Pre-check `--out PATH` before reading stdin so an existing file or symlink
/// fails immediately with exit 3 (T62).
fn preflight_out(path: &Path) -> Result<(), Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        Some(_) => Path::new("."),
        None => {
            return Err(Error::Refused(format!(
                "output path {} has no parent directory",
                escape_path(path)
            )));
        }
    };
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(Error::Refused(format!(
                "refusing --out {}: path is a symlink",
                escape_path(path)
            )));
        }
        Ok(_) => {
            return Err(Error::Refused(format!(
                "refusing --out {}: file already exists (seal never overwrites)",
                escape_path(path)
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::Refused(format!(
                "cannot check --out {}: {e}",
                escape_path(path)
            )));
        }
    }
    match std::fs::metadata(parent) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(Error::Refused(format!(
            "parent of --out {} is not a directory",
            escape_path(path)
        ))),
        Err(e) => Err(Error::Refused(format!(
            "parent directory of --out {} is missing or unreadable: {e}",
            escape_path(path)
        ))),
    }
}

/// Write `bytes` to a brand-new file at `path` with `O_CREAT | O_EXCL |
/// O_NOFOLLOW` (mode `0600`), fsync the file, and fsync the parent directory
/// (T62). Existing files and symlinks return `Error::Refused` (exit 3).
fn write_out_exclusive(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if let Err(e) = atomic::create_new_noreplace(path, bytes, 0o600) {
        if e.kind() == io::ErrorKind::AlreadyExists
            || e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
        {
            return Err(Error::Refused(format!(
                "refusing --out {}: file already exists or is a symlink (seal never overwrites)",
                escape_path(path)
            )));
        }
        return Err(Error::Failed(format!(
            "write --out {}: {e}",
            escape_path(path)
        )));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    atomic::sync_path(parent).map_err(|e| {
        Error::Failed(format!(
            "fsync parent directory of --out {}: {e}",
            escape_path(path)
        ))
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const SAMPLE_AGE: &str = "age1s5s0qzvfxzn4gayt0hwtg0hhtgxm7wsdycup4a8t5j5ca25mfe4qt4hs7q";
    const FIDO2_V2: &str = "age1fido2-hmac1qqpqqqgzqvzq2ps8pqys5zcvp58q7yq3zgf3g9gkzuvpjxsmrsw3u8cqyqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsqqgzqvzq2ps8pqys5zcvp58q7jnxqhl";
    const FIDO2_V1: &str = "age1fido2-hmac1qqqsqqgzqvzq2ps8pqys5zcvp58q7yq3zgf3g9gkzuvpjxsmrsw3u8cqyqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsqqgzqvzq2ps8pqys5zcvp58q70jqr48";

    fn empty_env(_k: &str) -> Option<OsString> {
        None
    }

    #[test]
    fn validates_age_and_plugin_recipients() {
        let src = Path::new("/etc/recipients.txt");
        assert!(validate_one_age_recipient(SAMPLE_AGE, src).is_ok());
        assert!(validate_one_age_recipient(FIDO2_V1, src).is_ok());

        // fido2-hmac v2 refused.
        assert!(validate_one_age_recipient(FIDO2_V2, src).is_err());
        // SSH keys, PGP fingerprints, comma-injected lists, garbage refused.
        for bad in [
            "",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI",
            "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ",
            &format!("{SAMPLE_AGE},{SAMPLE_AGE}"),
            "age1notvalidbech32",
            "notage1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        ] {
            assert!(
                validate_one_age_recipient(bad, src).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn recipients_file_parses_comments_and_refuses_group_writable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().join("recips.txt");
        std::fs::write(
            &file,
            format!("# comment\n\n  {SAMPLE_AGE}  \n{SAMPLE_AGE}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let got = read_recipients_file(&file, &empty_env).unwrap();
        assert_eq!(got, vec![SAMPLE_AGE.to_owned()]);

        // Group-writable recipients file is refused (exit 3).
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o660)).unwrap();
        let err = read_recipients_file(&file, &empty_env).unwrap_err();
        assert_eq!(err.exit(), crate::error::Exit::Refused);
    }

    #[test]
    fn write_out_exclusive_refuses_existing_and_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("tok.yaml");
        write_out_exclusive(&out, b"first").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"first");
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Second write to same path is refused with exit 3, file unchanged.
        let err = write_out_exclusive(&out, b"second").unwrap_err();
        assert_eq!(err.exit(), crate::error::Exit::Refused);
        assert_eq!(std::fs::read(&out).unwrap(), b"first");

        // Symlink target is refused with exit 3.
        let link = dir.path().join("link.yaml");
        std::os::unix::fs::symlink(dir.path().join("missing.yaml"), &link).unwrap();
        let err = write_out_exclusive(&link, b"third").unwrap_err();
        assert_eq!(err.exit(), crate::error::Exit::Refused);
        assert!(!dir.path().join("missing.yaml").exists());
    }
}
