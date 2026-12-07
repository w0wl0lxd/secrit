//! `secrit wire NAME` (PLAN 4.8, v0.2 plan 5.7). Prints consumer wiring for a
//! secret and any follow-up commands. It changes nothing and runs nothing (N7).

mod compose;
mod dotenv;
mod env;
mod hm;
mod k8s;
mod nix;
mod systemd;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::backend::sops::SopsFormat;
use crate::backend::{BackendError, WireSource};
use crate::cli::WireFormat;
use crate::cmd::{Ctx, doctor, git_interrupted, ignore_hint, shell_path, shell_word, spell_hint};
use crate::display::{escape, escape_path};
use crate::error::Error;
use crate::git::{Repo, find_root};
use crate::name::Name;

/// Options for `secrit wire`.
#[derive(Debug, Clone, Copy)]
pub struct WireArgs<'a> {
    pub owner: Option<&'a str>,
    pub format: WireFormat,
    pub user: bool,
}

/// Where sops-nix reads the secret: the store file, its format, and the
/// key path when it is not the plain name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stanza<'a> {
    pub(crate) file: &'a Path,
    pub(crate) format: SopsFormat,
    pub(crate) key: Option<&'a Name>,
}

/// The formats that work on any backend (do not need `WireSource::SopsFile`).
const ANY_BACKEND_FORMATS: &str = "systemd-creds, compose, k8s, dotenv";

/// Which `secrit` prefix a printed command needs so it targets the same
/// config and store as this invocation.
pub(crate) fn secrit_invocation(ctx: &Ctx) -> String {
    let mut cmd = String::from("secrit");
    if let Some(path) = ctx.config_flag.as_deref() {
        cmd.push_str(" --config ");
        cmd.push_str(&shell_path(path));
    }
    cmd.push_str(" --store ");
    cmd.push_str(&shell_word(&ctx.store.name));
    cmd
}

pub fn run(ctx: &Ctx, name: &Name, args: WireArgs<'_>) -> Result<(), Error> {
    let lookup = |k: &str| std::env::var_os(k);
    let rendered = render(ctx, name, args, &lookup)?;

    std::io::stdout()
        .lock()
        .write_all(rendered.stdout.as_bytes())
        .map_err(|e| Error::Failed(format!("could not write to stdout: {e}")))?;

    check_present(ctx, name)?;

    if let Some(hint) = rendered.after_hint {
        ctx.status(&hint);
    }
    if let Some(file) = rendered.sops_next_steps {
        next_steps(ctx, &file, &lookup, rendered.rebuild_hint)?;
    }
    Ok(())
}

struct Rendered {
    stdout: String,
    sops_next_steps: Option<PathBuf>,
    rebuild_hint: bool,
    after_hint: Option<String>,
}

impl Rendered {
    fn plain(stdout: String) -> Self {
        Self {
            stdout,
            sops_next_steps: None,
            rebuild_hint: false,
            after_hint: None,
        }
    }
}

fn render(
    ctx: &Ctx,
    name: &Name,
    args: WireArgs<'_>,
    lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Rendered, Error> {
    if args.user && args.format != WireFormat::SystemdCreds {
        return Err(Error::Usage(
            "--user applies only to --format systemd-creds".into(),
        ));
    }
    match args.format {
        WireFormat::Nix | WireFormat::Hm | WireFormat::Systemd => {
            render_sops_stanza(ctx, name, args, lookup)
        }
        WireFormat::Env => {
            let _ = require_sops_file(ctx, name, args.format)?;
            check_var_collisions(ctx, name)?;
            Ok(Rendered::plain(env::render(name)))
        }
        WireFormat::SystemdCreds => {
            check_cred_collisions(ctx, name)?;
            Ok(Rendered::plain(systemd::render_creds(ctx, name, args.user)))
        }
        WireFormat::Compose => {
            check_var_collisions(ctx, name)?;
            Ok(Rendered::plain(compose::render(ctx, name)))
        }
        WireFormat::K8s => {
            check_var_collisions(ctx, name)?;
            Ok(Rendered::plain(k8s::render(ctx, name)))
        }
        WireFormat::Dotenv => {
            if is_dotenv_source(ctx, name) {
                Ok(Rendered::plain(dotenv::render(ctx, name)))
            } else {
                check_var_collisions(ctx, name)?;
                Ok(Rendered::plain(dotenv::render(ctx, name)))
            }
        }
    }
}

fn render_sops_stanza(
    ctx: &Ctx,
    name: &Name,
    args: WireArgs<'_>,
    lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Rendered, Error> {
    let (file, format, key) = require_sops_file(ctx, name, args.format)?;
    let flake = flake_root(ctx, &file);
    let stanza = Stanza {
        file: &file,
        format,
        key: key.as_ref(),
    };
    match args.format {
        WireFormat::Nix => {
            let owner = owner_name(args.owner, lookup)?;
            Ok(Rendered {
                stdout: nix::render(name, &stanza, flake.as_deref(), &owner),
                sops_next_steps: Some(file),
                rebuild_hint: true,
                after_hint: None,
            })
        }
        WireFormat::Hm => Ok(Rendered {
            stdout: hm::render(name, &stanza, flake.as_deref()),
            sops_next_steps: Some(file),
            rebuild_hint: false,
            after_hint: Some(hm::unit_hint().to_owned()),
        }),
        WireFormat::Systemd => {
            let owner = owner_name(args.owner, lookup)?;
            check_cred_collisions(ctx, name)?;
            Ok(Rendered {
                stdout: systemd::render(name, &stanza, flake.as_deref(), &owner),
                sops_next_steps: Some(file),
                rebuild_hint: true,
                after_hint: None,
            })
        }
        _ => unreachable!("handled in render"),
    }
}

fn is_dotenv_source(ctx: &Ctx, name: &Name) -> bool {
    matches!(
        ctx.backend.wire_source(name),
        Some(WireSource::WholeSopsFile {
            format: SopsFormat::Dotenv,
            ..
        })
    )
}

fn check_present(ctx: &Ctx, name: &Name) -> Result<(), Error> {
    match ctx.backend.exists(name) {
        Ok(true) => Ok(()),
        Ok(false) => {
            warn(
                ctx,
                &format!("{name} is not in the store yet; run 'secrit store {name}'"),
            );
            Ok(())
        }
        Err(BackendError::NoStoreFile(p) | BackendError::NoStoreDir(p)) => {
            warn(
                ctx,
                &format!("{} does not exist yet; run 'secrit init'", escape_path(&p)),
            );
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// The store file that sops-nix reads, its format, and the key path of a
/// nested name (v0.2 plan 5.7).
fn require_sops_file(
    ctx: &Ctx,
    name: &Name,
    wire_format: WireFormat,
) -> Result<(PathBuf, SopsFormat, Option<Name>), Error> {
    match ctx.backend.wire_source(name) {
        Some(WireSource::SopsFile { file, format, key }) => Ok((file, format, key)),
        Some(WireSource::WholeSopsFile { file, format }) => {
            let quoted = shell_path(&file);
            // The S6b lab did not confirm `sops exec-env` on an INI file,
            // so the message for that format names `sops decrypt`.
            let read = match format {
                SopsFormat::Ini => format!("sops decrypt {quoted}"),
                SopsFormat::Yaml
                | SopsFormat::Json
                | SopsFormat::Dotenv
                | SopsFormat::Binary
                | SopsFormat::YamlDir => {
                    format!("sops exec-env {quoted} 'COMMAND'")
                }
            };
            Err(Error::Refused(format!(
                "sops-nix gives a {} file to a consumer only as one whole file, so --format {} cannot put '{name}' alone at /run/secrets/{name}. A program can read the store with: {read}; formats that work on any store: {ANY_BACKEND_FORMATS}",
                format.name(),
                wire_format.as_str(),
            )))
        }
        None => {
            let cmd = secrit_invocation(ctx);
            Err(Error::Refused(format!(
                "store {} uses the {} backend, and wire --format {} needs a sops store: sops-nix cannot read {}. Formats that work on this store: {ANY_BACKEND_FORMATS}. A program can also read the value with '{cmd} get --stdout {}'",
                escape(&ctx.store.name),
                ctx.store.backend.kind().name(),
                wire_format.as_str(),
                ctx.backend.location(),
                shell_word(name.as_str()),
            )))
        }
    }
}

fn warn(ctx: &Ctx, msg: &str) {
    ctx.status(&format!("secrit: warning: {msg}"));
}

fn next_steps(
    ctx: &Ctx,
    file: &Path,
    lookup: &dyn Fn(&str) -> Option<OsString>,
    rebuild_hint: bool,
) -> Result<(), Error> {
    let store = ctx.store.require_sops()?;
    if let Some(repo) = file
        .parent()
        .and_then(|d| Repo::open(d, lookup).ok().flatten())
    {
        if let Some(hint) = ignore_hint(&repo, store)? {
            ctx.status(&format!("then run: {hint}"));
        }
        let tracked = if file.exists() {
            repo.is_tracked(file)
        } else {
            Ok(true)
        };
        git_interrupted(&tracked)?;
        if tracked.is_ok_and(|t| !t) {
            ctx.status(&format!("then run: {}", doctor::git_add_hint(&repo, file)));
            ctx.status(&format!("then: {}", spell_hint(&repo, file)));
        }
    }
    if rebuild_hint && let Some(nix_cfg) = &ctx.nix {
        ctx.status(&format!(
            "then run: sudo nixos-rebuild switch --flake {}",
            shell_word(&format!(
                "{}#{}",
                nix_cfg.flake.to_string_lossy(),
                nix_cfg.host
            ))
        ));
    }
    Ok(())
}

/// `--owner`, else `$USER`, else `$LOGNAME`. The value goes into Nix text, so
/// it must be a plain user name.
pub(crate) fn owner_name(
    flag: Option<&str>,
    lookup: &dyn Fn(&str) -> Option<OsString>,
) -> Result<String, Error> {
    let found = flag.map(str::to_owned).or_else(|| {
        ["USER", "LOGNAME"].into_iter().find_map(|k| {
            lookup(k)
                .and_then(|v| v.into_string().ok())
                .filter(|v| !v.is_empty())
        })
    });
    let Some(owner) = found else {
        return Err(Error::Usage(
            "neither USER nor LOGNAME is set; pass --owner".into(),
        ));
    };
    let ok = owner.len() <= 32
        && owner
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && owner
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if ok {
        Ok(owner)
    } else {
        Err(Error::Usage(
            "the owner must be a user name: a-z, 0-9, '_' and '-', at most 32 bytes".into(),
        ))
    }
}

/// The flake that holds `file`: `[nix] flake` when the file is inside it,
/// else the nearest git repository with a `flake.nix`.
fn flake_root(ctx: &Ctx, file: &Path) -> Option<PathBuf> {
    if let Some(nix_cfg) = &ctx.nix
        && file.starts_with(&nix_cfg.flake)
    {
        return Some(nix_cfg.flake.clone());
    }
    find_root(file.parent()?).filter(|r| r.join("flake.nix").is_file())
}

/// Map a secret name to an upper-case shell variable name (v0.2 plan 5.7):
/// every character other than ASCII alphanumeric becomes `_`, and a leading
/// digit gets a leading `_`.
#[must_use]
pub(crate) fn env_var_name(name: &str) -> String {
    let mut var: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if var.starts_with(|c: char| c.is_ascii_digit()) {
        var.insert(0, '_');
    }
    var
}

/// Map a secret name to a systemd credential ID (v0.2 plan 5.7): `/` cannot
/// appear in a credential ID, so segments are joined with `_`.
#[must_use]
pub(crate) fn cred_id(name: &str) -> String {
    name.replace('/', "_")
}

/// Check every name in the store (plus the wired name) for shell variable
/// collisions (v0.2 plan 5.7). Exits 3 and names both colliding names.
fn check_var_collisions(ctx: &Ctx, wired: &Name) -> Result<(), Error> {
    let names = store_names(ctx)?;
    find_collision(&names, wired.as_str(), env_var_name, "environment variable")
}

/// Check every name in the store (plus the wired name) for systemd
/// credential ID collisions (v0.2 plan 5.7). Exits 3 and names both.
fn check_cred_collisions(ctx: &Ctx, wired: &Name) -> Result<(), Error> {
    let names = store_names(ctx)?;
    find_collision(&names, wired.as_str(), cred_id, "credential ID")
}

/// List all names in the store, treating an uninitialized store file/dir as
/// empty so `wire` still works before `init` (matching `check_present`).
fn store_names(ctx: &Ctx) -> Result<Vec<String>, Error> {
    match ctx.backend.list() {
        Ok(names) => Ok(names),
        Err(BackendError::NoStoreFile(_) | BackendError::NoStoreDir(_)) => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Detect whether any two distinct names in `store_names` (including `wired`)
/// map to the same consumer identifier under `map_fn` (v0.2 plan 5.7).
pub(crate) fn find_collision(
    names: &[String],
    wired: &str,
    map_fn: impl Fn(&str) -> String,
    kind: &str,
) -> Result<(), Error> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for raw in names
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(wired))
    {
        let mapped = map_fn(raw);
        if let Some(prev) = seen.get(&mapped) {
            if prev != raw {
                let (first, second) = if prev.as_str() < raw {
                    (prev.as_str(), raw)
                } else {
                    (raw, prev.as_str())
                };
                return Err(Error::Refused(format!(
                    "secret names '{}' and '{}' both map to {kind} '{}'; rename one before wiring",
                    escape(first),
                    escape(second),
                    escape(&mapped),
                )));
            }
        } else {
            seen.insert(mapped, raw.to_owned());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners_are_checked() {
        let none = |_: &str| None;
        assert_eq!(owner_name(Some("alice"), &none).unwrap(), "alice");
        assert!(owner_name(Some("a\"; x"), &none).is_err());
        assert!(owner_name(Some("Root"), &none).is_err());
        assert!(owner_name(None, &none).is_err());
        let user = |k: &str| (k == "LOGNAME").then(|| OsString::from("bob"));
        assert_eq!(owner_name(None, &user).unwrap(), "bob");
    }

    #[test]
    fn env_var_and_cred_id_map_names() {
        assert_eq!(env_var_name("gh-token.v2"), "GH_TOKEN_V2");
        assert_eq!(env_var_name("9x"), "_9X");
        assert_eq!(env_var_name("a/b"), "A_B");
        assert_eq!(cred_id("a/b"), "a_b");
        assert_eq!(cred_id("a/b/c"), "a_b_c");
        assert_eq!(cred_id("plain.key"), "plain.key");
    }

    #[test]
    fn collision_check_catches_duplicates_across_store() {
        let names = vec!["a/b".to_owned(), "a_b".to_owned(), "other".to_owned()];
        let err = find_collision(&names, "other", env_var_name, "environment variable")
            .unwrap_err()
            .to_string();
        assert!(err.contains("'a/b'"), "{err}");
        assert!(err.contains("'a_b'"), "{err}");
        assert!(err.contains("'A_B'"), "{err}");

        let err = find_collision(&names, "other", cred_id, "credential ID")
            .unwrap_err()
            .to_string();
        assert!(err.contains("'a/b'"), "{err}");
        assert!(err.contains("'a_b'"), "{err}");
        assert!(err.contains("'a_b'"), "{err}");

        let dot_names = vec!["a.b".to_owned(), "a_b".to_owned()];
        let err = find_collision(&dot_names, "a.b", env_var_name, "environment variable")
            .unwrap_err()
            .to_string();
        assert!(err.contains("'a.b'"), "{err}");
        assert!(err.contains("'a_b'"), "{err}");
        // `a.b` and `a_b` do NOT collide as credential IDs (only '/' maps to '_').
        assert!(find_collision(&dot_names, "a.b", cred_id, "credential ID").is_ok());

        // Distinct names pass.
        let clean = vec!["a/b".to_owned(), "c/d".to_owned()];
        assert!(find_collision(&clean, "a/b", env_var_name, "environment variable").is_ok());
        assert!(find_collision(&clean, "a/b", cred_id, "credential ID").is_ok());
    }
}
