//! `secrit wire NAME` (PLAN section 4.8). Prints the sops-nix wiring and the
//! commands to apply it. It changes nothing and runs neither command (N7).

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};

use super::{Ctx, shell_path, shell_word};
use crate::backend::sops::SopsFormat;
use crate::backend::{BackendError, WireSource};
use crate::cli::WireFormat;
use crate::display::{escape, escape_path};
use crate::error::Error;
use crate::git::{Repo, find_root};
use crate::name::Name;

pub fn run(ctx: &Ctx, name: &Name, owner: Option<&str>, format: WireFormat) -> Result<(), Error> {
    // Both formats point at a sops-nix file in /run/secrets. Another
    // backend has no such file, so wire prints nothing for it (v0.2 plan
    // 5.7: a format that needs a sops file exits 3 on an opaque store).
    if ctx.store.sops().is_none() {
        // The hint names the store (and the config) that this run picked,
        // so it does not read another store's value of the same name.
        let config = ctx
            .config_flag
            .as_deref()
            .map_or_else(String::new, |p| format!(" --config {}", shell_path(p)));
        return Err(Error::Refused(format!(
            "store {} uses the {} backend, and wire needs a sops store: sops-nix cannot read {}. A program reads the value with 'secrit{config} --store {} get --stdout {name}'",
            escape(&ctx.store.name),
            ctx.store.backend.kind().name(),
            ctx.backend.location(),
            shell_word(&ctx.store.name)
        )));
    }
    let env = |k: &str| std::env::var_os(k);
    // Both forms point at /run/secrets/NAME, which only sops-nix fills.
    let (file, sops_format, key) = sops_file(ctx, name)?;
    let text = match format {
        WireFormat::Nix => {
            let owner = owner_name(owner, &env)?;
            let flake = flake_root(ctx, &file);
            nix_stanza(
                name,
                &Stanza {
                    file: &file,
                    format: sops_format,
                    key: key.as_ref(),
                },
                flake.as_deref(),
                &owner,
            )
        }
        WireFormat::Env => env_line(name),
    };
    std::io::stdout()
        .lock()
        .write_all(text.as_bytes())
        .map_err(|e| Error::Failed(format!("could not write to stdout: {e}")))?;

    match ctx.backend.exists(name) {
        Ok(true) => {}
        Ok(false) => warn(
            ctx,
            &format!("{name} is not in the store yet; run 'secrit store {name}'"),
        ),
        Err(BackendError::NoStoreFile(p) | BackendError::NoStoreDir(p)) => {
            warn(
                ctx,
                &format!("{} does not exist yet; run 'secrit init'", escape_path(&p)),
            );
        }
        Err(e) => return Err(e.into()),
    }
    if format == WireFormat::Nix {
        next_steps(ctx, &file, &env)?;
    }
    Ok(())
}

/// The store file that sops-nix reads, its format, and the key path of a
/// nested name (v0.2 plan 5.7).
fn sops_file(ctx: &Ctx, name: &Name) -> Result<(PathBuf, SopsFormat, Option<Name>), Error> {
    match ctx.backend.wire_source(name) {
        Some(WireSource::SopsFile { file, format, key }) => Ok((file, format, key)),
        Some(WireSource::WholeSopsFile { file, format }) => {
            let file = shell_path(&file);
            // The S6b lab did not confirm `sops exec-env` on an INI file,
            // so the message for that format names `sops decrypt`.
            let read = match format {
                SopsFormat::Ini => format!("sops decrypt {file}"),
                SopsFormat::Yaml
                | SopsFormat::Json
                | SopsFormat::Dotenv
                | SopsFormat::Binary
                | SopsFormat::YamlDir => {
                    format!("sops exec-env {file} 'COMMAND'")
                }
            };
            Err(Error::Refused(format!(
                "sops-nix gives a {} file to a consumer only as one whole file, so it cannot put '{name}' alone at /run/secrets/{name}. A program can read the store with: {read}",
                format.name()
            )))
        }
        None => Err(Error::Refused(format!(
            "store '{}' has no sops file for sops-nix to read, and every wire format needs one",
            ctx.store.name
        ))),
    }
}

fn warn(ctx: &Ctx, msg: &str) {
    ctx.status(&format!("secrit: warning: {msg}"));
}

fn next_steps(ctx: &Ctx, file: &Path, env: &dyn Fn(&str) -> Option<OsString>) -> Result<(), Error> {
    let store = ctx.store.require_sops()?;
    if let Some(repo) = file
        .parent()
        .and_then(|d| Repo::open(d, env).ok().flatten())
    {
        if let Some(hint) = super::ignore_hint(&repo, store)? {
            ctx.status(&format!("then run: {hint}"));
        }
        let tracked = if file.exists() {
            repo.is_tracked(file)
        } else {
            Ok(true)
        };
        super::git_interrupted(&tracked)?;
        if tracked.is_ok_and(|t| !t) {
            ctx.status(&format!(
                "then run: {}",
                super::doctor::git_add_hint(&repo, file)
            ));
            ctx.status(&format!("then: {}", super::spell_hint(&repo, file)));
        }
    }
    if let Some(nix) = &ctx.nix {
        ctx.status(&format!(
            "then run: sudo nixos-rebuild switch --flake {}",
            shell_word(&format!("{}#{}", nix.flake.to_string_lossy(), nix.host))
        ));
    }
    Ok(())
}

/// `--owner`, else `$USER`, else `$LOGNAME`. The value goes into Nix text, so
/// it must be a plain user name.
fn owner_name(flag: Option<&str>, env: &dyn Fn(&str) -> Option<OsString>) -> Result<String, Error> {
    let found = flag.map(str::to_owned).or_else(|| {
        ["USER", "LOGNAME"].into_iter().find_map(|k| {
            env(k)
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
    if let Some(nix) = &ctx.nix
        && file.starts_with(&nix.flake)
    {
        return Some(nix.flake.clone());
    }
    find_root(file.parent()?).filter(|r| r.join("flake.nix").is_file())
}

/// Whether `s` can be written as a Nix path literal.
fn nix_path_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.ends_with('/')
        && !s.contains("//")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._+-".contains(c))
}

/// `s` as a Nix string literal. Nix has no `\xNN` escape, so a character
/// that must not reach the terminal raw (`display::is_unsafe`) is spliced in
/// from a JSON `\uNNNN` escape: the text stays printable and Nix still
/// evaluates it to the same path.
fn nix_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '$' => out.push_str("\\$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if crate::display::is_unsafe(c) => {
                let _ = write!(
                    out,
                    "${{builtins.fromJSON ''\"\\u{:04x}\"''}}",
                    u32::from(c)
                );
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Where sops-nix reads the secret: the store file, its format, and the
/// key path when it is not the plain name.
#[derive(Debug, Clone, Copy)]
struct Stanza<'a> {
    file: &'a Path,
    format: SopsFormat,
    key: Option<&'a Name>,
}

/// The NixOS sops-nix stanza. A nested name gets `key` with its segments
/// joined by `/`, which sops-nix reads as a nested key in a YAML or JSON
/// file; the secret appears at `/run/secrets/a/b`.
fn nix_stanza(name: &Name, at: &Stanza<'_>, flake: Option<&Path>, owner: &str) -> String {
    let file = at.file;
    let abs = file.to_string_lossy();
    let rel = flake
        .and_then(|f| file.strip_prefix(f).ok())
        .map(|r| format!("./{}", r.to_string_lossy()));
    let source = match (rel, flake) {
        (Some(r), Some(f)) if nix_path_ok(&r) => format!(
            "{r}; # relative to {}; adjust it to the .nix file that holds this stanza",
            escape_path(f)
        ),
        _ if nix_path_ok(&abs) => {
            format!("{abs}; # absolute; pure flake evaluation needs a path inside the flake")
        }
        _ => format!(
            "{}; # absolute; pure flake evaluation needs a path inside the flake",
            nix_string(&abs)
        ),
    };
    // A name holds no character that a Nix string must escape.
    let key = at
        .key
        .map(|k| format!("  key = \"{k}\";\n"))
        .unwrap_or_default();
    format!(
        "sops.secrets.\"{name}\" = {{\n  sopsFile = {source}\n  format = \"{}\";\n{key}  owner = \"{owner}\";\n}};\n",
        at.format.sops_nix_format()
    )
}

/// `NAME_FILE=/run/secrets/NAME`, with `NAME` made a shell variable name.
fn env_line(name: &Name) -> String {
    let mut var: String = name
        .as_str()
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
    format!(
        "{var}_FILE={}\n",
        shell_path(&Path::new("/run/secrets").join(name.as_str()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const YAML: SopsFormat = SopsFormat::Yaml;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    /// The stanza of a one-segment name, which has no `key`.
    fn stanza(
        name: &Name,
        file: &Path,
        format: SopsFormat,
        flake: Option<&Path>,
        owner: &str,
    ) -> String {
        let at = Stanza {
            file,
            format,
            key: None,
        };
        nix_stanza(name, &at, flake, owner)
    }

    /// A nested name gets `key` with its segments joined by `/`, and the
    /// v0.1 lines stay as they were (v0.2 plan S5).
    #[test]
    fn the_stanza_names_the_key_of_a_nested_name() {
        let n = name("a/b/c");
        let at = Stanza {
            file: Path::new("/s/x.yaml"),
            format: YAML,
            key: Some(&n),
        };
        let s = nix_stanza(&n, &at, None, "u");
        assert!(s.starts_with("sops.secrets.\"a/b/c\" = {\n"), "{s}");
        assert!(
            s.contains("  format = \"yaml\";\n  key = \"a/b/c\";\n  owner = \"u\";\n};\n"),
            "{s}"
        );
        let plain = stanza(&name("a"), Path::new("/s/x.yaml"), YAML, None, "u");
        assert!(!plain.contains("key ="), "{plain}");
    }

    #[test]
    fn the_stanza_uses_a_flake_relative_path() {
        let s = stanza(
            &name("gh-token"),
            Path::new("/etc/nixos/secrets/secrit.yaml"),
            SopsFormat::Yaml,
            Some(Path::new("/etc/nixos")),
            "alice",
        );
        assert!(s.starts_with("sops.secrets.\"gh-token\" = {\n"), "{s}");
        assert!(
            s.contains("  sopsFile = ./secrets/secrit.yaml; # relative to /etc/nixos;"),
            "{s}"
        );
        assert!(
            s.contains("  format = \"yaml\";\n  owner = \"alice\";\n};\n"),
            "{s}"
        );
    }

    #[test]
    fn the_stanza_falls_back_to_an_absolute_path() {
        let s = stanza(&name("a"), Path::new("/s/x.yaml"), YAML, None, "u");
        assert!(s.contains("sopsFile = /s/x.yaml; # absolute"), "{s}");
        let s = stanza(&name("a"), Path::new("/s p/${x}.yaml"), YAML, None, "u");
        assert!(
            s.contains("sopsFile = \"/s p/\\${x}.yaml\"; # absolute"),
            "{s}"
        );
        let s = stanza(
            &name("a"),
            Path::new("/f/s p.yaml"),
            YAML,
            Some(Path::new("/f")),
            "u",
        );
        assert!(s.contains("sopsFile = \"/f/s p.yaml\";"), "{s}");
    }

    /// A control character in the path never reaches stdout raw, and the
    /// Nix text still names the same path.
    #[test]
    fn the_stanza_escapes_control_characters() {
        let s = stanza(
            &name("a"),
            Path::new("/s/a\u{1b}]0;x\u{7}\u{202e}b.yaml"),
            YAML,
            None,
            "u",
        );
        assert!(!s.chars().any(|c| c != '\n' && c.is_control()), "{s:?}");
        assert!(!s.contains('\u{202e}'), "{s:?}");
        assert!(
            s.contains(
                "sopsFile = \"/s/a${builtins.fromJSON ''\"\\u001b\"''}]0;x${builtins.fromJSON ''\"\\u0007\"''}${builtins.fromJSON ''\"\\u202e\"''}b.yaml\"; # absolute"
            ),
            "{s}"
        );
    }

    /// The stanza names the store's format (v0.2 plan 5.7).
    #[test]
    fn the_stanza_names_the_format() {
        for format in SopsFormat::ALL {
            let s = stanza(&name("a"), Path::new("/s/x"), format, None, "u");
            let want = format!("  format = \"{}\";\n", format.name());
            assert!(s.contains(&want), "{s}");
        }
        let s = stanza(
            &name("a"),
            Path::new("/s/x.json"),
            SopsFormat::Json,
            None,
            "u",
        );
        assert!(s.contains("  format = \"json\";\n"), "{s}");
        // Binary and yaml-dir per-name stanzas (v0.2 plan 6.1.4, 6.1.6).
        let bin = stanza(
            &name("cert"),
            Path::new("/etc/nixos/secrets/blobs/cert.bin"),
            SopsFormat::Binary,
            Some(Path::new("/etc/nixos")),
            "u",
        );
        assert!(
            bin.contains("  sopsFile = ./secrets/blobs/cert.bin;"),
            "{bin}"
        );
        assert!(bin.contains("  format = \"binary\";\n"), "{bin}");
        let yd = stanza(
            &name("tok"),
            Path::new("/etc/nixos/vault/tok.yaml"),
            SopsFormat::YamlDir,
            Some(Path::new("/etc/nixos")),
            "u",
        );
        assert!(yd.contains("  sopsFile = ./vault/tok.yaml;"), "{yd}");
        assert!(yd.contains("  format = \"yaml\";\n"), "{yd}");
    }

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
    fn env_lines_use_a_shell_name() {
        assert_eq!(
            env_line(&name("gh-token.v2")),
            "GH_TOKEN_V2_FILE=/run/secrets/gh-token.v2\n"
        );
        assert_eq!(env_line(&name("9x")), "_9X_FILE=/run/secrets/9x\n");
        // v0.2 plan 5.7: '/' maps to '_' like every other character.
        assert_eq!(env_line(&name("a/b")), "A_B_FILE=/run/secrets/a/b\n");
    }
}
