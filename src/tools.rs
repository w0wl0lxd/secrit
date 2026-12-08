//! External tool resolution (PLAN section 10.2, v0.2 plan 8.1).
//!
//! Order for `"auto"`: the absolute path baked in at build time (the Nix
//! package sets `SECRIT_SOPS_BIN`, `SECRIT_AGE_KEYGEN_BIN` and
//! `SECRIT_GPG_BIN`), else the first match on the absolute entries of `PATH`.
//! A configured path must be absolute. Both configured and `PATH` tools pass
//! the trust rule (`trust::check_file`), and version-manager shims are
//! refused.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::config::ToolSetting;
use crate::trust::{self, TrustError};

pub const BAKED_SOPS: Option<&str> = option_env!("SECRIT_SOPS_BIN");
pub const BAKED_AGE_KEYGEN: Option<&str> = option_env!("SECRIT_AGE_KEYGEN_BIN");
pub const BAKED_GPG: Option<&str> = option_env!("SECRIT_GPG_BIN");
pub const BAKED_SSH_KEYGEN: Option<&str> = option_env!("SECRIT_SSH_KEYGEN_BIN");

/// Path component sequences that mark a version-manager shim directory
/// (v0.2 plan 8.1). A shim passes `trust::check_file` (it canonicalizes to
/// a user-owned 0755 binary) but needs the real `HOME` or `PATH`, which
/// secrit's child does not get.
const SHIM_COMPONENT_SEQS: &[&[&str]] = &[
    &["mise", "shims"],
    &[".asdf", "shims"],
    &["aquaproj-aqua", "bin"],
];

/// Whether `path` lies inside a known version-manager shim directory.
/// Matches consecutive path components in the parent directory rather than
/// raw substrings, so an unrelated directory whose name merely contains a
/// shim substring is not refused.
#[must_use]
pub fn is_shim_path(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let comps: Vec<&OsStr> = parent
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    SHIM_COMPONENT_SEQS.iter().any(|seq| {
        comps
            .windows(seq.len())
            .any(|w| w.iter().zip(*seq).all(|(a, b)| *a == OsStr::new(b)))
    })
}

/// The text of `secrit --version`: the version, the baked-in tool paths,
/// and a `features: test-hooks` line when the test hooks are compiled in.
/// It also keeps the store paths in the binary, so the Nix closure carries
/// `age` and `gnupg` as the README says (NIX-1).
#[must_use]
pub fn long_version() -> String {
    let show = |p: Option<&'static str>| p.unwrap_or("not baked in (resolved from config or PATH)");
    // T54: the `release-features` flake check fails on this line.
    let features = if crate::testhook::COMPILED_IN {
        "\nfeatures: test-hooks"
    } else {
        ""
    };
    format!(
        "{}\nsops: {}\nage-keygen: {}\ngpg: {}\nssh-keygen: {}{features}",
        env!("CARGO_PKG_VERSION"),
        show(BAKED_SOPS),
        show(BAKED_AGE_KEYGEN),
        show(BAKED_GPG),
        show(BAKED_SSH_KEYGEN)
    )
}

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error(
        "{program} not found; install it (for example 'brew install sops age', 'nix profile add nixpkgs#sops nixpkgs#age', your distribution package, or a release binary) or set tools.{key} in the config (on macOS with Homebrew, /opt/homebrew/bin is often 0775: either 'chmod g-w /opt/homebrew/bin' or set tools.{key} to \"$(brew --prefix {program})/bin/{program}\")"
    )]
    NotFound {
        program: &'static str,
        key: &'static str,
    },
    #[error("configured {program} at {} does not exist or is not a file", path.display())]
    Missing {
        program: &'static str,
        path: PathBuf,
    },
    #[error("refusing {program} at {}: {reason}{}", path.display(), homebrew_hint(program, key, path, reason))]
    Unsafe {
        program: &'static str,
        key: &'static str,
        path: PathBuf,
        reason: String,
    },
    #[error(
        "{} is a version-manager shim; point tools.{key} at the real binary (for example the output of 'mise which {program}')",
        path.display()
    )]
    Shim {
        program: &'static str,
        key: &'static str,
        path: PathBuf,
    },
}

fn homebrew_hint(program: &str, key: &str, path: &Path, reason: &str) -> String {
    if reason.contains("writable by group or others") && path.starts_with("/opt/homebrew") {
        format!(
            " (Homebrew's /opt/homebrew/bin defaults to mode 0775 on macOS; run 'chmod g-w /opt/homebrew/bin' or set tools.{key} to \"$(brew --prefix {program})/bin/{program}\")"
        )
    } else {
        String::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolSource {
    Configured,
    Baked,
    Path,
}

impl ToolSource {
    /// Short label for `doctor` rows (v0.2 plan 8.1).
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            ToolSource::Configured => "config",
            ToolSource::Baked => "baked",
            ToolSource::Path => "PATH",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTool {
    pub path: PathBuf,
    pub source: ToolSource,
}

#[derive(Debug, Clone, Copy)]
pub struct Program {
    pub name: &'static str,
    pub config_key: &'static str,
    pub baked: Option<&'static str>,
}

pub const SOPS: Program = Program {
    name: "sops",
    config_key: "sops",
    baked: BAKED_SOPS,
};

pub const AGE_KEYGEN: Program = Program {
    name: "age-keygen",
    config_key: "age_keygen",
    baked: BAKED_AGE_KEYGEN,
};

pub const GPG: Program = Program {
    name: "gpg",
    config_key: "gpg",
    baked: BAKED_GPG,
};

pub const SSH_KEYGEN: Program = Program {
    name: "ssh-keygen",
    config_key: "ssh_keygen",
    baked: BAKED_SSH_KEYGEN,
};

fn check_tool_path(program: Program, path: &Path, configured: bool) -> Result<PathBuf, ToolError> {
    if configured && std::fs::symlink_metadata(path).is_err() {
        return Err(ToolError::Missing {
            program: program.name,
            path: path.to_path_buf(),
        });
    }
    if is_shim_path(path) {
        return Err(ToolError::Shim {
            program: program.name,
            key: program.config_key,
            path: path.to_path_buf(),
        });
    }
    match trust::check_file(path) {
        Ok(target) => {
            if is_shim_path(&target) {
                return Err(ToolError::Shim {
                    program: program.name,
                    key: program.config_key,
                    path: path.to_path_buf(),
                });
            }
            Ok(target)
        }
        Err(TrustError::Io(_)) if configured => Err(ToolError::Missing {
            program: program.name,
            path: path.to_path_buf(),
        }),
        Err(TrustError::Io(e)) => Err(ToolError::Unsafe {
            program: program.name,
            key: program.config_key,
            path: path.to_path_buf(),
            reason: e.to_string(),
        }),
        Err(TrustError::Unsafe(reason)) => Err(ToolError::Unsafe {
            program: program.name,
            key: program.config_key,
            path: path.to_path_buf(),
            reason: reason.into(),
        }),
    }
}

/// Resolve `program` by the rules above. `path_env` is the value of `PATH`.
pub fn resolve(
    program: Program,
    setting: &ToolSetting,
    path_env: Option<&OsStr>,
) -> Result<ResolvedTool, ToolError> {
    if let ToolSetting::Path(p) = setting {
        // The configured binary receives the plaintext value on stdin, so it
        // must be as trusted as the config file itself (SEC-10).
        let target = check_tool_path(program, p, true)?;
        tracing::debug!(
            program = program.name,
            source = ToolSource::Configured.label(),
            path = %target.display(),
            "resolved external tool"
        );
        return Ok(ResolvedTool {
            path: target,
            source: ToolSource::Configured,
        });
    }
    if let Some(b) = program.baked.map(Path::new).filter(|p| p.is_file()) {
        tracing::debug!(
            program = program.name,
            source = ToolSource::Baked.label(),
            path = %b.display(),
            "resolved external tool"
        );
        return Ok(ResolvedTool {
            path: b.to_path_buf(),
            source: ToolSource::Baked,
        });
    }
    let not_found = || ToolError::NotFound {
        program: program.name,
        key: program.config_key,
    };
    // Relative PATH entries would resolve against the working directory.
    let absolute: Vec<PathBuf> = path_env
        .map(|p| {
            std::env::split_paths(p)
                .filter(|d| d.is_absolute())
                .collect()
        })
        .unwrap_or_default();
    let joined: OsString = std::env::join_paths(absolute).map_err(|_| not_found())?;
    let found = which::which_in(program.name, Some(joined), "/").map_err(|_| not_found())?;
    // A PATH tool gets the same trust rule as a configured one, and shims
    // are refused (T52, v0.2 plan 8.1).
    let target = check_tool_path(program, &found, false)?;
    tracing::debug!(
        program = program.name,
        source = ToolSource::Path.label(),
        path = %target.display(),
        "resolved external tool"
    );
    Ok(ResolvedTool {
        path: target,
        source: ToolSource::Path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_bin(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn program(baked: Option<&'static str>) -> Program {
        Program {
            name: "secrit-fake-tool",
            config_key: "sops",
            baked,
        }
    }

    /// T18: configured path, then baked path, then PATH.
    #[test]
    fn resolution_order() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        let on_path = fake_bin(&bin, "secrit-fake-tool");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let path_env = bin.as_os_str();

        let configured = fake_bin(&bin, "configured");
        let r = resolve(
            program(None),
            &ToolSetting::Path(configured.clone()),
            Some(path_env),
        )
        .unwrap();
        assert_eq!(
            r,
            ResolvedTool {
                path: std::fs::canonicalize(&configured).unwrap(),
                source: ToolSource::Configured
            }
        );

        // A leaked path is fine for a test; it must be 'static like option_env!.
        let baked: &'static str = Box::leak(
            fake_bin(&bin, "baked")
                .to_str()
                .unwrap()
                .to_owned()
                .into_boxed_str(),
        );
        let r = resolve(program(Some(baked)), &ToolSetting::Auto, Some(path_env)).unwrap();
        assert_eq!(r.source, ToolSource::Baked);

        let r = resolve(
            program(Some("/nonexistent/x")),
            &ToolSetting::Auto,
            Some(path_env),
        )
        .unwrap();
        assert_eq!(
            r,
            ResolvedTool {
                path: std::fs::canonicalize(&on_path).unwrap(),
                source: ToolSource::Path
            }
        );
    }

    #[test]
    fn resolve_returns_canonical_target_for_symlink() {
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let real_dir = d.path().join("real");
        let link_dir = d.path().join("links");
        let real = fake_bin(&real_dir, "sops");
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::create_dir(&link_dir).unwrap();
        std::fs::set_permissions(&link_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = link_dir.join("sops");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let prog = Program {
            name: "sops",
            config_key: "sops",
            baked: None,
        };
        let canonical = std::fs::canonicalize(&real).unwrap();
        let by_path = resolve(prog, &ToolSetting::Auto, Some(link_dir.as_os_str())).unwrap();
        assert_eq!(by_path.path, canonical);
        let by_cfg = resolve(prog, &ToolSetting::Path(link), None).unwrap();
        assert_eq!(by_cfg.path, canonical);
    }

    #[test]
    fn missing_configured_shim_path_reports_missing_and_substring_is_not_shim() {
        let d = tempfile::tempdir().unwrap();
        let missing_shim = d.path().join("mise").join("shims").join("sops");
        assert!(matches!(
            resolve(program(None), &ToolSetting::Path(missing_shim), None),
            Err(ToolError::Missing { .. })
        ));
        assert!(!is_shim_path(Path::new("/usr/local/notmise/shims/sops")));
        assert!(!is_shim_path(Path::new("/opt/mise/shims-extra/sops")));
        assert!(is_shim_path(Path::new(
            "/home/u/.local/share/mise/shims/sops"
        )));
    }

    #[test]
    fn homebrew_unsafe_error_includes_fix_hint() {
        let err = ToolError::Unsafe {
            program: "sops",
            key: "sops",
            path: PathBuf::from("/opt/homebrew/bin/sops"),
            reason: "its directory is writable by group or others".into(),
        };
        let msg = err.to_string();
        assert!(msg.contains("chmod g-w /opt/homebrew/bin"), "{msg}");
        assert!(msg.contains("brew --prefix sops"), "{msg}");
    }

    /// T52 (v0.2 plan 8.1): a tool found on PATH in a group-writable
    /// directory is refused for every tool, including sops and gpg.
    #[test]
    fn path_tools_must_pass_the_trust_rule() {
        let d = tempfile::tempdir().unwrap();
        let shared = d.path().join("shared");
        for (name, key) in [("sops", "sops"), ("gpg", "gpg")] {
            fake_bin(&shared, name);
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o775)).unwrap();
            let prog = Program {
                name,
                config_key: key,
                baked: None,
            };
            let err = resolve(prog, &ToolSetting::Auto, Some(shared.as_os_str())).unwrap_err();
            assert!(matches!(err, ToolError::Unsafe { .. }), "{name}: {err}");
            assert!(
                err.to_string().contains("writable by group or others"),
                "{name}: {err}"
            );
            std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o755)).unwrap();
            let ok = resolve(prog, &ToolSetting::Auto, Some(shared.as_os_str())).unwrap();
            assert_eq!(ok.source, ToolSource::Path);
        }
    }

    /// Version-manager shims are refused with a hint, whether found on PATH
    /// or configured.
    #[test]
    fn shims_are_refused_with_a_hint() {
        let d = tempfile::tempdir().unwrap();
        for sub in ["mise/shims", ".asdf/shims", "aquaproj-aqua/bin"] {
            let dir = d.path().join(sub);
            let bin = fake_bin(&dir, "sops");
            let prog = Program {
                name: "sops",
                config_key: "sops",
                baked: None,
            };
            for setting in [ToolSetting::Auto, ToolSetting::Path(bin)] {
                let err = resolve(prog, &setting, Some(dir.as_os_str())).unwrap_err();
                assert!(matches!(err, ToolError::Shim { .. }), "{sub}: {err}");
                let msg = err.to_string();
                assert!(msg.contains("is a version-manager shim"), "{sub}: {msg}");
                assert!(msg.contains("tools.sops"), "{sub}: {msg}");
                assert!(msg.contains("mise which sops"), "{sub}: {msg}");
            }
        }
    }

    #[test]
    fn missing_tools_are_errors_with_non_nix_hint() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            resolve(
                program(None),
                &ToolSetting::Path(d.path().join("nope")),
                None
            ),
            Err(ToolError::Missing { .. })
        ));
        let err = resolve(
            program(None),
            &ToolSetting::Auto,
            Some(d.path().as_os_str()),
        )
        .unwrap_err();
        assert!(matches!(err, ToolError::NotFound { .. }), "{err}");
        let msg = err.to_string();
        assert!(msg.contains("brew install sops age"), "{msg}");
        assert!(msg.contains("nix profile add"), "{msg}");
        assert!(msg.contains("distribution package"), "{msg}");
        assert!(msg.contains("release binary"), "{msg}");
    }

    #[test]
    fn relative_path_entries_are_ignored() {
        let d = tempfile::tempdir().unwrap();
        fake_bin(d.path(), "secrit-fake-tool");
        let rel = OsStr::new("relative/dir:.");
        assert!(resolve(program(None), &ToolSetting::Auto, Some(rel)).is_err());
    }
}
