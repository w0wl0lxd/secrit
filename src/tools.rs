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

/// Path substrings that mark a version-manager shim directory (v0.2 plan 8.1).
/// A shim passes `trust::check_file` (it canonicalizes to a user-owned 0755
/// binary) but needs the real `HOME` or `PATH`, which secrit's child does not
/// get.
const SHIM_DIRS: &[&str] = &["/mise/shims/", "/.asdf/shims/", "/aquaproj-aqua/bin/"];

/// Whether `path` lies inside a known version-manager shim directory.
#[must_use]
pub fn is_shim_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    SHIM_DIRS.iter().any(|dir| s.contains(dir))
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
        "{}\nsops: {}\nage-keygen: {}\ngpg: {}{features}",
        env!("CARGO_PKG_VERSION"),
        show(BAKED_SOPS),
        show(BAKED_AGE_KEYGEN),
        show(BAKED_GPG)
    )
}

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error(
        "{program} not found; install it (for example 'brew install sops age', 'nix profile add nixpkgs#sops nixpkgs#age', your distribution package, or a release binary) or set tools.{key} in the config"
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
    #[error("refusing {program} at {}: {reason}", path.display())]
    Unsafe {
        program: &'static str,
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

fn check_tool_path(program: Program, path: &Path, configured: bool) -> Result<(), ToolError> {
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
            Ok(())
        }
        Err(TrustError::Io(_)) if configured => Err(ToolError::Missing {
            program: program.name,
            path: path.to_path_buf(),
        }),
        Err(TrustError::Io(e)) => Err(ToolError::Unsafe {
            program: program.name,
            path: path.to_path_buf(),
            reason: e.to_string(),
        }),
        Err(TrustError::Unsafe(reason)) => Err(ToolError::Unsafe {
            program: program.name,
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
        check_tool_path(program, p, true)?;
        return Ok(ResolvedTool {
            path: p.clone(),
            source: ToolSource::Configured,
        });
    }
    if let Some(b) = program.baked.map(Path::new).filter(|p| p.is_file()) {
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
    check_tool_path(program, &found, false)?;
    Ok(ResolvedTool {
        path: found,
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
                path: configured,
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
                path: on_path,
                source: ToolSource::Path
            }
        );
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
