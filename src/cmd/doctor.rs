//! `secrit doctor` (PLAN section 4.7). Read-only: it creates, changes and
//! decrypts nothing, and prints no value, key material or hash of a value.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::agent;
use crate::backend::{self, DoctorCtx};
use crate::config::{
    BackendKind, Config, ConfigSource, ENV_CONFIG, Env, StoreConfig, config_path, home,
};
use crate::display::escape;
use crate::error::Error;
use crate::git::Repo;
use crate::harden::HardenReport;
use crate::report::{Report, Status};
use crate::tools::{self, ResolvedTool, ToolSource};

pub fn run(
    config_flag: Option<&Path>,
    store_flag: Option<&str>,
    json: bool,
    quiet: bool,
    hardened: HardenReport,
) -> Result<(), Error> {
    let env = |k: &str| std::env::var_os(k);
    let report = collect(config_flag, store_flag, quiet, hardened, &env);
    // A signal during a sops or git child made that row a false failure.
    super::interrupted()?;
    let mut out = std::io::stdout().lock();
    let written = if json {
        serde_json::to_writer_pretty(&mut out, report.rows())
            .map_err(std::io::Error::other)
            .and_then(|()| writeln!(out))
    } else {
        report.rows().iter().try_for_each(|c| {
            writeln!(
                out,
                "{:<4}  {}: {}",
                c.status.label(),
                escape(&c.check),
                escape(&c.detail)
            )
        })
    };
    written.map_err(|e| Error::Failed(format!("could not write to stdout: {e}")))?;
    match report
        .rows()
        .iter()
        .filter(|c| c.status == Status::Fail)
        .count()
    {
        0 => Ok(()),
        n => Err(Error::Failed(format!("{n} check(s) failed"))),
    }
}

fn collect(
    config_flag: Option<&Path>,
    store_flag: Option<&str>,
    quiet: bool,
    hardened: HardenReport,
    env: &Env,
) -> Report {
    let mut r = Report::default();
    process_checks(&mut r, hardened, env);
    let Some(config) = load_config(&mut r, config_flag, quiet, env) else {
        return r;
    };
    let stores: Result<Vec<&StoreConfig>, _> = match store_flag {
        Some(name) => config.store(Some(name)).map(|s| vec![s]),
        None => Ok(config.stores.values().collect()),
    };
    // Tool rows only for the backends in use; with no store, the sops rows
    // as in v0.1.
    let uses = |kind: BackendKind| match &stores {
        Ok(s) if !s.is_empty() => s.iter().any(|s| s.kind() == kind),
        _ => kind == BackendKind::Sops,
    };
    let sops = if uses(BackendKind::Sops) {
        let sops = tool_check(&mut r, tools::SOPS, &config.tools.sops, env, true);
        tool_check(
            &mut r,
            tools::AGE_KEYGEN,
            &config.tools.age_keygen,
            env,
            false,
        );
        sops
    } else {
        None
    };
    let gpg = if uses(BackendKind::Pass) {
        tool_check(&mut r, tools::GPG, &config.tools.gpg, env, true)
    } else {
        None
    };
    let uses_gated = stores.as_ref().is_ok_and(|s| {
        s.iter()
            .any(|st| st.sops().is_some_and(crate::config::SopsStore::is_gated))
    });
    let ssh_keygen = if uses_gated {
        tool_check(
            &mut r,
            tools::SSH_KEYGEN,
            &config.tools.ssh_keygen,
            env,
            true,
        )
    } else {
        None
    };
    let stores = match stores {
        Ok(s) => s,
        Err(e) => {
            r.add("stores", Status::Fail, e.to_string());
            return r;
        }
    };
    if stores.is_empty() {
        r.add("stores", Status::Fail, "the config names no store");
    }
    // The tool rows above report a missing tool, so the store rows go on
    // with a bare name that no check runs.
    let found = |t: &Option<ResolvedTool>, bare: &str| {
        t.as_ref()
            .map_or_else(|| PathBuf::from(bare), |t| t.path.clone())
    };
    let (sops_path, gpg_path, ssh_keygen_path) = (
        found(&sops, "sops"),
        found(&gpg, "gpg"),
        found(&ssh_keygen, "ssh-keygen"),
    );
    let tool = |program: tools::Program, _: &crate::config::ToolSetting| {
        Ok(if program.name == tools::GPG.name {
            gpg_path.clone()
        } else if program.name == tools::SSH_KEYGEN.name {
            ssh_keygen_path.clone()
        } else {
            sops_path.clone()
        })
    };
    // The backend kinds whose tool version has a row already.
    let mut versioned: Vec<BackendKind> = Vec::new();
    for store in stores {
        let backend = match backend::open_with(store, &config, env, &tool) {
            Ok(b) => b,
            Err(e) => {
                r.add(format!("store {}", store.name), Status::Fail, e.to_string());
                continue;
            }
        };
        let kind = backend.kind();
        let ctx = DoctorCtx {
            store: &store.name,
            tool_found: match kind {
                BackendKind::Sops => sops.is_some(),
                BackendKind::Pass => gpg.is_some(),
                // No tool: the daemon / system keychain is the backend.
                BackendKind::SecretService | BackendKind::Keychain => true,
            },
            tool_version: !versioned.contains(&kind),
            env,
        };
        if ctx.tool_version {
            versioned.push(kind);
        }
        backend.doctor(&mut r, &ctx);
    }
    r
}

/// Load the config and add its row; `None` when it does not load.
fn load_config(
    r: &mut Report,
    config_flag: Option<&Path>,
    quiet: bool,
    env: &Env,
) -> Option<Config> {
    let loaded = config_path(config_flag, env)
        .map_err(Error::from)
        .and_then(|(path, source)| {
            super::note_config_source(&path, source, quiet);
            let config = Config::load(&path, &home(env)?)?;
            Ok((config, source))
        });
    match loaded {
        Ok((config, source)) => {
            let from = if source == ConfigSource::Env {
                format!(" (from {ENV_CONFIG})")
            } else {
                String::new()
            };
            r.add(
                "config",
                Status::Ok,
                format!("{}{from}", config.path.display()),
            );
            Some(config)
        }
        Err(e) => {
            r.add("config", Status::Fail, format!("{e}; run 'secrit init'"));
            None
        }
    }
}

fn process_checks(r: &mut Report, hardened: HardenReport, env: &dyn Fn(&str) -> Option<OsString>) {
    let warnings = hardened.warnings();
    if warnings.is_empty() {
        r.add("hardening", Status::Ok, "no core dumps, not dumpable");
    }
    for w in warnings {
        r.add("hardening", Status::Warn, w);
    }
    if crate::testhook::COMPILED_IN {
        r.add(
            "build",
            Status::Warn,
            "test hooks are compiled in; SECRIT_TEST_GATE=allow opens the write gate. Do not use this build for secrets",
        );
    }
    match agent::detect() {
        Some(a) => r.add("agent", Status::Info, agent_row(&a)),
        None => r.add("agent", Status::Ok, "no agent detected"),
    }
    let exposed: Vec<&str> = ["SOPS_AGE_KEY", "SOPS_AGE_KEY_CMD"]
        .into_iter()
        .filter(|k| env(k).is_some_and(|v| !v.is_empty()))
        .collect();
    if exposed.is_empty() {
        r.add(
            "age key exposure",
            Status::Ok,
            "no age key in the environment",
        );
    } else {
        r.add(
            "age key exposure",
            Status::Warn,
            format!(
                "{} set in this environment; every program started here can read it (secrit does not pass it to sops)",
                exposed.join(" and ")
            ),
        );
    }
}

/// The `agent` row when an agent is detected (PLAN-v0.2 S1b).
fn agent_row(agent: &agent::Agent) -> String {
    format!(
        "agent detected ({agent}): 'get' and 'run --env' are off; every decrypt of a gated store is off, with no typed-name path; 'store', 'rm', 'generate' and 'init' need the name typed on the terminal, or are off with no terminal; 'seal' works"
    )
}

fn tool_check(
    r: &mut Report,
    program: tools::Program,
    setting: &crate::config::ToolSetting,
    env: &dyn Fn(&str) -> Option<OsString>,
    required: bool,
) -> Option<ResolvedTool> {
    match tools::resolve(program, setting, env("PATH").as_deref()) {
        Ok(t) => {
            let shown = t.path.display().to_string();
            let source = t.source.label();
            if t.source == ToolSource::Path {
                r.add(
                    program.name,
                    Status::Warn,
                    format!(
                        "{shown} ({source}; install secrit with Nix to pin it, or set tools.{})",
                        program.config_key
                    ),
                );
            } else {
                r.add(program.name, Status::Ok, format!("{shown} ({source})"));
            }
            Some(t)
        }
        Err(e) => {
            let status = if required { Status::Fail } else { Status::Warn };
            let note = if required {
                ""
            } else {
                " (only 'secrit init' needs it)"
            };
            r.add(program.name, status, format!("{e}{note}"));
            None
        }
    }
}

/// The `git add` line for `file` in `repo`.
pub fn git_add_hint(repo: &Repo, file: &Path) -> String {
    format!(
        "git -C {} add {}",
        super::shell_path(&repo.root),
        super::shell_path(repo.relative(file))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// T18, v0.2 plan 8.1: a tool row shows its source (`baked`, `config` or
    /// `PATH`), warns on `PATH`, and fails on a refused version-manager shim
    /// or a tool in a group-writable directory.
    #[test]
    fn tool_rows_show_source_and_refuse_shims() {
        let d = tempfile::tempdir().unwrap();
        let tool = |dir: &Path| {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            let p = dir.join("secrit-fake-tool");
            std::fs::write(&p, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let row = |program: tools::Program,
                   setting: &crate::config::ToolSetting,
                   path_dir: &Path|
         -> (Option<ResolvedTool>, crate::report::Row) {
            let mut r = Report::default();
            let path_env = path_dir.as_os_str().to_owned();
            let env = move |k: &str| (k == "PATH").then(|| path_env.clone());
            let found = tool_check(&mut r, program, setting, &env, true);
            assert_eq!(r.rows().len(), 1, "{:?}", r.rows());
            (found, r.rows()[0].clone())
        };
        let program = tools::Program {
            name: "secrit-fake-tool",
            config_key: "sops",
            baked: None,
        };
        let auto = crate::config::ToolSetting::Auto;

        let bin = d.path().join("bin");
        tool(&bin);
        let (found, r) = row(program, &auto, &bin);
        assert!(found.is_some());
        assert_eq!(r.check, "secrit-fake-tool");
        assert_eq!(r.status, Status::Warn);
        assert!(r.detail.contains("(PATH;"), "{}", r.detail);

        let shims = d.path().join("mise").join("shims");
        tool(&shims);
        let (found, r) = row(program, &auto, &shims);
        assert!(found.is_none());
        assert_eq!(r.status, Status::Fail);
        assert!(
            r.detail.contains("is a version-manager shim"),
            "{}",
            r.detail
        );

        let pinned = d.path().join("pinned");
        let configured = crate::config::ToolSetting::Path(tool(&pinned));
        let (found, r) = row(program, &configured, &bin);
        assert!(found.is_some());
        assert_eq!(r.status, Status::Ok, "{}", r.detail);
        assert!(r.detail.ends_with(" (config)"), "{}", r.detail);

        let baked_dir = d.path().join("baked");
        let baked_path: &'static str = Box::leak(
            tool(&baked_dir)
                .to_str()
                .unwrap()
                .to_owned()
                .into_boxed_str(),
        );
        let baked_prog = tools::Program {
            baked: Some(baked_path),
            ..program
        };
        let (found, r) = row(baked_prog, &auto, &bin);
        assert!(found.is_some());
        assert_eq!(r.status, Status::Ok, "{}", r.detail);
        assert!(r.detail.ends_with(" (baked)"), "{}", r.detail);
    }
}
