//! secrit: store secrets in a sops + age file, with no value on the command
//! line. See `docs/PLAN.md` for the design and the threat model.

mod agent;
mod backend;
mod child;
mod cli;
mod cmd;
mod config;
mod display;
mod error;
mod r#gen;
mod git;
#[cfg(target_os = "linux")]
mod handoff;
mod harden;
mod lock;
mod logging;
mod manifest;
mod mask;
mod name;
mod paths;
mod pin;
mod report;
mod secret;
mod signals;
mod testhook;
mod tools;
mod trust;
mod tty;
mod wire;

use std::process::ExitCode;

use clap::CommandFactory;

use crate::cli::{Cli, Command};
use crate::cmd::run::Ended;
use crate::cmd::{Ctx, GenerateArgs, StoreArgs, parse_name};
use crate::error::Error;
use crate::name::Name;

fn main() -> ExitCode {
    // Before any input is read (PLAN 8.5).
    let hardened = harden::harden();
    harden::install_panic_hook();
    logging::init();

    let cli = match cli::parse(std::env::args_os()) {
        Ok(cli) => cli,
        Err(outcome) => {
            let code = outcome.exit_code();
            tracing::debug!(exit_code = code, "cli parse exited early");
            return ExitCode::from(code);
        }
    };
    let command_name = cli.command.name();
    tracing::debug!(
        command = command_name,
        store = cli.store.as_deref().unwrap_or("<default>"),
        quiet = cli.quiet,
        no_core_dumps = hardened.no_core_dumps,
        not_dumpable = hardened.not_dumpable,
        "dispatching command"
    );
    if !cli.quiet {
        for warning in hardened.warnings() {
            tracing::warn!(warning, "process hardening warning");
            eprintln!("secrit: warning: {warning}");
        }
    }
    match dispatch(cli, hardened) {
        Ok(Ended::Code(code)) => {
            tracing::debug!(command = command_name, exit_code = code, "command finished");
            ExitCode::from(code)
        }
        Ok(Ended::Signal(sig)) => {
            tracing::debug!(
                command = command_name,
                signal = sig,
                "command ended by signal"
            );
            // `run`: CMD ended by a signal, so secrit ends by it too (T45).
            signals::die_by(sig);
            ExitCode::from(u8::try_from(128 + sig).unwrap_or(1))
        }
        Err(e) => {
            let exit = e.exit();
            tracing::debug!(
                command = command_name,
                exit_code = exit.code(),
                error = ?e,
                "command failed"
            );
            eprintln!("secrit: {e}");
            ExitCode::from(exit.code())
        }
    }
}

fn completions(shell: cli::CompletionShell) {
    clap_complete::generate(
        clap_complete::Shell::from(shell),
        &mut Cli::command(),
        "secrit",
        &mut std::io::stdout(),
    );
}

fn backend_kind(b: cli::InitBackend) -> config::BackendKind {
    match b {
        cli::InitBackend::Sops => config::BackendKind::Sops,
        cli::InitBackend::Pass => config::BackendKind::Pass,
        cli::InitBackend::SecretService => config::BackendKind::SecretService,
        cli::InitBackend::Keychain => config::BackendKind::Keychain,
    }
}

fn gen_charset(c: cli::GenerateCharset) -> r#gen::Charset {
    match c {
        cli::GenerateCharset::Alnum => r#gen::Charset::Alnum,
        cli::GenerateCharset::AlnumSymbols => r#gen::Charset::AlnumSymbols,
        cli::GenerateCharset::Hex => r#gen::Charset::Hex,
        cli::GenerateCharset::Base64url => r#gen::Charset::Base64url,
    }
}

/// `secrit store`: the argv check and the name rules come before the
/// config (PLAN 4.1, step 1).
fn store_command(
    args: &StoreArgs,
    ctx_for: impl FnOnce(&Name) -> Result<Ctx, Error>,
) -> Result<(), Error> {
    cmd::store::check_argv(args)?;
    let name = parse_name(&args.name)?;
    cmd::store::run(&ctx_for(&name)?, &name, args)
}

/// `secrit generate`: the name and generation parameters are checked before
/// the config loads, so invalid names and weak specs fail fast.
fn generate_command(
    args: &GenerateArgs,
    ctx_for: impl FnOnce(&Name) -> Result<Ctx, Error>,
) -> Result<(), Error> {
    let name = parse_name(&args.name)?;
    let spec = cmd::generate::check_spec(args)?;
    cmd::generate::run(&ctx_for(&name)?, &name, args, spec)
}

/// `secrit run`: the command line and the agent rules come before the
/// config, so the plan is checked before `load` reads it.
fn run_command(
    args: cmd::run::RunArgs,
    load: impl FnOnce() -> Result<Ctx, Error>,
) -> Result<Ended, Error> {
    let plan = cmd::run::check(args)?;
    cmd::run::run(&load()?, &plan)
}

fn run_named(
    raw: &str,
    ctx_for: impl FnOnce(&Name) -> Result<Ctx, Error>,
    run: impl FnOnce(&Ctx, &Name) -> Result<(), Error>,
) -> Result<(), Error> {
    let name = parse_name(raw)?;
    run(&ctx_for(&name)?, &name)
}

fn dispatch(cli: Cli, hardened: harden::HardenReport) -> Result<Ended, Error> {
    let Cli {
        config,
        store,
        quiet,
        command,
    } = cli;
    // Inside a critical section INT, TERM, HUP and QUIT only set a flag that
    // the wait polls; elsewhere they keep their default action (PLAN 8.1,
    // step 8).
    signals::defer().map_err(|source| Error::SignalSetup { source })?;
    let ctx = || Ctx::load(config.as_deref(), store.as_deref(), quiet);
    // The name rules of the grammar run before the config; the store's own
    // rules for NAME run after it loads (v0.2 plan 5.4).
    let ctx_for = |name: &Name| -> Result<Ctx, Error> {
        let ctx = ctx()?;
        ctx.check_name(name)?;
        Ok(ctx)
    };
    if let Command::Run {
        file,
        env,
        pristine,
        no_mask,
        command,
    } = command
    {
        return run_command(
            cmd::run::RunArgs {
                file,
                env,
                pristine,
                no_mask,
                command,
            },
            ctx,
        );
    }
    dispatch_simple(
        command,
        config.as_deref(),
        store.as_deref(),
        quiet,
        hardened,
        ctx,
        ctx_for,
    )
    .map(|()| Ended::Code(0))
}

fn dispatch_simple(
    command: Command,
    config: Option<&std::path::Path>,
    store: Option<&str>,
    quiet: bool,
    hardened: harden::HardenReport,
    ctx: impl FnOnce() -> Result<Ctx, Error>,
    ctx_for: impl FnOnce(&Name) -> Result<Ctx, Error>,
) -> Result<(), Error> {
    match command {
        Command::Store {
            name,
            replace,
            yes,
            multiline,
            raw,
            binary,
            extra,
        } => store_command(
            &StoreArgs {
                name,
                replace,
                yes,
                multiline,
                raw,
                binary,
                extra,
            },
            ctx_for,
        ),
        Command::Generate {
            name,
            length,
            charset,
            strict,
            bytes,
            replace,
            yes,
            allow_weak,
        } => generate_command(
            &GenerateArgs {
                name,
                length,
                charset: gen_charset(charset),
                strict,
                bytes,
                replace,
                yes,
                allow_weak,
            },
            ctx_for,
        ),
        Command::Get { name, stdout } => {
            run_named(&name, ctx_for, |c, n| cmd::get::run(c, n, stdout))
        }
        Command::Ls { json } => cmd::ls::run(&ctx()?, json),
        Command::Rm { name, yes } => run_named(&name, ctx_for, |c, n| cmd::rm::run(c, n, yes)),
        cmd @ Command::Init { .. } => dispatch_init(cmd, config, store, quiet),
        Command::Sign => cmd::sign::run(config, store, quiet),
        cmd @ Command::Seal { .. } => dispatch_seal(cmd, config, store, quiet),
        Command::Doctor { json } => cmd::doctor::run(config, store, json, quiet, hardened),
        Command::Wire {
            name,
            owner,
            format,
            user,
        } => run_named(&name, ctx_for, |c, n| {
            wire::run(
                c,
                n,
                wire::WireArgs {
                    owner: owner.as_deref(),
                    format,
                    user,
                },
            )
        }),
        Command::Completions { shell } => {
            completions(shell);
            Ok(())
        }
        Command::Run { .. } => unreachable!("handled in dispatch"),
    }
}

fn dispatch_init(
    command: Command,
    config: Option<&std::path::Path>,
    store: Option<&str>,
    quiet: bool,
) -> Result<(), Error> {
    let Command::Init {
        backend,
        pass_dir,
        sops_file,
        sops_dir,
        format,
        sops_config,
        age_key,
        write_sops_config,
        gated,
        identity_file,
        plugin_dir,
        host_recipient,
        backup_recipient,
        manifest_sign_key,
        manifest_verify_key,
        dry_run,
    } = command
    else {
        unreachable!("only called for Command::Init");
    };
    cmd::init::run(
        config,
        store,
        quiet,
        &cmd::init::InitArgs {
            backend: backend.map(backend_kind),
            pass_dir,
            sops_file,
            sops_dir,
            format,
            sops_config,
            age_key,
            write_sops_config,
            gated,
            identity_file,
            plugin_dir,
            host_recipient,
            backup_recipient,
            manifest_sign_key,
            manifest_verify_key,
            dry_run,
        },
    )
}

fn dispatch_seal(
    command: Command,
    config: Option<&std::path::Path>,
    store: Option<&str>,
    quiet: bool,
) -> Result<(), Error> {
    let Command::Seal {
        name,
        recipients,
        out,
        multiline,
        raw,
        binary,
        extra,
    } = command
    else {
        unreachable!("only called for Command::Seal");
    };
    cmd::seal::run(
        config,
        store,
        quiet,
        &cmd::seal::SealArgs {
            name,
            recipients,
            out,
            multiline,
            raw,
            binary,
            extra,
        },
    )
}
