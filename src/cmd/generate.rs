//! `secrit generate NAME` (PLAN-v0.2 section 7.2, T46).
//!
//! Generates a random secret in memory using unbiased rejection sampling from
//! the OS CSPRNG, passes it through the same pre-checks, write gate, and
//! `put` protocol as `store`, and prints only the name, count, and approximate
//! entropy to stderr — never the generated value.

use super::rm::NO_BACKUP;
use super::{Ctx, Gated, GenerateArgs};
use crate::backend::{BackendError, PutMode, ValueKind, WireSource};
use crate::display::escape_path;
use crate::error::Error;
use crate::r#gen::{DEFAULT_LENGTH, GenError, Spec, generate as gen_secret, validate_spec};
use crate::name::Name;

/// Validate the generation spec before loading the config or touching any
/// backend, so weak or invalid parameters fail fast with the right exit code.
pub fn check_spec(args: &GenerateArgs) -> Result<Spec, Error> {
    let spec = if let Some(count) = args.bytes {
        Spec::Bytes { count }
    } else {
        Spec::Chars {
            length: args.length.unwrap_or(DEFAULT_LENGTH),
            charset: args.charset,
            strict: args.strict,
        }
    };
    validate_spec(spec, args.allow_weak).map_err(gen_error)?;
    Ok(spec)
}

fn gen_error(err: GenError) -> Error {
    match err {
        GenError::ZeroLength | GenError::TooLarge | GenError::StrictTooShort { .. } => {
            Error::Usage(err.to_string())
        }
        GenError::Weak { .. } => Error::Refused(err.to_string()),
        GenError::RngFailed | GenError::StrictExhausted => Error::Failed(err.to_string()),
    }
}

pub fn run(ctx: &Ctx, name: &Name, args: &GenerateArgs, spec: Spec) -> Result<(), Error> {
    let put_mode = if args.replace {
        PutMode::Replace
    } else {
        PutMode::CreateOnly
    };
    let value_kind = if spec.is_binary() {
        ValueKind::Binary
    } else {
        ValueKind::Text
    };
    ctx.backend.check_put(name, put_mode, value_kind)?;
    let create_recipients = ctx.backend.create_recipients();
    let no_backup_replace = put_mode == PutMode::Replace
        && !ctx.backend.capabilities().backups
        && ctx.backend.exists(name)?;

    let gated = super::write_gate(
        |agent| {
            let skip = if args.yes {
                "--yes does not skip this question when an agent runs secrit.\n"
            } else {
                ""
            };
            let note = if no_backup_replace {
                format!(" {NO_BACKUP}.")
            } else {
                String::new()
            };
            let recips = match &create_recipients {
                Some(r) if !r.is_empty() => format!(" Recipients: {}.", r.join(", ")),
                _ => String::new(),
            };
            format!(
                "{skip}an agent runs secrit ({agent}).{note}{recips} To generate '{name}' in {}, type the name: ",
                ctx.backend.location()
            )
        },
        name.as_str(),
    )?;

    let mut write_mode = put_mode;
    let mut no_backup = false;
    if put_mode == PutMode::Replace && !ctx.backend.capabilities().backups {
        if no_backup_replace {
            if gated == Gated::Open {
                confirm_replace(ctx, name, args.yes)?;
            }
            no_backup = true;
        } else if !args.yes || gated == Gated::Confirmed {
            write_mode = PutMode::CreateOnly;
        }
    }

    let value = gen_secret(spec, args.allow_weak).map_err(gen_error)?;
    tracing::info!(
        store = %ctx.store.name,
        backend = ctx.backend.kind().name(),
        name = %name,
        replace = args.replace,
        binary = spec.is_binary(),
        "writing generated secret to backend"
    );
    let written = ctx.backend.put(name, &value, write_mode);
    drop(value);

    let report = match written {
        Err(BackendError::Exists { .. }) if write_mode != put_mode => {
            let yes = if gated == Gated::Confirmed {
                ""
            } else {
                ", or pass --yes"
            };
            return Err(Error::Refused(format!(
                "'{name}' appeared while secrit waited; nothing was replaced. {} keeps no backup, so run the command again to confirm the replace{yes}",
                ctx.backend.location()
            )));
        }
        r => r?,
    };
    report_success(ctx, name, spec, &report, write_mode, no_backup);
    Ok(())
}

fn report_success(
    ctx: &Ctx,
    name: &Name,
    spec: Spec,
    report: &crate::backend::WriteReport,
    write_mode: PutMode,
    no_backup: bool,
) {
    if let Some(b) = &report.backup {
        ctx.status(&format!("backup of the old file: {}", escape_path(b)));
    }
    let (count, unit) = spec.count_and_unit();
    let bits = spec.approx_bits();
    ctx.status(&format!("stored {name} ({count} {unit}, ~{bits} bits)"));
    if no_backup {
        ctx.status(NO_BACKUP);
    } else if write_mode == PutMode::Replace && !ctx.backend.capabilities().backups {
        ctx.status("secrit keeps no backup of a value that a replace overwrites");
    }
    ctx.commit_hint(name, "Store");
    let wired = matches!(
        ctx.backend.wire_source(name),
        Some(WireSource::SopsFile { .. })
    );
    if ctx.store.wire_hint && wired {
        ctx.status(&format!(
            "run 'secrit wire {name}' to expose it at /run/secrets/{name}"
        ));
    }
}

fn confirm_replace(ctx: &Ctx, name: &Name, yes: bool) -> Result<(), Error> {
    if yes {
        return Ok(());
    }
    let question = format!(
        "replace {name} in {}? {NO_BACKUP}. [y/N] ",
        ctx.backend.location()
    );
    if crate::tty::confirm_yes(&question)? {
        Ok(())
    } else {
        Err(Error::Failed("not replaced".into()))
    }
}
