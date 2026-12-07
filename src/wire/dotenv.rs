//! Print-only `dotenv` wire target (v0.2 plan 5.7). Writes no file and
//! prints no value.

use crate::backend::WireSource;
use crate::backend::sops::SopsFormat;
use crate::cmd::{Ctx, shell_path, shell_word};
use crate::name::Name;

use super::{env_var_name, secrit_invocation};

/// On a dotenv sops store, print `sops exec-env FILE 'CMD'`; on any other
/// store, print a `secrit run --env VAR=NAME -- CMD` line.
#[must_use]
pub(crate) fn render(ctx: &Ctx, name: &Name) -> String {
    if let Some(WireSource::WholeSopsFile {
        file,
        format: SopsFormat::Dotenv,
    }) = ctx.backend.wire_source(name)
    {
        return format!("sops exec-env {} 'CMD'\n", shell_path(&file));
    }
    let var = env_var_name(name.as_str());
    let cmd = secrit_invocation(ctx);
    let mapping = shell_word(&format!("{var}={name}"));
    format!("{cmd} run --env {mapping} -- CMD\n")
}
