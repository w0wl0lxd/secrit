//! Kubernetes `kubectl create secret` wire target (v0.2 plan 5.7).

use crate::cmd::{Ctx, shell_word};
use crate::name::Name;

use super::{env_var_name, secrit_invocation};

/// Emit a `secrit run --file` command that mounts the secret in a sealed
/// memfd and feeds it to `kubectl create secret generic --from-file`.
#[must_use]
pub(crate) fn render(ctx: &Ctx, name: &Name) -> String {
    let var = env_var_name(name.as_str());
    let key = name.as_str().replace('/', "_");
    let cmd = secrit_invocation(ctx);
    let mapping = shell_word(&format!("{var}={name}"));
    let inner = format!("kubectl create secret generic SECRET --from-file={key}=\"${var}\"");
    format!(
        "{cmd} run --file {mapping} -- sh -c {}\n",
        shell_word(&inner)
    )
}
