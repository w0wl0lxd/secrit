//! Docker Compose wire target (v0.2 plan 5.7, V20).

use crate::cmd::{Ctx, shell_word};
use crate::name::Name;

use super::{env_var_name, secrit_invocation};

/// Emit a Docker Compose `secrets:` block using `environment:` as the source
/// (mounted at `/run/secrets/<id>`) and the `secrit run --env` command that
/// feeds the variable to `docker compose up -d`.
#[must_use]
pub(crate) fn render(ctx: &Ctx, name: &Name) -> String {
    let var = env_var_name(name.as_str());
    let key = name.as_str().replace('/', "_");
    let cmd = secrit_invocation(ctx);
    let mapping = shell_word(&format!("{var}={name}"));
    format!(
        "secrets:\n  {key}:\n    environment: {var}\n\n{cmd} run --env {mapping} -- docker compose up -d\n"
    )
}
