//! Shell environment file assignment wire target (`NAME_FILE=/run/secrets/NAME`,
//! PLAN 4.8, v0.2 plan 5.7).

use std::path::Path;

use crate::cmd::shell_path;
use crate::name::Name;

use super::env_var_name;

/// `NAME_FILE=/run/secrets/NAME`, with `NAME` made a shell variable name.
#[must_use]
pub(crate) fn render(name: &Name) -> String {
    let var = env_var_name(name.as_str());
    format!(
        "{var}_FILE={}\n",
        shell_path(&Path::new("/run/secrets").join(name.as_str()))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn env_lines_use_a_shell_name() {
        assert_eq!(
            render(&name("gh-token.v2")),
            "GH_TOKEN_V2_FILE=/run/secrets/gh-token.v2\n"
        );
        assert_eq!(render(&name("9x")), "_9X_FILE=/run/secrets/9x\n");
        // v0.2 plan 5.7: '/' maps to '_' like every other character.
        assert_eq!(render(&name("a/b")), "A_B_FILE=/run/secrets/a/b\n");
    }
}
