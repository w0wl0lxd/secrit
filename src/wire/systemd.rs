//! systemd (`LoadCredential=`) and `systemd-creds` (`LoadCredentialEncrypted=`)
//! wire targets (v0.2 plan 5.7).

use std::path::Path;

use crate::cmd::{Ctx, shell_path, shell_word};
use crate::name::Name;

use super::{Stanza, cred_id, nix, secrit_invocation};

/// `systemd` format: the NixOS sops-nix stanza plus a `LoadCredential=`
/// line pointing at `/run/secrets/<NAME>`. Credential IDs cannot contain
/// `/`, so segments are joined with `_` (v0.2 plan 5.7).
#[must_use]
pub(crate) fn render(name: &Name, at: &Stanza<'_>, flake: Option<&Path>, owner: &str) -> String {
    let stanza = nix::render(name, at, flake, owner);
    let id = cred_id(name.as_str());
    let path = shell_path(&Path::new("/run/secrets").join(name.as_str()));
    format!("{stanza}\n[Service]\nLoadCredential={id}:{path}\n")
}

/// `systemd-creds` format: the `secrit get --stdout ... | systemd-creds encrypt`
/// command and the matching `LoadCredentialEncrypted=` line (v0.2 plan 5.7, V19).
/// With `user = true`, emits the per-user `--user` form (systemd 256+).
#[must_use]
pub(crate) fn render_creds(ctx: &Ctx, name: &Name, user: bool) -> String {
    let cmd = secrit_invocation(ctx);
    let id = cred_id(name.as_str());
    let quoted_name = shell_word(name.as_str());
    let quoted_id = shell_word(&id);
    if user {
        let dest = format!("$HOME/.config/credstore.encrypted/{id}");
        format!(
            "{cmd} get --stdout {quoted_name} | systemd-creds encrypt --user --name={quoted_id} - \"{dest}\"\n\n[Service]\nLoadCredentialEncrypted={id}\n"
        )
    } else {
        let dest = shell_path(&Path::new("/etc/credstore.encrypted").join(&id));
        format!(
            "{cmd} get --stdout {quoted_name} | sudo systemd-creds encrypt --name={quoted_id} - {dest}\n\n[Service]\nLoadCredentialEncrypted={id}\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::sops::SopsFormat;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn systemd_format_combines_nix_stanza_and_load_credential() {
        let n = name("a/b");
        let at = Stanza {
            file: Path::new("/etc/nixos/secrets/secrit.yaml"),
            format: SopsFormat::Yaml,
            key: Some(&n),
        };
        let out = render(&n, &at, Some(Path::new("/etc/nixos")), "svc");
        assert!(out.starts_with("sops.secrets.\"a/b\" = {\n"), "{out}");
        assert!(out.contains("  key = \"a/b\";\n"), "{out}");
        assert!(out.contains("  owner = \"svc\";\n};\n"), "{out}");
        assert!(
            out.ends_with("\n[Service]\nLoadCredential=a_b:/run/secrets/a/b\n"),
            "{out}"
        );
    }
}
