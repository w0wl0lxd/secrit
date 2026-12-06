//! Home Manager `sops-nix` wire target (v0.2 plan 5.7).

use std::path::Path;

use crate::name::Name;

use super::Stanza;
use super::nix::sops_file_expr;

/// The sops-nix home-manager stanza. Home Manager user secrets have no
/// `owner` attribute (the user owns all of them), and user services that
/// read the rendered file should order after `sops-nix.service`.
#[must_use]
pub(crate) fn render(name: &Name, at: &Stanza<'_>, flake: Option<&Path>) -> String {
    let source = sops_file_expr(at.file, flake);
    let key = at
        .key
        .map(|k| format!("  key = \"{k}\";\n"))
        .unwrap_or_default();
    format!(
        "sops.secrets.\"{name}\" = {{\n  sopsFile = {source}\n  format = \"{}\";\n{key}}};\n",
        at.format.sops_nix_format()
    )
}

/// Hint printed on stderr for user units that depend on the secret.
#[must_use]
pub(crate) fn unit_hint() -> &'static str {
    "in a user unit that reads this secret, add: After=sops-nix.service"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::sops::SopsFormat;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn hm_stanza_omits_owner_and_includes_format_and_key() {
        let plain = render(
            &name("gh-token"),
            &Stanza {
                file: Path::new("/etc/nixos/secrets/secrit.yaml"),
                format: SopsFormat::Yaml,
                key: None,
            },
            Some(Path::new("/etc/nixos")),
        );
        assert!(
            plain.starts_with("sops.secrets.\"gh-token\" = {\n"),
            "{plain}"
        );
        assert!(
            plain.contains("  sopsFile = ./secrets/secrit.yaml;"),
            "{plain}"
        );
        assert!(plain.contains("  format = \"yaml\";\n};\n"), "{plain}");
        assert!(!plain.contains("owner ="), "{plain}");

        let nested_name = name("a/b/c");
        let nested = render(
            &nested_name,
            &Stanza {
                file: Path::new("/s/x.json"),
                format: SopsFormat::Json,
                key: Some(&nested_name),
            },
            None,
        );
        assert!(
            nested.contains("  format = \"json\";\n  key = \"a/b/c\";\n};\n"),
            "{nested}"
        );
        assert!(!nested.contains("owner ="), "{nested}");
        assert!(unit_hint().contains("After=sops-nix.service"));
    }
}
