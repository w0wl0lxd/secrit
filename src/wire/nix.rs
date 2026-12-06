//! NixOS `sops-nix` wire target (PLAN 4.8, v0.2 plan 5.7).

use std::fmt::Write as _;
use std::path::Path;

use crate::display::escape_path;
use crate::name::Name;

use super::Stanza;

/// Whether `s` can be written as a Nix path literal.
pub(crate) fn nix_path_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.ends_with('/')
        && !s.contains("//")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._+-".contains(c))
}

/// `s` as a Nix string literal. Nix has no `\xNN` escape, so a character
/// that must not reach the terminal raw (`display::is_unsafe`) is spliced in
/// from a JSON `\uNNNN` escape: the text stays printable and Nix still
/// evaluates it to the same path.
pub(crate) fn nix_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '$' => out.push_str("\\$"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if crate::display::is_unsafe(c) => {
                let _ = write!(
                    out,
                    "${{builtins.fromJSON ''\"\\u{:04x}\"''}}",
                    u32::from(c)
                );
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Format the `sopsFile = ...;` RHS for a NixOS or home-manager sops-nix
/// stanza, preferring a flake-relative path when `file` lives inside `flake`.
pub(crate) fn sops_file_expr(file: &Path, flake: Option<&Path>) -> String {
    let abs = file.to_string_lossy();
    let rel = flake
        .and_then(|f| file.strip_prefix(f).ok())
        .map(|r| format!("./{}", r.to_string_lossy()));
    match (rel, flake) {
        (Some(r), Some(f)) if nix_path_ok(&r) => format!(
            "{r}; # relative to {}; adjust it to the .nix file that holds this stanza",
            escape_path(f)
        ),
        _ if nix_path_ok(&abs) => {
            format!("{abs}; # absolute; pure flake evaluation needs a path inside the flake")
        }
        _ => format!(
            "{}; # absolute; pure flake evaluation needs a path inside the flake",
            nix_string(&abs)
        ),
    }
}

/// The NixOS sops-nix stanza. A nested name gets `key` with its segments
/// joined by `/`, which sops-nix reads as a nested key in a YAML or JSON
/// file; the secret appears at `/run/secrets/a/b`.
#[must_use]
pub(crate) fn render(name: &Name, at: &Stanza<'_>, flake: Option<&Path>, owner: &str) -> String {
    let source = sops_file_expr(at.file, flake);
    // A name holds no character that a Nix string must escape.
    let key = at
        .key
        .map(|k| format!("  key = \"{k}\";\n"))
        .unwrap_or_default();
    format!(
        "sops.secrets.\"{name}\" = {{\n  sopsFile = {source}\n  format = \"{}\";\n{key}  owner = \"{owner}\";\n}};\n",
        at.format.sops_nix_format()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::sops::SopsFormat;

    const YAML: SopsFormat = SopsFormat::Yaml;

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    fn stanza(
        name: &Name,
        file: &Path,
        format: SopsFormat,
        flake: Option<&Path>,
        owner: &str,
    ) -> String {
        let at = Stanza {
            file,
            format,
            key: None,
        };
        render(name, &at, flake, owner)
    }

    #[test]
    fn the_stanza_names_the_key_of_a_nested_name() {
        let n = name("a/b/c");
        let at = Stanza {
            file: Path::new("/s/x.yaml"),
            format: YAML,
            key: Some(&n),
        };
        let s = render(&n, &at, None, "u");
        assert!(s.starts_with("sops.secrets.\"a/b/c\" = {\n"), "{s}");
        assert!(
            s.contains("  format = \"yaml\";\n  key = \"a/b/c\";\n  owner = \"u\";\n};\n"),
            "{s}"
        );
        let plain = stanza(&name("a"), Path::new("/s/x.yaml"), YAML, None, "u");
        assert!(!plain.contains("key ="), "{plain}");
    }

    #[test]
    fn the_stanza_uses_a_flake_relative_path() {
        let s = stanza(
            &name("gh-token"),
            Path::new("/etc/nixos/secrets/secrit.yaml"),
            SopsFormat::Yaml,
            Some(Path::new("/etc/nixos")),
            "alice",
        );
        assert!(s.starts_with("sops.secrets.\"gh-token\" = {\n"), "{s}");
        assert!(
            s.contains("  sopsFile = ./secrets/secrit.yaml; # relative to /etc/nixos;"),
            "{s}"
        );
        assert!(
            s.contains("  format = \"yaml\";\n  owner = \"alice\";\n};\n"),
            "{s}"
        );
    }

    #[test]
    fn the_stanza_falls_back_to_an_absolute_path() {
        let s = stanza(&name("a"), Path::new("/s/x.yaml"), YAML, None, "u");
        assert!(s.contains("sopsFile = /s/x.yaml; # absolute"), "{s}");
        let s = stanza(&name("a"), Path::new("/s p/${x}.yaml"), YAML, None, "u");
        assert!(
            s.contains("sopsFile = \"/s p/\\${x}.yaml\"; # absolute"),
            "{s}"
        );
        let s = stanza(
            &name("a"),
            Path::new("/f/s p.yaml"),
            YAML,
            Some(Path::new("/f")),
            "u",
        );
        assert!(s.contains("sopsFile = \"/f/s p.yaml\";"), "{s}");
    }

    #[test]
    fn the_stanza_escapes_control_characters() {
        let s = stanza(
            &name("a"),
            Path::new("/s/a\u{1b}]0;x\u{7}\u{202e}b.yaml"),
            YAML,
            None,
            "u",
        );
        assert!(!s.chars().any(|c| c != '\n' && c.is_control()), "{s:?}");
        assert!(!s.contains('\u{202e}'), "{s:?}");
        assert!(
            s.contains(
                "sopsFile = \"/s/a${builtins.fromJSON ''\"\\u001b\"''}]0;x${builtins.fromJSON ''\"\\u0007\"''}${builtins.fromJSON ''\"\\u202e\"''}b.yaml\"; # absolute"
            ),
            "{s}"
        );
    }

    #[test]
    fn the_stanza_names_the_format() {
        for format in SopsFormat::ALL {
            let s = stanza(&name("a"), Path::new("/s/x"), format, None, "u");
            let want = format!("  format = \"{}\";\n", format.name());
            assert!(s.contains(&want), "{s}");
        }
        let s = stanza(
            &name("a"),
            Path::new("/s/x.json"),
            SopsFormat::Json,
            None,
            "u",
        );
        assert!(s.contains("  format = \"json\";\n"), "{s}");
        let bin = stanza(
            &name("cert"),
            Path::new("/etc/nixos/secrets/blobs/cert.bin"),
            SopsFormat::Binary,
            Some(Path::new("/etc/nixos")),
            "u",
        );
        assert!(
            bin.contains("  sopsFile = ./secrets/blobs/cert.bin;"),
            "{bin}"
        );
        assert!(bin.contains("  format = \"binary\";\n"), "{bin}");
        let yd = stanza(
            &name("tok"),
            Path::new("/etc/nixos/vault/tok.yaml"),
            SopsFormat::YamlDir,
            Some(Path::new("/etc/nixos")),
            "u",
        );
        assert!(yd.contains("  sopsFile = ./vault/tok.yaml;"), "{yd}");
        assert!(yd.contains("  format = \"yaml\";\n"), "{yd}");
    }
}
