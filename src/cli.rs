//! The command line (PLAN section 4). Parse errors are sanitised: clap echoes
//! the offending argument, and that argument may be a secret (T2).

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};

use crate::backend::sops::SopsFormat;
use crate::error::Exit;

/// The fixed message for a value on the command line. It never repeats the
/// argument text.
pub const ARGV_VALUE_MESSAGE: &str = "a value on the command line is already in shell history and /proc; rotate it, then pipe or type the value";

#[allow(clippy::doc_markdown, reason = "doc comments are clap help text")]
#[derive(Debug, Parser)]
#[command(
    name = "secrit",
    version,
    long_version = long_version(),
    about = "Store secrets in a sops + age file, with no value on the command line",
    propagate_version = true
)]
pub struct Cli {
    /// Config file [default: $SECRIT_CONFIG, then $XDG_CONFIG_HOME/secrit/config.toml, then ~/.config/secrit/config.toml]
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// A store from the config [default: default_store]
    #[arg(long, global = true, value_name = "NAME")]
    pub store: Option<String>,

    /// Print errors only
    #[arg(short, long, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[allow(clippy::doc_markdown, reason = "doc comments are clap help text")]
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Store a secret read from a no-echo prompt or from stdin
    Store {
        /// The secret name: A-Z, a-z, 0-9, '.', '_' and '-', at most 128 bytes
        name: String,
        /// Overwrite an existing secret (a sops store keeps a ciphertext backup; a Secret Service store keeps none and asks first)
        #[arg(long)]
        replace: bool,
        /// With --replace on a store that keeps no backup: do not ask for confirmation
        #[arg(long, requires = "replace")]
        yes: bool,
        /// Allow newlines; a terminal reads until a line that holds only '.'
        #[arg(long)]
        multiline: bool,
        /// Keep piped bytes exactly, including a trailing newline (implies --multiline)
        #[arg(long)]
        raw: bool,
        /// Store raw binary bytes up to 64 KiB from stdin (pipe or file only; needs a binary-capable store)
        #[arg(long, conflicts_with_all = ["multiline", "raw"])]
        binary: bool,
        /// Caught only to refuse it: values never go on the command line.
        #[arg(hide = true, num_args = 0.., trailing_var_arg = true)]
        extra: Vec<OsString>,
    },
    /// Generate a random secret and store it without printing the value
    Generate {
        /// The secret name: A-Z, a-z, 0-9, '.', '_' and '-', at most 128 bytes
        name: String,
        /// Number of characters to generate [default: 32]
        #[arg(long, value_name = "N", conflicts_with = "bytes")]
        length: Option<usize>,
        /// Character set for text secrets
        #[arg(
            long,
            value_enum,
            default_value_t = GenerateCharset::Alnum,
            conflicts_with = "bytes"
        )]
        charset: GenerateCharset,
        /// Redraw until every character class of the charset appears
        #[arg(long, conflicts_with = "bytes")]
        strict: bool,
        /// Generate N raw random bytes (needs a binary-capable store)
        #[arg(long, value_name = "N")]
        bytes: Option<usize>,
        /// Overwrite an existing secret (a sops store keeps a ciphertext backup; a Secret Service store keeps none and asks first)
        #[arg(long)]
        replace: bool,
        /// With --replace on a store that keeps no backup: do not ask for confirmation
        #[arg(long, requires = "replace")]
        yes: bool,
        /// Allow secrets with fewer than 128 bits of entropy
        #[arg(long)]
        allow_weak: bool,
    },
    /// Show a secret on the alternate screen, or write it to a pipe with --stdout
    Get {
        /// The secret name
        name: String,
        /// Write the exact value to stdout; refused when stdout is a terminal, or a file that group or others can read
        #[arg(long)]
        stdout: bool,
    },
    /// List secret names without decrypting anything
    Ls {
        /// Print a JSON array
        #[arg(long)]
        json: bool,
    },
    /// Remove a secret (a sops store keeps a ciphertext backup; a Secret Service store keeps none)
    Rm {
        /// The secret name
        name: String,
        /// Do not ask y/N; under an agent the name must still be typed on the terminal
        #[arg(long)]
        yes: bool,
    },
    /// Set up a machine: age key, sops file, config (never overwrites)
    Init {
        /// The backend of the store [default: the store's backend in the config, else sops]
        #[arg(long, value_enum)]
        backend: Option<InitBackend>,
        /// pass: the password-store directory to check (it must hold a .gpg-id)
        #[arg(long, value_name = "PATH")]
        pass_dir: Option<PathBuf>,
        /// The sops file to create [default: the store file from the config]
        #[arg(long, value_name = "PATH")]
        sops_file: Option<PathBuf>,
        /// The sops directory to create for binary or yaml-dir stores [default: the store dir from the config]
        #[arg(long, value_name = "PATH", conflicts_with = "sops_file")]
        sops_dir: Option<PathBuf>,
        /// The sops store format [default: the config, else json for a .json file, dotenv for a .env file, ini for an .ini file, else yaml]
        #[arg(long, value_enum)]
        format: Option<SopsFormat>,
        /// The .sops.yaml to use [default: the nearest one upward from the sops file]
        #[arg(long, value_name = "PATH")]
        sops_config: Option<PathBuf>,
        /// The age key file [default: the config, else $XDG_CONFIG_HOME/sops/age/keys.txt]
        #[arg(long, value_name = "PATH")]
        age_key: Option<PathBuf>,
        /// Create a .sops.yaml when none exists (never edits one)
        #[arg(long)]
        write_sops_config: bool,
        /// Set up a gated yaml-dir store (v0.2 plan 6.7.9); needs --identity-file, --host-recipient, --backup-recipient, --plugin-dir and --sops-dir
        #[arg(long)]
        gated: bool,
        /// Gated store: plugin identity stub file (generated with 'age-plugin-yubikey --generate')
        #[arg(long, value_name = "PATH", requires = "gated")]
        identity_file: Option<PathBuf>,
        /// Gated store: directory holding age-plugin-* executables
        #[arg(long, value_name = "PATH", requires = "gated")]
        plugin_dir: Option<PathBuf>,
        /// Gated store: root-only host age recipient used by sops-nix at boot (never a plain user key)
        #[arg(long, value_name = "RECIPIENT", requires = "gated")]
        host_recipient: Option<String>,
        /// Gated store: required backup age recipient (6.7.2 rule 8; no --no-backup)
        #[arg(long, value_name = "RECIPIENT", requires = "gated")]
        backup_recipient: Option<String>,
        /// Gated store: SSH signing key file used to sign MANIFEST (optional; required to sign initial manifest)
        #[arg(long, value_name = "PATH", requires = "gated")]
        manifest_sign_key: Option<PathBuf>,
        /// Gated store: SSH public key or allowed-signers line placed in the root pin's manifest_verify_key
        #[arg(long, value_name = "KEY", requires = "gated")]
        manifest_verify_key: Option<String>,
        /// Print the plan and change nothing
        #[arg(long)]
        dry_run: bool,
    },
    /// Sign the manifest of a gated yaml-dir store (one signing touch)
    Sign,
    /// Encrypt one per-name YAML file from stdin to explicit recipients (no key, no tty, no touch)
    Seal {
        /// The secret name: one segment (A-Z, a-z, 0-9, '.', '_' and '-', at most 128 bytes)
        name: String,
        /// File of age recipients (one per line; '#' starts a comment). Overrides the store's root pin.
        #[arg(long, value_name = "FILE")]
        recipients: Option<PathBuf>,
        /// Write ciphertext to a new file (O_EXCL, mode 0600, never overwrites); default: stdout
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Allow newlines in the value read from stdin
        #[arg(long)]
        multiline: bool,
        /// Keep piped bytes exactly, including a trailing newline (implies --multiline)
        #[arg(long)]
        raw: bool,
        /// Refused on seal (binary files have no name binding; exit 3)
        #[arg(long, conflicts_with_all = ["multiline", "raw"])]
        binary: bool,
        /// Caught only to refuse it: values never go on the command line.
        #[arg(hide = true, num_args = 0.., trailing_var_arg = true)]
        extra: Vec<OsString>,
    },
    /// Check the setup; read-only, decrypts nothing
    Doctor {
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Print consumer wiring for a secret (sops-nix, home-manager, systemd, compose, k8s, dotenv); changes nothing
    Wire {
        /// The secret name
        name: String,
        /// The owner of /run/secrets/NAME for nix/systemd [default: the current user]
        #[arg(long, value_name = "USER")]
        owner: Option<String>,
        /// The output form
        #[arg(long, value_enum, default_value_t = WireFormat::Nix)]
        format: WireFormat,
        /// With --format systemd-creds: emit the per-user form (systemd 256+)
        #[arg(long)]
        user: bool,
    },
    /// Run a command with secrets in sealed memfds (--file) or in its environment (--env); its output is masked
    Run {
        /// Put the value of NAME in a sealed memfd and set VAR=/dev/fd/N (Linux)
        #[arg(long = "file", value_name = "VAR=NAME")]
        file: Vec<String>,
        /// Set VAR to the value of NAME; refused when an agent is detected
        #[arg(long = "env", value_name = "VAR=NAME")]
        env: Vec<String>,
        /// Start CMD with only the --file and --env variables
        #[arg(long)]
        pristine: bool,
        /// Do not mask the output: secrit replaces itself with CMD; refused when an agent is detected
        #[arg(long)]
        no_mask: bool,
        /// The command and its arguments, after '--'
        #[arg(value_name = "CMD", required = true, last = true, num_args = 1..)]
        command: Vec<OsString>,
    },
    /// Print shell completions
    #[command(hide = true)]
    Completions {
        /// The shell
        shell: CompletionShell,
    },
}

impl Command {
    /// Static subcommand label for structured diagnostics (never contains user arguments).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Command::Store { .. } => "store",
            Command::Generate { .. } => "generate",
            Command::Get { .. } => "get",
            Command::Ls { .. } => "ls",
            Command::Rm { .. } => "rm",
            Command::Init { .. } => "init",
            Command::Sign => "sign",
            Command::Seal { .. } => "seal",
            Command::Doctor { .. } => "doctor",
            Command::Wire { .. } => "wire",
            Command::Run { .. } => "run",
            Command::Completions { .. } => "completions",
        }
    }
}

#[allow(clippy::doc_markdown, reason = "doc comments are clap help text")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum GenerateCharset {
    /// A-Z, a-z, 0-9 (62 symbols)
    Alnum,
    /// A-Z, a-z, 0-9 and printable ASCII symbols (94 symbols)
    AlnumSymbols,
    /// Lowercase hexadecimal 0-9, a-f (16 symbols)
    Hex,
    /// URL-safe base64 A-Z, a-z, 0-9, '-', '_' (64 symbols)
    Base64url,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WireFormat {
    /// A NixOS sops-nix `sops.secrets` stanza
    Nix,
    /// A home-manager sops-nix `sops.secrets` stanza
    Hm,
    /// A shell assignment: `NAME_FILE=/run/secrets/NAME`
    Env,
    /// A NixOS sops-nix stanza plus `LoadCredential=ID:/run/secrets/NAME`
    Systemd,
    /// A `systemd-creds encrypt` command plus `LoadCredentialEncrypted=ID`
    SystemdCreds,
    /// A Docker Compose `secrets:` block plus `secrit run --env ... -- docker compose up -d`
    Compose,
    /// A `secrit run --file` command piping to `kubectl create secret generic`
    K8s,
    /// Print-only dotenv wiring: `sops exec-env` for a dotenv store, else `secrit run --env`
    Dotenv,
}

impl WireFormat {
    /// The CLI spelling of this format, for error messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            WireFormat::Nix => "nix",
            WireFormat::Hm => "hm",
            WireFormat::Env => "env",
            WireFormat::Systemd => "systemd",
            WireFormat::SystemdCreds => "systemd-creds",
            WireFormat::Compose => "compose",
            WireFormat::K8s => "k8s",
            WireFormat::Dotenv => "dotenv",
        }
    }
}

#[allow(clippy::doc_markdown, reason = "doc comments are clap help text")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitBackend {
    /// A sops file with an age key
    Sops,
    /// A password-store directory, written with gpg
    Pass,
    /// A Secret Service collection on the session bus (gnome-keyring, KWallet, KeePassXC)
    SecretService,
    /// The macOS Keychain (macOS only)
    Keychain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Fish,
    Zsh,
}

/// `--version` text, built once (clap needs a `'static` string).
fn long_version() -> &'static str {
    static TEXT: OnceLock<String> = OnceLock::new();
    TEXT.get_or_init(crate::tools::long_version).as_str()
}

impl From<CompletionShell> for clap_complete::Shell {
    fn from(s: CompletionShell) -> Self {
        match s {
            CompletionShell::Bash => clap_complete::Shell::Bash,
            CompletionShell::Fish => clap_complete::Shell::Fish,
            CompletionShell::Zsh => clap_complete::Shell::Zsh,
        }
    }
}

/// What `parse` returns when it does not return a [`Cli`].
#[derive(Debug)]
pub enum ParseOutcome {
    /// Help or version was printed; exit 0.
    Printed,
    /// A usage error was reported without its argument text.
    Usage,
}

/// Parse `args`. Help and version print as usual. Any other error prints its
/// kind and the usage line only (T2).
pub fn parse<I, T>(args: I) -> Result<Cli, ParseOutcome>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match Cli::try_parse_from(args) {
        Ok(cli) => Ok(cli),
        Err(e) => match e.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                let _ = e.print();
                Err(ParseOutcome::Printed)
            }
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
                let _ = e.print();
                Err(ParseOutcome::Usage)
            }
            kind => {
                eprintln!("{}", sanitized_message(kind));
                Err(ParseOutcome::Usage)
            }
        },
    }
}

/// The message for a parse error. It holds no argument text.
#[must_use]
pub fn sanitized_message(kind: ErrorKind) -> String {
    let usage = Cli::command().render_usage().to_string();
    format!(
        "secrit: invalid command line ({kind:?}). The argument text is not shown, because it may hold a secret.\n{usage}\nRun 'secrit --help' or 'secrit <COMMAND> --help'."
    )
}

impl ParseOutcome {
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            ParseOutcome::Printed => 0,
            ParseOutcome::Usage => Exit::Usage.code(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn store_catches_extra_positionals() {
        let cli = Cli::try_parse_from(["secrit", "store", "N", "hunter2"]).unwrap();
        match cli.command {
            Command::Store { extra, .. } => assert_eq!(extra.len(), 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn sanitized_message_has_no_argument_text() {
        let err = Cli::try_parse_from(["secrit", "store", "N", "--value=hunter2"]).unwrap_err();
        // clap itself would echo the argument:
        let msg = sanitized_message(err.kind());
        assert!(!msg.contains("hunter2"));
        assert!(!msg.contains("--value"));
    }

    #[test]
    fn run_takes_the_command_after_a_double_dash() {
        let cli = Cli::try_parse_from([
            "secrit", "run", "--file", "A=a", "--env", "B=b", "--file", "C=c", "--", "cmd",
            "--file", "x",
        ])
        .unwrap();
        match cli.command {
            Command::Run {
                file, env, command, ..
            } => {
                assert_eq!(file, ["A=a", "C=c"]);
                assert_eq!(env, ["B=b"]);
                assert_eq!(command, ["cmd", "--file", "x"]);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(Cli::try_parse_from(["secrit", "run", "--file", "A=a", "cmd"]).is_err());
        assert!(Cli::try_parse_from(["secrit", "run", "--file", "A=a"]).is_err());
    }

    #[test]
    fn global_flags_work_after_the_subcommand() {
        let cli = Cli::try_parse_from(["secrit", "ls", "--store", "x", "-q"]).unwrap();
        assert_eq!(cli.store.as_deref(), Some("x"));
        assert!(cli.quiet);
    }

    #[test]
    fn seal_flags_and_extra_positional() {
        let cli = Cli::try_parse_from([
            "secrit",
            "seal",
            "db_pass",
            "--store",
            "vault",
            "--recipients",
            "/etc/r.txt",
            "--out",
            "/tmp/db_pass.yaml",
            "--raw",
        ])
        .unwrap();
        assert_eq!(cli.store.as_deref(), Some("vault"));
        assert!(matches!(
            cli.command,
            Command::Seal {
                ref name,
                recipients: Some(_),
                out: Some(_),
                multiline: false,
                raw: true,
                binary: false,
                ref extra,
            } if name == "db_pass" && extra.is_empty()
        ));

        // Extra positional value on argv is caught so seal refuses it cleanly.
        let cli = Cli::try_parse_from(["secrit", "seal", "N", "hunter2"]).unwrap();
        match cli.command {
            Command::Seal { extra, .. } => assert_eq!(extra.len(), 1),
            other => panic!("unexpected {other:?}"),
        }

        // --binary conflicts with --raw and --multiline.
        assert!(Cli::try_parse_from(["secrit", "seal", "N", "--binary", "--raw"]).is_err());
        assert!(Cli::try_parse_from(["secrit", "seal", "N", "--binary", "--multiline"]).is_err());
    }

    #[test]
    fn generate_flags_and_conflicts() {
        let cli = Cli::try_parse_from(["secrit", "generate", "tok"]).unwrap();
        match cli.command {
            Command::Generate {
                name,
                length,
                charset,
                strict,
                bytes,
                replace,
                yes,
                allow_weak,
            } => {
                assert_eq!(name, "tok");
                assert_eq!(length, None);
                assert_eq!(charset, GenerateCharset::Alnum);
                assert!(!strict);
                assert_eq!(bytes, None);
                assert!(!replace);
                assert!(!yes);
                assert!(!allow_weak);
            }
            other => panic!("unexpected {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "secrit",
            "generate",
            "tok",
            "--length",
            "24",
            "--charset",
            "alnum-symbols",
            "--strict",
            "--replace",
            "--yes",
            "--allow-weak",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Generate {
                length: Some(24),
                charset: GenerateCharset::AlnumSymbols,
                strict: true,
                replace: true,
                yes: true,
                allow_weak: true,
                ..
            }
        ));

        let cli = Cli::try_parse_from(["secrit", "generate", "key", "--bytes", "32"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Generate {
                bytes: Some(32),
                ..
            }
        ));

        // --bytes conflicts with --length, --charset, and --strict.
        assert!(
            Cli::try_parse_from(["secrit", "generate", "k", "--bytes", "32", "--length", "16"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "secrit",
                "generate",
                "k",
                "--bytes",
                "32",
                "--charset",
                "hex"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["secrit", "generate", "k", "--bytes", "32", "--strict"]).is_err()
        );
        // --yes requires --replace.
        assert!(Cli::try_parse_from(["secrit", "generate", "k", "--yes"]).is_err());
    }
}
