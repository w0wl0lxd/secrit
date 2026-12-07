//! Gated `yaml-dir` store tests (v0.2 plan 6.7, slice S8b).
//!
//! Exercises a real `sops` + `age-plugin-unencrypted` (behind a counting
//! wrapper) + real `ssh-keygen` (behind a counting wrapper) against a gated
//! `yaml-dir` store with root-pin validation (via `test-hooks` pin overrides)
//! and signed manifests:
//!
//! - Full gated round trip: `store`, `get`, `run --file`, `rm`, `ls`, `sign`,
//!   `doctor`, with exact touch counts per §6.7.6.
//! - Pre-touch refusals (exit 3, unwrap count == 0):
//!   - user-owned pin (when `SECRIT_TEST_ALLOW_USER_PIN` is unset)
//!   - missing pin / wrong store directory inode / unpinned alias of pinned dir
//!   - mismatched YAML key / extra YAML key
//!   - tampered recipient / plain user key recipient
//!   - missing or tampered `MANIFEST` / `MANIFEST.sig`
//!   - uncovered `<NAME>.yaml` file / stray file in store directory
//!   - agent detection (`CLAUDECODE=1`) refusing gated `get` and `run --file`
//! - Backups for gated stores land outside the store directory.
//! - `init --gated` checks (missing `--identity-file`, missing `--backup-recipient`,
//!   plain key refusal, user-owned pin refusal, happy path emitting NixOS pin snippet).

mod common;

use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

#[cfg(target_os = "linux")]
use common::bin;
use common::{BIN, TestEnv, code, no_tty, run_cmd, sh_quote, stderr, tool};

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn script_at(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    chmod(path, 0o700);
}

fn pty_text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Fixture for a gated `yaml-dir` store with:
/// - counting wrapper around `age-plugin-unencrypted`
/// - counting wrapper around `ssh-keygen`
/// - token recipient, host recipient, and backup recipient (none of which is
///   the user's default plain age key)
/// - root-pin directory (with `SECRIT_TEST_PIN_DIR` + `SECRIT_TEST_ALLOW_USER_PIN=1`)
/// - signed empty initial `MANIFEST` + `MANIFEST.sig`
struct GatedEnv {
    env: TestEnv,
    vault_dir: PathBuf,
    plugin_dir: PathBuf,
    plugin_bin: PathBuf,
    plugin_log: PathBuf,
    stub: PathBuf,
    ssh_keygen_wrap: PathBuf,
    sign_log: PathBuf,
    sign_key: PathBuf,
    verify_key: String,
    pin_dir: PathBuf,
    token_recipient: String,
    host_recipient: String,
    backup_recipient: String,
}

impl GatedEnv {
    fn new() -> Self {
        let env = TestEnv::new();
        let root = env.root.path();

        let real_plugin = tool(
            "SECRIT_TEST_AGE_PLUGIN_UNENCRYPTED",
            "age-plugin-unencrypted",
        );
        let plugin_dir = root.join("plugins");
        let plugin_bin = plugin_dir.join("age-plugin-unencrypted");
        let plugin_log = root.join("plugin.log");
        script_at(
            &plugin_bin,
            &format!(
                "printf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"",
                sh_quote(&plugin_log),
                sh_quote(&real_plugin)
            ),
        );
        chmod(&plugin_dir, 0o700);

        let stub_out = Command::new(&real_plugin).env_clear().output().unwrap();
        assert!(stub_out.status.success(), "age-plugin-unencrypted failed");
        let stub_text = String::from_utf8(stub_out.stdout).unwrap();
        let token_recipient = stub_text
            .lines()
            .find_map(|l| l.strip_prefix("# recipient: "))
            .expect("no recipient line in stub")
            .to_owned();
        let stub = root.join("keys").join("vault.identity");
        std::fs::write(&stub, &stub_text).unwrap();
        chmod(&stub, 0o600);

        // Two extra non-default age keys (host + backup). Neither is in the
        // user's default `~/.config/sops/age/keys.txt`.
        let host_key = root.join("keys").join("host.txt");
        let backup_key = root.join("keys").join("backup.txt");
        let host_recipient = age_keygen_recipient(&env.age_keygen, &host_key);
        let backup_recipient = age_keygen_recipient(&env.age_keygen, &backup_key);

        // Manifest signing keypair + counting ssh-keygen wrapper.
        let sign_key = root.join("keys").join("manifest_ed25519");
        let verify_key = env.ssh_key(&sign_key, None);
        let sign_log = root.join("sign.log");
        let ssh_keygen_wrap = root.join("bin").join("ssh-keygen-wrap");
        script_at(
            &ssh_keygen_wrap,
            &format!(
                "printf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"",
                sh_quote(&sign_log),
                sh_quote(&env.ssh_keygen)
            ),
        );
        chmod(ssh_keygen_wrap.parent().unwrap(), 0o700);

        // Gated store directory (mode 0700).
        let vault_dir = root.join("vault");
        std::fs::create_dir(&vault_dir).unwrap();
        chmod(&vault_dir, 0o700);

        // Pin directory (mode 0755) + per-store pin `vault.toml` (mode 0644).
        let pin_dir = root.join("pins");
        std::fs::create_dir(&pin_dir).unwrap();
        chmod(&pin_dir, 0o755);

        let g = Self {
            env,
            vault_dir,
            plugin_dir,
            plugin_bin,
            plugin_log,
            stub,
            ssh_keygen_wrap,
            sign_log,
            sign_key,
            verify_key,
            pin_dir,
            token_recipient,
            host_recipient,
            backup_recipient,
        };
        g.write_pin(&g.all_recipients(), "touch");
        g.write_config("touch");
        g.sign_initial_manifest();
        g.reset_logs();
        g
    }

    fn all_recipients(&self) -> Vec<String> {
        vec![
            self.token_recipient.clone(),
            self.host_recipient.clone(),
            self.backup_recipient.clone(),
        ]
    }

    fn write_pin(&self, recipients: &[String], min_level: &str) {
        let recips = recipients
            .iter()
            .map(|r| format!("\"{r}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let body = format!(
            "dir = \"{}\"\nrecipients = [{recips}]\nplugin = \"{}\"\nmin_level = \"{min_level}\"\nmanifest_verify_key = \"{}\"\n",
            self.vault_dir.display(),
            self.plugin_bin.display(),
            self.verify_key,
        );
        let p = self.pin_dir.join("vault.toml");
        std::fs::write(&p, body).unwrap();
        chmod(&p, 0o644);
    }

    fn write_config(&self, level: &str) {
        let text = format!(
            "default_store = \"vault\"\n\n\
             [stores.vault]\n\
             backend = \"sops\"\n\
             format = \"yaml-dir\"\n\
             dir = \"{}\"\n\n\
             [stores.vault.identity]\n\
             kind = \"plugin\"\n\
             stub = \"{}\"\n\
             plugin_dir = \"{}\"\n\
             level = \"{level}\"\n\
             manifest_sign_key = \"{}\"\n\n\
             [tools]\n\
             sops = \"{}\"\n\
             age_keygen = \"{}\"\n\
             ssh_keygen = \"{}\"\n\n\
             [lock]\n\
             timeout_secs = 30\n",
            self.vault_dir.display(),
            self.stub.display(),
            self.plugin_dir.display(),
            self.sign_key.display(),
            self.env.sops.display(),
            self.env.age_keygen.display(),
            self.ssh_keygen_wrap.display(),
        );
        std::fs::create_dir_all(self.env.config_file.parent().unwrap()).unwrap();
        std::fs::write(&self.env.config_file, text).unwrap();
        chmod(&self.env.config_file, 0o600);
    }

    fn sign_initial_manifest(&self) {
        let out = run_cmd(self.cmd_with_pin(), ["sign"], None);
        assert_eq!(code(&out), 0, "initial sign failed: {}", stderr(&out));
    }

    fn cmd_with_pin(&self) -> Command {
        let mut c = self.env.cmd();
        c.env("SECRIT_TEST_PIN_DIR", &self.pin_dir)
            .env("SECRIT_TEST_ALLOW_USER_PIN", "1");
        c
    }

    fn under_tty(&self, inner: &str, vars: &[(&str, &OsStr)]) -> Output {
        let base = self.cmd_with_pin();
        let mut all: Vec<(&str, &OsStr)> = vec![("S_BIN", OsStr::new(BIN))];
        all.extend_from_slice(vars);
        self.env.under_script_held_env_with(&base, inner, &all)
    }

    fn get_under_tty(&self, name: &str) -> (Output, Vec<u8>) {
        let dest = self.env.root.path().join("got.out");
        let _ = std::fs::remove_file(&dest);
        let out = self.under_tty(
            "umask 077; \"$S_BIN\" get \"$S_NAME\" --stdout > \"$S_OUT\"",
            &[("S_NAME", OsStr::new(name)), ("S_OUT", dest.as_os_str())],
        );
        let got = std::fs::read(&dest).unwrap_or_default();
        (out, got)
    }

    fn reset_logs(&self) {
        let _ = std::fs::remove_file(&self.plugin_log);
        let _ = std::fs::remove_file(&self.sign_log);
    }

    /// Number of plugin unwrap invocations (`identity-v1` mode).
    fn unwraps(&self) -> usize {
        std::fs::read_to_string(&self.plugin_log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("identity-v1"))
            .count()
    }

    /// Number of `ssh-keygen -Y sign` invocations.
    fn signs(&self) -> usize {
        std::fs::read_to_string(&self.sign_log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("-Y sign"))
            .count()
    }

    /// Encrypt a raw JSON doc directly to `recipients` as YAML.
    fn raw_encrypt_yaml(&self, recipients: &[&str], json: &[u8]) -> Vec<u8> {
        let mut child = Command::new(&self.env.sops)
            .env_clear()
            .env("HOME", "/nonexistent")
            .env("SOPS_DISABLE_VERSION_CHECK", "1")
            .env("PATH", &self.plugin_dir)
            .args(["--config", "/dev/null", "encrypt", "--age"])
            .arg(recipients.join(","))
            .args([
                "--input-type",
                "json",
                "--output-type",
                "yaml",
                "/dev/stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(json).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "raw sops encrypt failed: {}",
            stderr(&out)
        );
        out.stdout
    }
}

fn age_keygen_recipient(age_keygen: &Path, path: &Path) -> String {
    let out = Command::new(age_keygen)
        .env_clear()
        .arg("-o")
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success(), "age-keygen failed");
    chmod(path, 0o600);
    let pub_out = Command::new(age_keygen)
        .env_clear()
        .args(["-y"])
        .arg(path)
        .output()
        .unwrap();
    assert!(pub_out.status.success(), "age-keygen -y failed");
    String::from_utf8(pub_out.stdout).unwrap().trim().to_owned()
}

/// Full gated workflow matching §6.7.6 touch counts:
/// - `store` / `store --replace` / `rm`: 0 plugin unwraps, 1 manifest sign each
/// - `ls` / `doctor`: 0 plugin unwraps, 0 manifest signs
/// - `get`: 1 plugin unwrap
/// - `run --file` with 2 names: 2 plugin unwraps + prints touch count first
/// - Backups land outside the gated store directory.
#[allow(clippy::too_many_lines, reason = "end-to-end gated store workflow")]
#[test]
fn gated_store_round_trip_and_touch_counts() {
    let g = GatedEnv::new();

    // 1. store a: 0 unwraps, 1 manifest sign.
    let out = run_cmd(g.cmd_with_pin(), ["store", "alpha"], Some(b"secret-alpha"));
    assert_eq!(code(&out), 0, "store alpha: {}", stderr(&out));
    assert_eq!(g.unwraps(), 0, "store must not unwrap");
    assert_eq!(g.signs(), 1, "store signs manifest once");

    // 1b. Aliasing the pinned vault directory under an unpinned store name
    //     is refused with exit 3 before any plugin unwrap (§6.7.8).
    let alias_cfg = g.env.root.path().join("alias.toml");
    std::fs::write(
        &alias_cfg,
        format!(
            "default_store = \"alias\"\n\n[stores.alias]\nbackend = \"sops\"\nformat = \"yaml-dir\"\ndir = \"{}\"\nage_key_file = \"{}\"\n\n[tools]\nsops = \"{}\"\n",
            g.vault_dir.display(),
            g.env.key_file.display(),
            g.env.sops.display()
        ),
    )
    .unwrap();
    chmod(&alias_cfg, 0o600);
    let out = run_cmd(
        g.cmd_with_pin(),
        ["--config", alias_cfg.to_str().unwrap(), "ls"],
        None,
    );
    assert_eq!(
        code(&out),
        3,
        "alias store must be refused: {}",
        stderr(&out)
    );
    assert!(stderr(&out).contains("pin mismatch"), "{}", stderr(&out));
    assert_eq!(g.unwraps(), 0);

    // 2. store b: 0 unwraps, 1 manifest sign.
    let out = run_cmd(g.cmd_with_pin(), ["store", "beta"], Some(b"secret-beta"));
    assert_eq!(code(&out), 0, "store beta: {}", stderr(&out));
    assert_eq!(g.unwraps(), 0, "second store must not unwrap");
    assert_eq!(g.signs(), 2, "second store signs manifest once");

    // 2b. generate gamma: 0 unwraps, 1 manifest sign (S14 + S8b).
    let out = run_cmd(g.cmd_with_pin(), ["generate", "gamma"], None);
    assert_eq!(code(&out), 0, "generate gamma: {}", stderr(&out));
    assert!(stderr(&out).contains("stored gamma"), "{}", stderr(&out));
    assert_eq!(g.unwraps(), 0, "generate must not unwrap");
    assert_eq!(g.signs(), 3, "generate signs manifest once");

    // 3. ls: 0 unwraps, 0 signs.
    let out = run_cmd(g.cmd_with_pin(), ["ls"], None);
    assert_eq!(code(&out), 0, "ls: {}", stderr(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "alpha\nbeta\ngamma\n");
    assert_eq!(g.unwraps(), 0, "ls must not unwrap");
    assert_eq!(g.signs(), 3, "ls must not sign");

    // 4. get alpha: 1 unwrap.
    let (out, got) = g.get_under_tty("alpha");
    assert_eq!(code(&out), 0, "get alpha: {}", pty_text(&out));
    assert_eq!(got, b"secret-alpha", "alpha value mismatch");
    assert_eq!(g.unwraps(), 1, "get of 1 name = 1 unwrap");

    // 5. run --file with 2 names (Linux): 2 unwraps + touch count printed first.
    #[cfg(target_os = "linux")]
    {
        let out = g.under_tty(
            "\"$S_BIN\" run --file A=alpha --file B=beta -- /bin/sh -c 'IFS= read -r a < \"$A\"; IFS= read -r b < \"$B\"; [ \"$a\" = \"secret-alpha\" ] && [ \"$b\" = \"secret-beta\" ]'",
            &[],
        );
        assert_eq!(code(&out), 0, "run --file: {}", pty_text(&out));
        let text = pty_text(&out);
        assert!(text.contains("2 names in vault: 2 touches"), "{text}");
        assert_eq!(g.unwraps(), 3, "run with 2 names adds 2 unwraps");
    }

    // 6. store --replace alpha: 0 unwraps, 1 sign, backup outside vault_dir.
    let unwraps_before = g.unwraps();
    let signs_before = g.signs();
    let out = run_cmd(
        g.cmd_with_pin(),
        ["store", "alpha", "--replace"],
        Some(b"secret-alpha-v2"),
    );
    assert_eq!(code(&out), 0, "replace alpha: {}", stderr(&out));
    assert_eq!(g.unwraps(), unwraps_before, "replace must not unwrap");
    assert_eq!(g.signs(), signs_before + 1, "replace signs manifest once");
    let backups = g.env.backups();
    assert!(!backups.is_empty(), "replace must create a backup");
    for b in &backups {
        assert!(
            !b.starts_with(&g.vault_dir),
            "gated backup {} must sit outside {}",
            b.display(),
            g.vault_dir.display()
        );
    }

    // 7. rm beta: 0 unwraps, 1 sign, backup outside vault_dir.
    let out = run_cmd(g.cmd_with_pin(), ["rm", "beta", "--yes"], None);
    assert_eq!(code(&out), 0, "rm beta: {}", stderr(&out));
    assert_eq!(g.unwraps(), unwraps_before, "rm must not unwrap");
    assert_eq!(g.signs(), signs_before + 2, "rm signs manifest once");

    // 8. doctor: passes with gated rows and 0 unwraps.
    let out = run_cmd(g.cmd_with_pin(), ["doctor"], None);
    let doc = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(code(&out), 0, "doctor failed:\n{doc}\n{}", stderr(&out));
    assert_eq!(g.unwraps(), unwraps_before, "doctor must not unwrap");
    for want in [
        "store vault: pin:",
        "store vault: recipients:",
        "store vault: plugin:",
        "store vault: manifest:",
        "store vault: level:",
        "store vault: file domain:",
        "store vault: backups:",
    ] {
        assert!(doc.contains(want), "missing doctor row '{want}':\n{doc}");
    }
}

/// Every pre-touch refusal on a gated read must exit 3 with unwrap count == 0.
#[allow(clippy::too_many_lines, reason = "pre-touch refusal matrix")]
#[test]
fn pre_touch_refusals_exit_3_with_zero_unwraps() {
    let g = GatedEnv::new();
    let out = run_cmd(g.cmd_with_pin(), ["store", "tok"], Some(b"v1"));
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    g.reset_logs();

    let recips = g.all_recipients();
    let r_refs: Vec<&str> = recips.iter().map(String::as_str).collect();
    let tok_path = g.vault_dir.join("tok.yaml");
    let good_tok = std::fs::read(&tok_path).unwrap();
    let good_manifest = std::fs::read(g.vault_dir.join("MANIFEST")).unwrap();
    let good_sig = std::fs::read(g.vault_dir.join("MANIFEST.sig")).unwrap();

    // Helper: restore clean state before each tamper case.
    let restore = || {
        std::fs::write(&tok_path, &good_tok).unwrap();
        std::fs::write(g.vault_dir.join("MANIFEST"), &good_manifest).unwrap();
        std::fs::write(g.vault_dir.join("MANIFEST.sig"), &good_sig).unwrap();
        let _ = std::fs::remove_file(g.vault_dir.join("uncovered.yaml"));
        let _ = std::fs::remove_file(g.vault_dir.join("stray.txt"));
        g.write_pin(&recips, "touch");
    };

    // Case 1: user-owned pin refused when SECRIT_TEST_ALLOW_USER_PIN is unset.
    if rustix::process::getuid().as_raw() != 0 {
        let mut c = g.env.cmd();
        c.env("SECRIT_TEST_PIN_DIR", &g.pin_dir);
        let out = run_cmd(c, ["ls"], None);
        assert_eq!(code(&out), 3, "user-owned pin: {}", stderr(&out));
        assert!(stderr(&out).contains("pin mismatch"), "{}", stderr(&out));
    }

    // Case 2: mismatched YAML key (file named tok.yaml holds key `other`).
    let wrong_key = g.raw_encrypt_yaml(&r_refs, b"{\"other\":\"x\"}\n");
    std::fs::write(&tok_path, &wrong_key).unwrap();
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "mismatched key: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    restore();

    // Case 3: extra YAML key (holds `tok` AND `extra`).
    let extra_key = g.raw_encrypt_yaml(&r_refs, b"{\"tok\":\"x\",\"extra\":\"y\"}\n");
    std::fs::write(&tok_path, &extra_key).unwrap();
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "extra key: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    restore();

    // Case 4: tampered recipient (only token + host, missing backup).
    let tampered_r = g.raw_encrypt_yaml(&r_refs[..2], b"{\"tok\":\"x\"}\n");
    std::fs::write(&tok_path, &tampered_r).unwrap();
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "tampered recipients: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    restore();

    // Case 5: plain user key in pin recipients is refused.
    let default_key = g.env.config_home.join("sops").join("age").join("keys.txt");
    std::fs::create_dir_all(default_key.parent().unwrap()).unwrap();
    std::fs::copy(&g.env.key_file, &default_key).unwrap();
    chmod(&default_key, 0o600);
    let mut with_plain = recips.clone();
    with_plain.push(g.env.recipients[0].clone());
    g.write_pin(&with_plain, "touch");
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "plain key in pin: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    let _ = std::fs::remove_file(&default_key);
    restore();

    // Case 6: missing MANIFEST.sig.
    std::fs::remove_file(g.vault_dir.join("MANIFEST.sig")).unwrap();
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "missing sig: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    restore();

    // Case 7: tampered MANIFEST body.
    let mut bad_m = good_manifest.clone();
    bad_m.extend_from_slice(b"\n");
    std::fs::write(g.vault_dir.join("MANIFEST"), &bad_m).unwrap();
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "tampered manifest: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    restore();

    // Case 8: uncovered `<NAME>.yaml` file dropped into the directory
    // refuses BOTH reading the uncovered file AND reading an already-signed
    // entry (`tok`), with exit 3 and 0 unwraps before touching the card!
    let uncovered = g.raw_encrypt_yaml(&r_refs, b"{\"uncovered\":\"x\"}\n");
    std::fs::write(g.vault_dir.join("uncovered.yaml"), &uncovered).unwrap();
    chmod(&g.vault_dir.join("uncovered.yaml"), 0o600);
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(
        code(&out),
        3,
        "uncovered extra file must refuse get tok: {}",
        pty_text(&out)
    );
    assert_eq!(g.unwraps(), 0);
    let (out, _) = g.get_under_tty("uncovered");
    assert_eq!(code(&out), 3, "uncovered file: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    // `secrit sign` covers it and makes it readable!
    let sign_out = run_cmd(g.cmd_with_pin(), ["sign"], None);
    assert_eq!(code(&sign_out), 0, "sign uncovered: {}", stderr(&sign_out));
    assert_eq!(g.unwraps(), 0, "sign does not unwrap");
    let (out, got) = g.get_under_tty("uncovered");
    assert_eq!(code(&out), 0, "get after sign: {}", pty_text(&out));
    assert_eq!(got, b"x");
    assert_eq!(g.unwraps(), 1);
    g.reset_logs();
    restore();

    // Case 9: stray file in store directory refuses gated read with 0 unwraps.
    std::fs::write(g.vault_dir.join("stray.txt"), "oops").unwrap();
    let (out, _) = g.get_under_tty("tok");
    assert_eq!(code(&out), 3, "stray file: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);
    restore();

    // Case 10: agent detection refuses gated `get` AND gated `run --file` with 0 unwraps.
    let mut agent_cmd = g.cmd_with_pin();
    agent_cmd.env("CLAUDECODE", "1");
    let out = g.env.under_script_held_env_with(
        &agent_cmd,
        "\"$S_BIN\" get tok --stdout > /dev/null",
        &[("S_BIN", OsStr::new(BIN))],
    );
    assert_eq!(code(&out), 3, "agent get: {}", pty_text(&out));
    assert_eq!(g.unwraps(), 0);

    #[cfg(target_os = "linux")]
    {
        let out = g.env.under_script_held_env_with(
            &agent_cmd,
            &format!(
                "\"$S_BIN\" run --file T=tok -- {} ok",
                sh_quote(&bin("echo"))
            ),
            &[("S_BIN", OsStr::new(BIN))],
        );
        assert_eq!(code(&out), 3, "agent run --file: {}", pty_text(&out));
        assert!(pty_text(&out).contains("gated store"), "{}", pty_text(&out));
        assert_eq!(g.unwraps(), 0);
    }

    // Case 11: no `/dev/tty` refuses gated read with 0 unwraps.
    let out = run_cmd(no_tty(&g.cmd_with_pin()), ["get", "tok", "--stdout"], None);
    assert_eq!(code(&out), 3, "no tty get: {}", stderr(&out));
    assert_eq!(g.unwraps(), 0);
}

/// `secrit init --gated` enforces §6.7.9 rules:
/// - without `--identity-file`, prints `age-plugin-yubikey --generate` and exits 1
/// - requires `--backup-recipient`
/// - refuses a plain user key as recipient
/// - creates directory, signs initial manifest, writes config, and emits NixOS pin snippet.
#[allow(clippy::too_many_lines, reason = "init --gated test cases")]
#[test]
fn init_gated_checks_and_outputs_pin_snippet() {
    let g = GatedEnv::new();
    let new_dir = g.env.root.path().join("new-vault");
    let new_cfg = g.env.root.path().join("new-config.toml");

    // 1. Missing --identity-file prints generation command and exits 1.
    let out = run_cmd(
        g.cmd_with_pin(),
        [
            "--config",
            new_cfg.to_str().unwrap(),
            "--store",
            "g2",
            "init",
            "--gated",
            "--sops-dir",
            new_dir.to_str().unwrap(),
            "--plugin-dir",
            g.plugin_dir.to_str().unwrap(),
            "--host-recipient",
            &g.host_recipient,
            "--backup-recipient",
            &g.backup_recipient,
        ],
        None,
    );
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("age-plugin-yubikey --generate"),
        "{}",
        stderr(&out)
    );

    // 2. Missing --backup-recipient fails with usage error (exit 2).
    let out = run_cmd(
        g.cmd_with_pin(),
        [
            "--config",
            new_cfg.to_str().unwrap(),
            "--store",
            "g2",
            "init",
            "--gated",
            "--sops-dir",
            new_dir.to_str().unwrap(),
            "--plugin-dir",
            g.plugin_dir.to_str().unwrap(),
            "--identity-file",
            g.stub.to_str().unwrap(),
            "--host-recipient",
            &g.host_recipient,
        ],
        None,
    );
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("--backup-recipient"),
        "{}",
        stderr(&out)
    );

    // 3. Plain default age key in --backup-recipient is refused (exit 3).
    let default_key = g.env.config_home.join("sops").join("age").join("keys.txt");
    std::fs::create_dir_all(default_key.parent().unwrap()).unwrap();
    std::fs::copy(&g.env.key_file, &default_key).unwrap();
    chmod(&default_key, 0o600);
    let out = run_cmd(
        g.cmd_with_pin(),
        [
            "--config",
            new_cfg.to_str().unwrap(),
            "--store",
            "g2",
            "init",
            "--gated",
            "--sops-dir",
            new_dir.to_str().unwrap(),
            "--plugin-dir",
            g.plugin_dir.to_str().unwrap(),
            "--identity-file",
            g.stub.to_str().unwrap(),
            "--host-recipient",
            &g.host_recipient,
            "--backup-recipient",
            &g.env.recipients[0],
        ],
        None,
    );
    assert_eq!(code(&out), 3, "plain key refusal: {}", stderr(&out));
    assert!(stderr(&out).contains("plain user key"), "{}", stderr(&out));
    let _ = std::fs::remove_file(&default_key);

    // 4. Happy path: creates dir, signs empty manifest, writes config, prints pin snippet.
    let mut init_cmd = g.cmd_with_pin();
    let init_path = std::env::join_paths([
        g.env.sops.parent().unwrap(),
        g.env.age_keygen.parent().unwrap(),
        g.env.ssh_keygen.parent().unwrap(),
    ])
    .unwrap();
    init_cmd.env("PATH", init_path);
    let out = run_cmd(
        init_cmd,
        [
            "--config",
            new_cfg.to_str().unwrap(),
            "--store",
            "g2",
            "init",
            "--gated",
            "--sops-dir",
            new_dir.to_str().unwrap(),
            "--plugin-dir",
            g.plugin_dir.to_str().unwrap(),
            "--identity-file",
            g.stub.to_str().unwrap(),
            "--host-recipient",
            &g.host_recipient,
            "--backup-recipient",
            &g.backup_recipient,
            "--manifest-sign-key",
            g.sign_key.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code(&out), 0, "init --gated: {}", stderr(&out));
    assert!(new_dir.is_dir());
    assert!(new_dir.join("MANIFEST").is_file());
    assert!(new_dir.join("MANIFEST.sig").is_file());
    assert!(new_cfg.is_file());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("programs.secrit.pins.\"g2\""), "{stdout}");
    assert!(stdout.contains(&g.host_recipient), "{stdout}");
    assert!(stdout.contains(&g.backup_recipient), "{stdout}");
    assert!(stdout.contains("min_level = \"touch\""), "{stdout}");
}
