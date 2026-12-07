//! `secrit seal` integration tests (v0.2 plan 6.7.10, slice S8c, T62).
//!
//! Exercises:
//! - Encrypt-only per-name YAML production (`{NAME: value}`) with no identity,
//!   no `/dev/tty` (`no_tty()`), no write gate, and `CLAUDECODE=1` (0 unwraps,
//!   0 signs).
//! - Recipients from `--recipients FILE` (even with no secrit config file, as
//!   in CI) and from the root-owned pin of `--store X`.
//! - Output decrypts cleanly with the test age key, has exact top-level keys
//!   `{NAME, sops}`, and has exact recipients matching the pin or recipients
//!   file (never `.sops.yaml`).
//! - T62: tampered/untrusted `--recipients` file, invalid recipients, plain
//!   user keys, fido2-hmac v2, `--binary`, `--out` existing file (`O_EXCL`),
//!   and `--out` symlink are all refused with exit 3.
//! - End-to-end gated store handoff: a `seal`-produced file dropped into a
//!   gated `yaml-dir` store is refused on `get` BEFORE touch (exit 3, 0
//!   unwraps) until `secrit sign` covers it, after which `get` decrypts the
//!   exact value.

mod common;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use common::{BIN, TestEnv, assert_absent, code, no_tty, run_cmd, sh_quote, stderr, tool};

const FIDO2_V2: &str = "age1fido2-hmac1qqpqqqgzqvzq2ps8pqys5zcvp58q7yq3zgf3g9gkzuvpjxsmrsw3u8cqyqsjygeyy5nzw2pf9g4jctfw9ucrzv3nxs6nvdec8yark0pa8clsqqgzqvzq2ps8pqys5zcvp58q7jnxqhl";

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

fn age_keygen_pair(age_keygen: &Path, path: &Path) -> String {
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

/// Decrypt a YAML sops ciphertext using `sops decrypt --extract` with one age
/// key file.
fn sops_decrypt_key(sops: &Path, key_file: &Path, yaml_bytes: &[u8], name: &str) -> Vec<u8> {
    let mut child = Command::new(sops)
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("SOPS_DISABLE_VERSION_CHECK", "1")
        .env("SOPS_AGE_KEY_FILE", key_file)
        .args([
            "--config",
            "/dev/null",
            "decrypt",
            "--input-type",
            "yaml",
            "--output-type",
            "json",
            "--extract",
        ])
        .arg(format!("[\"{name}\"]"))
        .arg("/dev/stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(yaml_bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "sops decrypt failed: {}",
        stderr(&out)
    );
    out.stdout
}

/// Parse a sealed YAML document and verify exact top-level keys `{NAME, sops}`
/// and exact age-only recipient set equal to `expected_recipients`.
fn assert_sealed_yaml(bytes: &[u8], expected_name: &str, expected_recipients: &[&str]) {
    let text = std::str::from_utf8(bytes).expect("sealed output must be UTF-8 YAML");
    let doc: Value = serde_saphyr::from_str(text).expect("sealed output must parse as YAML");
    let map = doc.as_object().expect("sealed YAML must be a mapping");
    let keys: BTreeSet<&str> = map.keys().map(String::as_str).collect();
    let want_keys: BTreeSet<&str> = [expected_name, "sops"].into_iter().collect();
    assert_eq!(
        keys, want_keys,
        "sealed YAML must have exact keys {{{expected_name}, sops}}"
    );
    let val = map
        .get(expected_name)
        .and_then(Value::as_str)
        .expect("secret value must be a string");
    assert!(
        val.starts_with("ENC["),
        "secret value must be encrypted, got {val}"
    );
    let sops_meta = map
        .get("sops")
        .and_then(Value::as_object)
        .expect("sops metadata must be a mapping");
    let age_arr = sops_meta
        .get("age")
        .and_then(Value::as_array)
        .expect("sops.age must be an array");
    let actual_recips: BTreeSet<&str> = age_arr
        .iter()
        .map(|entry| {
            entry
                .get("recipient")
                .and_then(Value::as_str)
                .expect("age entry missing recipient")
        })
        .collect();
    let want_recips: BTreeSet<&str> = expected_recipients.iter().copied().collect();
    assert_eq!(actual_recips, want_recips, "sealed recipients mismatch");
}

struct SealGatedFixture {
    env: TestEnv,
    vault_dir: PathBuf,
    plugin_log: PathBuf,
    sign_log: PathBuf,
    pin_dir: PathBuf,
    token_recipient: String,
    host_recipient: String,
    backup_recipient: String,
    host_key: PathBuf,
    backup_key: PathBuf,
}

fn setup_plugin_stub(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, String) {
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
    (plugin_dir, plugin_bin, plugin_log, stub, token_recipient)
}

fn write_pin_file(
    pin_dir: &Path,
    store_name: &str,
    vault_dir: &Path,
    plugin_bin: &Path,
    verify_key: &str,
    recips: &[&str],
) {
    let recips_toml = recips
        .iter()
        .map(|r| format!("\"{r}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let pin_body = format!(
        "dir = \"{}\"\nrecipients = [{recips_toml}]\nplugin = \"{}\"\nmin_level = \"touch\"\nmanifest_verify_key = \"{verify_key}\"\n",
        vault_dir.display(),
        plugin_bin.display(),
    );
    let pin_file = pin_dir.join(format!("{store_name}.toml"));
    std::fs::write(&pin_file, pin_body).unwrap();
    chmod(&pin_file, 0o644);
}

fn write_vault_config(
    env: &TestEnv,
    vault_dir: &Path,
    stub: &Path,
    plugin_dir: &Path,
    sign_key: &Path,
    ssh_keygen_wrap: &Path,
) {
    let cfg = format!(
        "default_store = \"vault\"\n\n\
         [stores.vault]\n\
         backend = \"sops\"\n\
         format = \"yaml-dir\"\n\
         dir = \"{}\"\n\n\
         [stores.vault.identity]\n\
         kind = \"plugin\"\n\
         stub = \"{}\"\n\
         plugin_dir = \"{}\"\n\
         level = \"touch\"\n\
         manifest_sign_key = \"{}\"\n\n\
         [tools]\n\
         sops = \"{}\"\n\
         age_keygen = \"{}\"\n\
         ssh_keygen = \"{}\"\n\n\
         [lock]\n\
         timeout_secs = 30\n",
        vault_dir.display(),
        stub.display(),
        plugin_dir.display(),
        sign_key.display(),
        env.sops.display(),
        env.age_keygen.display(),
        ssh_keygen_wrap.display(),
    );
    std::fs::create_dir_all(env.config_file.parent().unwrap()).unwrap();
    std::fs::write(&env.config_file, cfg).unwrap();
    chmod(&env.config_file, 0o600);
}

impl SealGatedFixture {
    fn new() -> Self {
        let env = TestEnv::new();
        let root = env.root.path();

        let (plugin_dir, plugin_bin, plugin_log, stub, token_recipient) = setup_plugin_stub(root);

        let host_key = root.join("keys").join("host.txt");
        let backup_key = root.join("keys").join("backup.txt");
        let host_recipient = age_keygen_pair(&env.age_keygen, &host_key);
        let backup_recipient = age_keygen_pair(&env.age_keygen, &backup_key);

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

        let vault_dir = root.join("vault");
        std::fs::create_dir(&vault_dir).unwrap();
        chmod(&vault_dir, 0o700);

        let pin_dir = root.join("pins");
        std::fs::create_dir(&pin_dir).unwrap();
        chmod(&pin_dir, 0o755);
        write_pin_file(
            &pin_dir,
            "vault",
            &vault_dir,
            &plugin_bin,
            &verify_key,
            &[
                token_recipient.as_str(),
                host_recipient.as_str(),
                backup_recipient.as_str(),
            ],
        );
        write_vault_config(
            &env,
            &vault_dir,
            &stub,
            &plugin_dir,
            &sign_key,
            &ssh_keygen_wrap,
        );

        let f = Self {
            env,
            vault_dir,
            plugin_log,
            sign_log,
            pin_dir,
            token_recipient,
            host_recipient,
            backup_recipient,
            host_key,
            backup_key,
        };
        let out = run_cmd(f.cmd_with_pin(), ["sign"], None);
        assert_eq!(code(&out), 0, "initial sign failed: {}", stderr(&out));
        f.reset_logs();
        f
    }

    fn cmd_with_pin(&self) -> Command {
        let mut c = self.env.cmd();
        c.env("SECRIT_TEST_PIN_DIR", &self.pin_dir)
            .env("SECRIT_TEST_ALLOW_USER_PIN", "1");
        c
    }

    /// Command with the write gate ACTIVE (no `SECRIT_TEST_GATE`), agent
    /// detected (`CLAUDECODE=1`), and detached from any `/dev/tty` (`no_tty`).
    fn seal_cmd_headless_agent(&self) -> Command {
        let mut c = self.env.gate_cmd();
        c.env("SECRIT_TEST_PIN_DIR", &self.pin_dir)
            .env("SECRIT_TEST_ALLOW_USER_PIN", "1")
            .env("CLAUDECODE", "1");
        no_tty(&c)
    }

    fn reset_logs(&self) {
        let _ = std::fs::remove_file(&self.plugin_log);
        let _ = std::fs::remove_file(&self.sign_log);
    }

    fn unwraps(&self) -> usize {
        std::fs::read_to_string(&self.plugin_log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("identity-v1"))
            .count()
    }

    fn signs(&self) -> usize {
        std::fs::read_to_string(&self.sign_log)
            .unwrap_or_default()
            .lines()
            .filter(|l| l.contains("-Y sign"))
            .count()
    }

    fn get_under_tty(&self, name: &str) -> (Output, Vec<u8>) {
        let dest = self.env.root.path().join("got.out");
        let _ = std::fs::remove_file(&dest);
        let base = self.cmd_with_pin();
        let out = self.env.under_script_held_env_with(
            &base,
            "umask 077; \"$S_BIN\" get \"$S_NAME\" --stdout > \"$S_OUT\"",
            &[
                ("S_BIN", OsStr::new(BIN)),
                ("S_NAME", OsStr::new(name)),
                ("S_OUT", dest.as_os_str()),
            ],
        );
        let got = std::fs::read(&dest).unwrap_or_default();
        (out, got)
    }
}

/// `secrit seal` works with `no_tty()` AND `CLAUDECODE=1` (0 unwraps, 0 signs),
/// reading recipients from the root pin or from `--recipients FILE` (even with
/// no config file), producing valid per-name `{NAME, sops}` YAML that decrypts
/// cleanly with the test age key.
#[test]
fn seal_works_with_no_tty_and_agent_and_decrypts_cleanly() {
    let f = SealGatedFixture::new();
    let want_recips = [
        f.token_recipient.as_str(),
        f.host_recipient.as_str(),
        f.backup_recipient.as_str(),
    ];

    // 1. Seal to stdout using the root-owned pin (`--store vault`), with no
    //    tty and CLAUDECODE=1.
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "ci_token", "--store", "vault"],
        Some(b"super-secret-ci-token\n"),
    );
    assert_eq!(code(&out), 0, "seal via pin failed: {}", stderr(&out));
    assert_absent(&out, "super-secret-ci-token");
    assert_eq!(f.unwraps(), 0, "seal must perform 0 plugin unwraps");
    assert_eq!(f.signs(), 0, "seal must perform 0 manifest signs");
    assert_sealed_yaml(&out.stdout, "ci_token", &want_recips);

    let plain = sops_decrypt_key(&f.env.sops, &f.host_key, &out.stdout, "ci_token");
    assert_eq!(plain, b"super-secret-ci-token");
    let plain_backup = sops_decrypt_key(&f.env.sops, &f.backup_key, &out.stdout, "ci_token");
    assert_eq!(plain_backup, b"super-secret-ci-token");

    // 2. Seal with `--recipients FILE` and NO secrit config file at all (CI
    //    producer mode), with `--raw` preserving trailing newline, under
    //    `no_tty()` + `CLAUDECODE=1`.
    let recips_file = f.env.root.path().join("ci-recipients.txt");
    std::fs::write(
        &recips_file,
        format!(
            "# pinned CI recipients\n{}\n{}\n",
            f.host_recipient, f.backup_recipient
        ),
    )
    .unwrap();
    chmod(&recips_file, 0o600);

    let out_file = f.env.root.path().join("sealed-raw.yaml");
    let mut ci_cmd = Command::new(BIN);
    ci_cmd
        .env_clear()
        .env("HOME", f.env.root.path().join("empty-home"))
        .env("PATH", f.env.sops.parent().unwrap())
        .env("CLAUDECODE", "1")
        .env("SECRIT_TEST_ANCESTOR_STOP", std::process::id().to_string())
        .current_dir(f.env.root.path());
    let out = run_cmd(
        no_tty(&ci_cmd),
        [
            "seal",
            "multiline_key",
            "--recipients",
            recips_file.to_str().unwrap(),
            "--raw",
            "--out",
            out_file.to_str().unwrap(),
        ],
        Some(b"line1\nline2\n"),
    );
    assert_eq!(code(&out), 0, "CI seal failed: {}", stderr(&out));
    assert_absent(&out, "line1");
    assert!(
        out.stdout.is_empty(),
        "seal --out must write nothing to stdout"
    );

    let mode = std::fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "seal --out must create file with mode 0600");
    let bytes = std::fs::read(&out_file).unwrap();
    assert_sealed_yaml(
        &bytes,
        "multiline_key",
        &[f.host_recipient.as_str(), f.backup_recipient.as_str()],
    );
    let plain = sops_decrypt_key(&f.env.sops, &f.host_key, &bytes, "multiline_key");
    assert_eq!(plain, b"line1\nline2\n");
}

/// T62 & recipient validation: untrusted/tampered `--recipients` file, invalid
/// recipients, plain user keys, fido2-hmac v2, `--binary`, `--out` existing
/// file (`O_EXCL`), and `--out` symlink are all refused with exit 3.
#[allow(clippy::too_many_lines, reason = "T62 and recipient refusal matrix")]
#[test]
fn seal_refuses_bad_recipients_existing_out_and_symlinks() {
    let f = SealGatedFixture::new();
    let root = f.env.root.path();

    // 1. Group-writable `--recipients` file is refused (exit 3).
    let gw_recips = root.join("gw-recips.txt");
    std::fs::write(&gw_recips, format!("{}\n", f.host_recipient)).unwrap();
    chmod(&gw_recips, 0o660);
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "a", "--recipients", gw_recips.to_str().unwrap()],
        Some(b"val"),
    );
    assert_eq!(code(&out), 3, "group-writable recipients: {}", stderr(&out));

    // 2. Invalid/non-age recipient is refused (exit 3).
    let bad_recips = root.join("bad-recips.txt");
    std::fs::write(&bad_recips, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI\n").unwrap();
    chmod(&bad_recips, 0o600);
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "a", "--recipients", bad_recips.to_str().unwrap()],
        Some(b"val"),
    );
    assert_eq!(code(&out), 3, "ssh recipient refused: {}", stderr(&out));

    // 3. fido2-hmac v2 recipient is refused (exit 3, T70).
    let v2_recips = root.join("v2-recips.txt");
    std::fs::write(&v2_recips, format!("{FIDO2_V2}\n")).unwrap();
    chmod(&v2_recips, 0o600);
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "a", "--recipients", v2_recips.to_str().unwrap()],
        Some(b"val"),
    );
    assert_eq!(code(&out), 3, "fido2-hmac v2 refused: {}", stderr(&out));

    // 4. Plain user key (default age key file readable by this user) in
    //    `--recipients` is refused (exit 3, T59).
    let default_key = f.env.config_home.join("sops").join("age").join("keys.txt");
    std::fs::create_dir_all(default_key.parent().unwrap()).unwrap();
    std::fs::copy(&f.env.key_file, &default_key).unwrap();
    chmod(&default_key, 0o600);
    let plain_recips = root.join("plain-recips.txt");
    std::fs::write(
        &plain_recips,
        format!("{}\n{}\n", f.host_recipient, f.env.recipients[0]),
    )
    .unwrap();
    chmod(&plain_recips, 0o600);
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "a", "--recipients", plain_recips.to_str().unwrap()],
        Some(b"val"),
    );
    assert_eq!(code(&out), 3, "plain key in recipients: {}", stderr(&out));
    let _ = std::fs::remove_file(&default_key);

    // 5. `--binary` is refused (exit 3).
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "a", "--store", "vault", "--binary"],
        Some(&[0u8, 1, 2, 255]),
    );
    assert_eq!(code(&out), 3, "--binary refused: {}", stderr(&out));

    // 6. Nested name is refused (exit 3).
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "a/b", "--store", "vault"],
        Some(b"val"),
    );
    assert_eq!(code(&out), 3, "nested name refused: {}", stderr(&out));

    // 7. T62: `--out` refuses an existing file (exit 3) and leaves it intact.
    let existing = root.join("existing.yaml");
    std::fs::write(&existing, b"keep-me-intact").unwrap();
    chmod(&existing, 0o600);
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        [
            "seal",
            "tok",
            "--store",
            "vault",
            "--out",
            existing.to_str().unwrap(),
        ],
        Some(b"new-val"),
    );
    assert_eq!(code(&out), 3, "existing --out refused: {}", stderr(&out));
    assert_eq!(std::fs::read(&existing).unwrap(), b"keep-me-intact");

    // 8. T62: `--out` refuses a symlink (even dangling) with exit 3.
    let symlink_target = root.join("should-not-be-created.yaml");
    let link = root.join("out-link.yaml");
    std::os::unix::fs::symlink(&symlink_target, &link).unwrap();
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        [
            "seal",
            "tok",
            "--store",
            "vault",
            "--out",
            link.to_str().unwrap(),
        ],
        Some(b"new-val"),
    );
    assert_eq!(code(&out), 3, "symlink --out refused: {}", stderr(&out));
    assert!(
        !symlink_target.exists(),
        "symlink target must not be created"
    );

    // 9. Value on argv is refused with exit 2 and never echoed.
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        ["seal", "tok", "hunter2", "--store", "vault"],
        None,
    );
    assert_eq!(code(&out), 2, "argv value refused: {}", stderr(&out));
    assert_absent(&out, "hunter2");

    // Zero plugin unwraps and zero manifest signs throughout.
    assert_eq!(f.unwraps(), 0);
    assert_eq!(f.signs(), 0);
}

/// Dropping a `seal`-produced file into a gated store directory is refused on
/// `get` BEFORE touch (exit 3, 0 unwraps) until `secrit sign` covers it, after
/// which `get` reads the exact value.
#[test]
fn sealed_file_in_gated_store_requires_sign_before_get() {
    let f = SealGatedFixture::new();
    let dest = f.vault_dir.join("remote_secret.yaml");

    // Produce the sealed file directly into the gated store directory under
    // `no_tty()` + `CLAUDECODE=1`.
    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        [
            "seal",
            "remote_secret",
            "--store",
            "vault",
            "--out",
            dest.to_str().unwrap(),
        ],
        Some(b"from-ci-pipeline"),
    );
    assert_eq!(code(&out), 0, "seal --out failed: {}", stderr(&out));
    assert_eq!(f.unwraps(), 0);
    assert_eq!(f.signs(), 0);

    // Before `secrit sign`: `get` refuses with exit 3 and 0 unwraps!
    let (get_before, _) = f.get_under_tty("remote_secret");
    assert_eq!(
        code(&get_before),
        3,
        "uncovered sealed file must be refused: {}",
        pty_text(&get_before)
    );
    assert_eq!(f.unwraps(), 0, "refusal must happen before touch");

    // `secrit sign` covers the sealed file with 1 signing touch and 0 unwraps.
    let sign_out = run_cmd(f.cmd_with_pin(), ["sign", "--store", "vault"], None);
    assert_eq!(code(&sign_out), 0, "sign failed: {}", stderr(&sign_out));
    assert_eq!(f.unwraps(), 0, "sign must not unwrap");
    assert_eq!(f.signs(), 1, "sign takes 1 signing touch");

    // After `secrit sign`: `get` reads the exact value with 1 unwrap!
    let (get_after, got) = f.get_under_tty("remote_secret");
    assert_eq!(
        code(&get_after),
        0,
        "get after sign failed: {}",
        pty_text(&get_after)
    );
    assert_eq!(got, b"from-ci-pipeline");
    assert_eq!(f.unwraps(), 1, "get after sign takes 1 unwrap");
}

/// On a pinned host with no user secrit config file, `secrit seal NAME --store vault`
/// succeeds using the root-owned pin directly—including when the pinned plugin
/// lives in a shared bin directory containing non-`age-plugin-*` files (which
/// triggers private `0700` temp-dir staging with a single plugin symlink).
#[test]
fn seal_with_store_pin_works_without_user_config_and_stages_shared_plugin_dir() {
    let f = SealGatedFixture::new();
    let root = f.env.root.path();

    // Put the pinned plugin into a shared bin dir containing another unrelated
    // binary (simulating `/run/current-system/sw/bin`).
    let shared_bin = root.join("shared-bin");
    std::fs::create_dir(&shared_bin).unwrap();
    chmod(&shared_bin, 0o755);
    let real_plugin = tool(
        "SECRIT_TEST_AGE_PLUGIN_UNENCRYPTED",
        "age-plugin-unencrypted",
    );
    let shared_plugin = shared_bin.join("age-plugin-unencrypted");
    script_at(
        &shared_plugin,
        &format!("exec {} \"$@\"", sh_quote(&real_plugin)),
    );
    chmod(&shared_plugin, 0o755);
    let unrelated = shared_bin.join("other-tool");
    script_at(&unrelated, "exit 0");
    chmod(&unrelated, 0o755);

    let shared_pin_dir = root.join("pins-shared");
    std::fs::create_dir(&shared_pin_dir).unwrap();
    chmod(&shared_pin_dir, 0o755);
    let sign_key = root.join("keys").join("shared_ed25519");
    let verify_key = f.env.ssh_key(&sign_key, None);
    let want_recips = [
        f.token_recipient.as_str(),
        f.host_recipient.as_str(),
        f.backup_recipient.as_str(),
    ];
    write_pin_file(
        &shared_pin_dir,
        "vault",
        &f.vault_dir,
        &shared_plugin,
        &verify_key,
        &want_recips,
    );

    let runtime = root.join("rt");
    std::fs::create_dir(&runtime).unwrap();
    chmod(&runtime, 0o700);

    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("HOME", root.join("no-config-home"))
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("PATH", f.env.sops.parent().unwrap())
        .env("SECRIT_TEST_PIN_DIR", &shared_pin_dir)
        .env("SECRIT_TEST_ALLOW_USER_PIN", "1")
        .env("CLAUDECODE", "1")
        .env("SECRIT_TEST_ANCESTOR_STOP", std::process::id().to_string())
        .current_dir(root);

    let out = run_cmd(
        no_tty(&cmd),
        ["seal", "pinned_no_cfg", "--store", "vault"],
        Some(b"configless-secret\n"),
    );
    assert_eq!(
        code(&out),
        0,
        "configless pinned seal failed: {}",
        stderr(&out)
    );
    assert_absent(&out, "configless-secret");
    assert_sealed_yaml(&out.stdout, "pinned_no_cfg", &want_recips);

    let plain = sops_decrypt_key(&f.env.sops, &f.host_key, &out.stdout, "pinned_no_cfg");
    assert_eq!(plain, b"configless-secret");

    // Staged plugin temp directory must have been cleaned up on Drop.
    let leftover: Vec<_> = std::fs::read_dir(&runtime)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftover.is_empty(),
        "temp plugin dir was not cleaned up: {leftover:?}"
    );
}

/// Pin mode refuses a user-configured `plugin_dir` whose plugin binary does
/// not match the root pin's `(st_dev, st_ino)` AND refuses a user-configured
/// store `dir` whose `(st_dev, st_ino)` does not match `pin.dir` (both exit 3).
#[test]
fn seal_pin_mode_refuses_mismatched_plugin_dir_and_store_dir() {
    let f = SealGatedFixture::new();
    let root = f.env.root.path();

    // 1. Mismatched `plugin_dir` in user config -> exit 3.
    let decoy_plugins = root.join("decoy-plugins");
    std::fs::create_dir(&decoy_plugins).unwrap();
    chmod(&decoy_plugins, 0o700);
    let decoy_bin = decoy_plugins.join("age-plugin-unencrypted");
    script_at(&decoy_bin, "exit 0");

    let bad_plugin_cfg = root.join("bad-plugin-config.toml");
    let orig_cfg = std::fs::read_to_string(&f.env.config_file).unwrap();
    let mutated_plugin_cfg = orig_cfg.replace(
        &root.join("plugins").display().to_string(),
        &decoy_plugins.display().to_string(),
    );
    std::fs::write(&bad_plugin_cfg, mutated_plugin_cfg).unwrap();
    chmod(&bad_plugin_cfg, 0o600);

    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        [
            "--config",
            bad_plugin_cfg.to_str().unwrap(),
            "seal",
            "tok",
            "--store",
            "vault",
        ],
        Some(b"secret"),
    );
    assert_eq!(
        code(&out),
        3,
        "mismatched plugin_dir must be refused: {}",
        stderr(&out)
    );

    // 2. Mismatched store `dir` in user config -> exit 3.
    let decoy_vault = root.join("decoy-vault");
    std::fs::create_dir(&decoy_vault).unwrap();
    chmod(&decoy_vault, 0o700);

    let bad_dir_cfg = root.join("bad-dir-config.toml");
    let mutated_dir_cfg = orig_cfg.replace(
        &format!("dir = \"{}\"", f.vault_dir.display()),
        &format!("dir = \"{}\"", decoy_vault.display()),
    );
    std::fs::write(&bad_dir_cfg, mutated_dir_cfg).unwrap();
    chmod(&bad_dir_cfg, 0o600);

    let out = run_cmd(
        f.seal_cmd_headless_agent(),
        [
            "--config",
            bad_dir_cfg.to_str().unwrap(),
            "seal",
            "tok",
            "--store",
            "vault",
        ],
        Some(b"secret"),
    );
    assert_eq!(
        code(&out),
        3,
        "mismatched store dir must be refused: {}",
        stderr(&out)
    );
}
