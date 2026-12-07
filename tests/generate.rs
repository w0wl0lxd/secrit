//! Integration tests for `secrit generate` (PLAN-v0.2 section 7.2, S14, T46).

mod common;

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{TestEnv, assert_absent, code, no_tty, run_cmd, stderr};

const PROMPT: &[u8] = b"type the name: ";

fn setup_binary_dir(env: &TestEnv) -> PathBuf {
    let dir = env.root.path().join("store").join("blobs");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        &env.sops_config,
        format!(
            "creation_rules:\n  - path_regex: '(^|/)blobs/[^/]+\\.bin$'\n    age: {}\n",
            env.recipients.join(",")
        ),
    )
    .unwrap();
    let section = format!(
        "backend = \"sops\"\nformat = \"binary\"\ndir = \"{}\"\nsops_config = \"{}\"\nage_key_file = \"{}\"\n",
        dir.display(),
        env.sops_config.display(),
        env.key_file.display()
    );
    env.write_store_config(&section, &format!("sops = \"{}\"", env.sops.display()), 120);
    dir
}

fn decrypt_binary_file(env: &TestEnv, path: &Path) -> Vec<u8> {
    let out = env
        .sops_cmd()
        .args([
            "decrypt",
            "--input-type",
            "binary",
            "--output-type",
            "binary",
        ])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sops binary decrypt failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn get_stdout(env: &TestEnv, name: &str) -> (std::process::Output, Vec<u8>) {
    let dest = env.root.path().join("get.out");
    let _ = std::fs::remove_file(&dest);
    let envs = [
        ("GET_BIN", OsStr::new(common::BIN)),
        ("GET_NAME", OsStr::new(name)),
        ("GET_OUT", dest.as_os_str()),
    ];
    let inner = "umask 077; exec \"$GET_BIN\" get \"$GET_NAME\" --stdout > \"$GET_OUT\"";
    let out = env.under_script_env(inner, &envs);
    (out, std::fs::read(&dest).unwrap_or_default())
}

/// S14 acceptance: `generate n` stores 32 `alnum` chars, prints only status on
/// stderr (never stdout, never the value), and `get --stdout n` yields 32
/// bytes matching the stored value.
#[test]
fn generate_default_stores_32_alnum_chars_and_never_prints_value() {
    let env = TestEnv::new();
    let out = env.run(["generate", "n"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "generate wrote to stdout");
    let err = stderr(&out);
    assert!(
        err.contains("stored n (32 chars, ~190 bits)"),
        "unexpected stderr: {err}"
    );

    let val = env.decrypt_at("n").unwrap();
    let stored = val.as_str().expect("stored value must be a string");
    assert_eq!(stored.len(), 32);
    assert!(stored.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_absent(&out, stored);

    let (get_out, raw) = get_stdout(&env, "n");
    assert_eq!(code(&get_out), 0, "{}", stderr(&get_out));
    assert_eq!(raw.len(), 32);
    assert_eq!(raw, stored.as_bytes());
}

/// Nested names (`a/b`) work with `generate` on a hierarchical YAML store.
#[test]
fn generate_nested_name_stores_and_reads_back() {
    let env = TestEnv::new();
    let out = env.run(["generate", "a/b"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "generate wrote to stdout");
    assert!(
        stderr(&out).contains("stored a/b (32 chars, ~190 bits)"),
        "{}",
        stderr(&out)
    );

    let val = env.decrypt_at("a/b").unwrap();
    let stored = val.as_str().expect("stored value must be a string");
    assert_eq!(stored.len(), 32);
    assert!(stored.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_absent(&out, stored);

    let (get_out, raw) = get_stdout(&env, "a/b");
    assert_eq!(code(&get_out), 0, "{}", stderr(&get_out));
    assert_eq!(raw, stored.as_bytes());
}

/// Every charset and `--strict` produce valid values of the requested length
/// and never print the generated value.
#[test]
fn generate_charsets_and_strict() {
    let env = TestEnv::new();
    let cases: &[(&str, &str, usize, &str)] = &[
        ("c-alnum", "alnum", 32, "32 chars, ~190 bits"),
        ("c-sym", "alnum-symbols", 24, "24 chars, ~157 bits"),
        ("c-hex", "hex", 32, "32 chars, ~128 bits"),
        ("c-b64", "base64url", 24, "24 chars, ~144 bits"),
    ];
    for &(name, charset, len, want_status) in cases {
        let len_s = len.to_string();
        let out = env.run(
            [
                "generate",
                name,
                "--charset",
                charset,
                "--length",
                &len_s,
                "--strict",
            ],
            None,
        );
        assert_eq!(code(&out), 0, "{name}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{name}: wrote to stdout");
        assert!(
            stderr(&out).contains(&format!("stored {name} ({want_status})")),
            "{name}: {}",
            stderr(&out)
        );
        let val = env.decrypt_at(name).unwrap();
        let s = val.as_str().unwrap();
        assert_eq!(s.len(), len, "{name}");
        assert_absent(&out, s);
        match charset {
            "alnum" => {
                assert!(s.bytes().all(|b| b.is_ascii_alphanumeric()));
                assert!(s.bytes().any(|b| b.is_ascii_uppercase()));
                assert!(s.bytes().any(|b| b.is_ascii_lowercase()));
                assert!(s.bytes().any(|b| b.is_ascii_digit()));
            }
            "alnum-symbols" => {
                assert!(s.bytes().all(|b| (0x21..=0x7e).contains(&b)));
                assert!(s.bytes().any(|b| b.is_ascii_uppercase()));
                assert!(s.bytes().any(|b| b.is_ascii_lowercase()));
                assert!(s.bytes().any(|b| b.is_ascii_digit()));
                assert!(s.bytes().any(|b| b.is_ascii_punctuation()));
            }
            "hex" => {
                assert!(s.bytes().all(|b| b"0123456789abcdef".contains(&b)));
                assert!(s.bytes().any(|b| b.is_ascii_digit()));
                assert!(s.bytes().any(|b| b"abcdef".contains(&b)));
            }
            "base64url" => {
                assert!(
                    s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                );
                assert!(s.bytes().any(|b| b.is_ascii_uppercase()));
                assert!(s.bytes().any(|b| b.is_ascii_lowercase()));
                assert!(s.bytes().any(|b| b.is_ascii_digit()));
                assert!(s.bytes().any(|b| b == b'-' || b == b'_'));
            }
            other => panic!("unexpected charset {other}"),
        }
    }
}

/// Weak parameters (< 128 bits) are refused with exit 3 unless `--allow-weak`.
#[test]
fn weak_parameters_are_refused_unless_allow_weak() {
    let env = TestEnv::new();
    let before = env.store_bytes();

    // 16 alnum chars ~= 95 bits -> refused (exit 3), store untouched.
    let out = env.run(["generate", "short", "--length", "16"], None);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(stderr(&out).contains("128 bits"), "{}", stderr(&out));
    assert!(stderr(&out).contains("--allow-weak"), "{}", stderr(&out));
    assert_eq!(env.store_bytes(), before);

    // 31 hex chars = 124 bits -> refused (exit 3).
    let out = env.run(
        [
            "generate",
            "short-hex",
            "--charset",
            "hex",
            "--length",
            "31",
        ],
        None,
    );
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert_eq!(env.store_bytes(), before);

    // With --allow-weak it succeeds and stores the requested length.
    let out = env.run(
        ["generate", "short", "--length", "16", "--allow-weak"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let val = env.decrypt_at("short").unwrap();
    assert_eq!(val.as_str().unwrap().len(), 16);
    assert_absent(&out, val.as_str().unwrap());

    // Zero length and --strict shorter than class count exit 2 (usage).
    let out = env.run(["generate", "z", "--length", "0", "--allow-weak"], None);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    let out = env.run(
        ["generate", "s", "--length", "2", "--strict", "--allow-weak"],
        None,
    );
    assert_eq!(code(&out), 2, "{}", stderr(&out));
}

/// Existing name is refused without `--replace`; `--replace` overwrites and
/// keeps a backup.
#[test]
fn generate_requires_replace_to_overwrite_and_keeps_backup() {
    let env = TestEnv::new();
    let out = env.run(["generate", "tok"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let first = env.decrypt_at("tok").unwrap().as_str().unwrap().to_owned();
    let before = env.store_bytes();

    let out = env.run(["generate", "tok"], None);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(stderr(&out).contains("already exists"), "{}", stderr(&out));
    assert_eq!(env.store_bytes(), before);

    let out = env.run(["generate", "tok", "--replace"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let second = env.decrypt_at("tok").unwrap().as_str().unwrap().to_owned();
    assert_ne!(first, second);
    assert_absent(&out, &second);
    assert_eq!(env.backups().len(), 1);
}

/// `--bytes N` writes N raw random bytes on a binary store and is refused with
/// exit 3 on a text-only store.
#[test]
fn generate_bytes_on_binary_store_and_refused_on_yaml_store() {
    let yaml_env = TestEnv::new();
    let out = yaml_env.run(["generate", "raw", "--bytes", "32"], None);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(stderr(&out).contains("binary"), "{}", stderr(&out));

    let bin_env = TestEnv::new();
    let dir = setup_binary_dir(&bin_env);

    // 15 bytes = 120 bits -> refused (exit 3) even on a binary store.
    let out = bin_env.run(["generate", "weakbin", "--bytes", "15"], None);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(!dir.join("weakbin.bin").exists());

    // With --allow-weak, 15 raw bytes are accepted and decrypt to 15 bytes.
    let out = bin_env.run(
        ["generate", "weakbin", "--bytes", "15", "--allow-weak"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(
        stderr(&out).contains("stored weakbin (15 bytes, ~120 bits)"),
        "{}",
        stderr(&out)
    );
    let weak_decrypted = decrypt_binary_file(&bin_env, &dir.join("weakbin.bin"));
    assert_eq!(weak_decrypted.len(), 15);
    assert!(
        !out.stderr
            .windows(15)
            .any(|w| w == weak_decrypted.as_slice())
    );

    // 32 bytes = 256 bits -> stored and decrypts to exact 32 bytes.
    let out = bin_env.run(["generate", "key32", "--bytes", "32"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(
        stderr(&out).contains("stored key32 (32 bytes, ~256 bits)"),
        "{}",
        stderr(&out)
    );
    let decrypted = decrypt_binary_file(&bin_env, &dir.join("key32.bin"));
    assert_eq!(decrypted.len(), 32);
    assert!(!out.stderr.windows(32).any(|w| w == decrypted.as_slice()));

    let (get_out, fetched) = get_stdout(&bin_env, "key32");
    assert_eq!(code(&get_out), 0, "{}", stderr(&get_out));
    assert_eq!(fetched, decrypted);
}

/// Write gate (T27, Q13, Q21): `generate` with no terminal is refused (exit 3);
/// under an agent on a terminal it asks for the name and rejects `y`.
#[test]
fn write_gate_applies_to_generate() {
    let env = TestEnv::new();
    let before = env.store_bytes();

    // No terminal -> refused with exit 3, store untouched.
    let out = run_cmd(no_tty(&env.gate_cmd()), ["generate", "gated"], None);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(stderr(&out).contains("no terminal"), "{}", stderr(&out));
    assert_eq!(env.store_bytes(), before);

    // Under an agent on a terminal: `y` does not confirm.
    let mut agent = env.gate_cmd();
    agent.env("CLAUDECODE", "1").env("S_BIN", common::BIN);
    let out = env.under_script_answer(
        &agent,
        "set -- \"$S_BIN\"; unset S_BIN; exec \"$1\" generate gated",
        PROMPT,
        b"y\n",
    );
    let t = String::from_utf8_lossy(&out.stdout);
    assert_eq!(code(&out), 3, "{t}");
    assert!(t.contains("not confirmed"), "{t}");
    assert_eq!(env.store_bytes(), before);

    // Typing the exact name confirms and stores the generated value.
    let out = env.under_script_answer(
        &agent,
        "set -- \"$S_BIN\"; unset S_BIN; exec \"$1\" generate gated",
        PROMPT,
        b"gated\n",
    );
    let t = String::from_utf8_lossy(&out.stdout);
    assert_eq!(code(&out), 0, "{t}");
    assert!(t.contains("To generate 'gated' in "), "{t}");
    let val = env.decrypt_at("gated").unwrap();
    let s = val.as_str().unwrap();
    assert_eq!(s.len(), 32);
    assert!(!t.contains(s), "generated value appeared on terminal");
}
