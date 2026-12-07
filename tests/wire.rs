//! Integration tests for `secrit wire` (PLAN 4.8, v0.2 plan 5.7, S15):
//! all wire targets (`nix`, `hm`, `env`, `systemd`, `systemd-creds`,
//! `compose`, `k8s`, `dotenv`), opaque backend refusal, shell quoting,
//! nested names, binary and `yaml-dir` stores, and store-wide collision
//! checks.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::fixture::Fixture;
use common::fixture_pass::PassFixture;
use common::{TestEnv, code, run_cmd, stderr};

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn with_git(env: &TestEnv) -> Command {
    let mut c = env.cmd();
    let dirs: Vec<PathBuf> = [&env.sops, &env.age_keygen, &common::git()]
        .iter()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .collect();
    c.env("PATH", std::env::join_paths(dirs).unwrap());
    c
}

fn git(env: &TestEnv, repo: &Path, args: &[&str]) {
    let st = Command::new(common::git())
        .env_clear()
        .env("HOME", &env.home)
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?} failed");
}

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

fn setup_yaml_dir(env: &TestEnv) -> PathBuf {
    let dir = env.root.path().join("store").join("vault");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        &env.sops_config,
        format!(
            "creation_rules:\n  - path_regex: '(^|/)vault/[^/]+\\.yaml$'\n    age: {}\n",
            env.recipients.join(",")
        ),
    )
    .unwrap();
    let section = format!(
        "backend = \"sops\"\nformat = \"yaml-dir\"\ndir = \"{}\"\nsops_config = \"{}\"\nage_key_file = \"{}\"\n",
        dir.display(),
        env.sops_config.display(),
        env.key_file.display()
    );
    env.write_store_config(&section, &format!("sops = \"{}\"", env.sops.display()), 120);
    dir
}

/// Moved from `tests/setup.rs`: NixOS `nix` format stanza, flake-relative
/// path, git ignore/add/spell-checker hints, and `nixos-rebuild` hint.
#[test]
fn wire_prints_the_stanza_and_the_commands() {
    let env = TestEnv::new();
    assert_eq!(code(&env.store_value("gh-token", b"v\n")), 0);
    let out = env.run(["wire", "gh-token", "--owner", "alice"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let want = format!(
        "sops.secrets.\"gh-token\" = {{\n  sopsFile = {}; # absolute; pure flake evaluation needs a path inside the flake\n  format = \"yaml\";\n  owner = \"alice\";\n}};\n",
        env.store_file.display()
    );
    assert_eq!(stdout(&out), want);
    assert!(!stderr(&out).contains("nixos-rebuild"), "{}", stderr(&out));

    let flake = env.store_dir.parent().unwrap().to_path_buf();
    env.write_config(&format!(
        "\n[nix]\nflake = \"{}\"\nhost = \"box\"\n",
        flake.display()
    ));
    let repo = &flake;
    git(&env, repo, &["init", "-q"]);
    let mut cmd = with_git(&env);
    cmd.env("USER", "bob");
    let out = run_cmd(cmd, ["wire", "gh-token"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("  sopsFile = ./secrets/main.yaml; # relative to "),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("owner = \"bob\";"),
        "{}",
        stdout(&out)
    );
    let err = stderr(&out);
    assert!(
        err.contains(&format!(
            "then run: git -C {} add secrets/main.yaml",
            repo.display()
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!(
            "then run: sudo nixos-rebuild switch --flake {}#box",
            flake.display()
        )),
        "{err}"
    );
    // A-6 and B-4: the ignore line and the spell-checker reminder.
    let ignore_line = format!(
        "then run: echo '.*.secrit-*' >> {}\n",
        repo.join(".gitignore").display()
    );
    assert!(err.contains(&ignore_line), "{err}");
    assert!(
        err.contains(&format!(
            "then: if a pre-commit spell checker (such as typos) runs in {}, exclude secrets/main.yaml from it; ciphertext can fail it",
            repo.display()
        )),
        "{err}"
    );

    std::fs::write(repo.join(".gitignore"), ".*.secrit-*.yaml\n").unwrap();
    git(&env, repo, &["add", ".gitignore", "secrets/main.yaml"]);
    let mut cmd = with_git(&env);
    cmd.env("USER", "bob");
    let out = run_cmd(cmd, ["wire", "gh-token"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(!err.contains("then run: echo"), "{err}");
    assert!(!err.contains("git -C"), "{err}");
    assert!(!err.contains("spell checker"), "{err}");
    assert!(err.contains("then run: sudo nixos-rebuild"), "{err}");
}

/// Moved from `tests/setup.rs`: missing secret warning, owner validation,
/// `env` format output, and invalid name exit 3.
#[test]
fn wire_checks_its_input() {
    let env = TestEnv::new();
    let out = env.run(["wire", "absent", "--owner", "alice"], None);
    assert_eq!(code(&out), 0);
    assert!(stderr(&out).contains("absent is not in the store yet"));
    let out = env.run(["wire", "n", "--owner", "a\";x"], None);
    assert_eq!(code(&out), 2);
    assert!(stdout(&out).is_empty());
    let out = env.run(["wire", "n"], None);
    assert_eq!(code(&out), 2, "no USER: {}", stderr(&out));
    assert!(stderr(&out).contains("pass --owner"));
    let out = env.run(["wire", "gh.token", "--format", "env"], None);
    assert_eq!(stdout(&out), "GH_TOKEN_FILE=/run/secrets/gh.token\n");
    let out = env.run(["wire", "bad//name", "--owner", "a"], None);
    assert_eq!(code(&out), 3);
    let out = env.run(
        [
            "wire", "n", "--owner", "alice", "--format", "systemd", "--user",
        ],
        None,
    );
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stdout(&out).is_empty());
    assert!(
        stderr(&out).contains("--user applies only to --format systemd-creds"),
        "{}",
        stderr(&out)
    );
}

/// Exact stdout for every wire target (`nix`, `hm`, `env`, `systemd`,
/// `systemd-creds`, `systemd-creds --user`, `compose`, `k8s`, `dotenv`) on a
/// sops YAML store.
#[test]
fn exact_stdout_for_every_format_on_sops_yaml() {
    let env = TestEnv::new();
    assert_eq!(code(&env.store_value("gh-token", b"v\n")), 0);
    let file = env.store_file.display();

    // nix
    let out = env.run(
        ["wire", "gh-token", "--owner", "alice", "--format", "nix"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "sops.secrets.\"gh-token\" = {{\n  sopsFile = {file}; # absolute; pure flake evaluation needs a path inside the flake\n  format = \"yaml\";\n  owner = \"alice\";\n}};\n"
        )
    );

    // hm (needs no --owner, emits After=sops-nix.service hint on stderr)
    let out = env.run(["wire", "gh-token", "--format", "hm"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "sops.secrets.\"gh-token\" = {{\n  sopsFile = {file}; # absolute; pure flake evaluation needs a path inside the flake\n  format = \"yaml\";\n}};\n"
        )
    );
    assert!(
        stderr(&out).contains("After=sops-nix.service"),
        "{}",
        stderr(&out)
    );
    assert!(
        !stderr(&out).contains("nixos-rebuild"),
        "hm must not print nixos-rebuild: {}",
        stderr(&out)
    );

    // env
    let out = env.run(["wire", "gh-token", "--format", "env"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out), "GH_TOKEN_FILE=/run/secrets/gh-token\n");

    // systemd
    let out = env.run(
        ["wire", "gh-token", "--owner", "svc", "--format", "systemd"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!(
            "sops.secrets.\"gh-token\" = {{\n  sopsFile = {file}; # absolute; pure flake evaluation needs a path inside the flake\n  format = \"yaml\";\n  owner = \"svc\";\n}};\n\n[Service]\nLoadCredential=gh-token:/run/secrets/gh-token\n"
        )
    );

    // systemd-creds (system form)
    let out = env.run(["wire", "gh-token", "--format", "systemd-creds"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main get --stdout gh-token | sudo systemd-creds encrypt --name=gh-token - /etc/credstore.encrypted/gh-token\n\n[Service]\nLoadCredentialEncrypted=gh-token\n"
    );

    // systemd-creds --user (per-user form, V19)
    let out = env.run(
        ["wire", "gh-token", "--format", "systemd-creds", "--user"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main get --stdout gh-token | systemd-creds encrypt --user --name=gh-token - \"$HOME/.config/credstore.encrypted/gh-token\"\n\n[Service]\nLoadCredentialEncrypted=gh-token\n"
    );

    // compose
    let out = env.run(["wire", "gh-token", "--format", "compose"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrets:\n  gh-token:\n    environment: GH_TOKEN\n\nsecrit --store main run --env GH_TOKEN=gh-token -- docker compose up -d\n"
    );

    // k8s
    let out = env.run(["wire", "gh-token", "--format", "k8s"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main run --file GH_TOKEN=gh-token -- sh -c 'kubectl create secret generic SECRET --from-file=gh-token=\"$GH_TOKEN\"'\n"
    );

    // dotenv on a non-dotenv store prints `secrit run --env`
    let out = env.run(["wire", "gh-token", "--format", "dotenv"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main run --env GH_TOKEN=gh-token -- CMD\n"
    );
}

/// Nested name `a/b`: `nix`/`hm` emit `key = "a/b";`, `env` maps `/` to
/// `_` (`A_B_FILE=/run/secrets/a/b`), `systemd` maps credential ID `/` to
/// `_` (`LoadCredential=a_b:/run/secrets/a/b`), `systemd-creds` uses `a_b`,
/// `compose`, `k8s`, and `dotenv` map `/` cleanly.
#[test]
fn nested_name_mapping_across_formats() {
    let env = TestEnv::new();
    assert_eq!(code(&env.store_value("a/b", b"v\n")), 0);

    let out = env.run(["wire", "a/b", "--format", "env"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(stdout(&out), "A_B_FILE=/run/secrets/a/b\n");

    let out = env.run(
        ["wire", "a/b", "--owner", "svc", "--format", "systemd"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  key = \"a/b\";\n"), "{text}");
    assert!(
        text.ends_with("\n[Service]\nLoadCredential=a_b:/run/secrets/a/b\n"),
        "{text}"
    );

    let out = env.run(["wire", "a/b", "--format", "hm"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  key = \"a/b\";\n};\n"), "{text}");
    assert!(!text.contains("owner ="), "{text}");

    let out = env.run(["wire", "a/b", "--format", "systemd-creds"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main get --stdout a/b | sudo systemd-creds encrypt --name=a_b - /etc/credstore.encrypted/a_b\n\n[Service]\nLoadCredentialEncrypted=a_b\n"
    );

    let out = env.run(["wire", "a/b", "--format", "compose"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrets:\n  a_b:\n    environment: A_B\n\nsecrit --store main run --env A_B=a/b -- docker compose up -d\n"
    );

    let out = env.run(["wire", "a/b", "--format", "k8s"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main run --file A_B=a/b -- sh -c 'kubectl create secret generic SECRET --from-file=a_b=\"$A_B\"'\n"
    );

    let out = env.run(["wire", "a/b", "--format", "dotenv"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main run --env A_B=a/b -- CMD\n"
    );
}

/// Collision detection (v0.2 plan 5.7): a store containing both `a/b` and
/// `a_b` exits 3 for `env`, `systemd`, `systemd-creds`, `compose`, `k8s`, and
/// `dotenv` (non-dotenv store), naming both colliding secrets — even when
/// wiring an unrelated third secret.
#[test]
fn store_wide_collision_exits_3_and_names_both_secrets() {
    let env = TestEnv::new();
    assert_eq!(code(&env.store_value("a/b", b"1\n")), 0);
    assert_eq!(code(&env.store_value("a_b", b"2\n")), 0);
    assert_eq!(code(&env.store_value("clean", b"3\n")), 0);

    for (args, kind) in [
        (&["wire", "a/b", "--format", "env"][..], "env"),
        (&["wire", "clean", "--format", "env"][..], "env-unrelated"),
        (
            &["wire", "a/b", "--owner", "svc", "--format", "systemd"][..],
            "systemd",
        ),
        (
            &["wire", "clean", "--owner", "svc", "--format", "systemd"][..],
            "systemd-unrelated",
        ),
        (
            &["wire", "a/b", "--format", "systemd-creds"][..],
            "systemd-creds",
        ),
        (&["wire", "a/b", "--format", "compose"][..], "compose"),
        (&["wire", "a/b", "--format", "k8s"][..], "k8s"),
        (&["wire", "a/b", "--format", "dotenv"][..], "dotenv"),
    ] {
        let out = env.run(args, None);
        let err = stderr(&out);
        assert_eq!(code(&out), 3, "{kind}: {err}");
        assert!(out.stdout.is_empty(), "{kind} wrote stdout");
        assert!(err.contains("'a/b'"), "{kind}: missing a/b in {err}");
        assert!(err.contains("'a_b'"), "{kind}: missing a_b in {err}");
    }

    // `nix` and `hm` keep the exact paths and have no flattened variable/ID
    // collision, so they still succeed.
    let out = env.run(["wire", "a/b", "--owner", "svc", "--format", "nix"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let out = env.run(["wire", "a/b", "--format", "hm"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
}

/// `a.b` vs `a_b` collides on variable-name targets (`env`, `compose`,
/// `dotenv`), while `systemd` keeps `.` in credential IDs (`a.b` != `a_b`).
#[test]
fn dot_vs_underscore_collides_for_env_but_not_systemd() {
    let env = TestEnv::new();
    assert_eq!(code(&env.store_value("a.b", b"1\n")), 0);
    assert_eq!(code(&env.store_value("a_b", b"2\n")), 0);

    let out = env.run(["wire", "a.b", "--format", "env"], None);
    let err = stderr(&out);
    assert_eq!(code(&out), 3, "{err}");
    assert!(err.contains("'a.b'") && err.contains("'a_b'"), "{err}");

    let out = env.run(
        ["wire", "a.b", "--owner", "svc", "--format", "systemd"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains("LoadCredential=a.b:/run/secrets/a.b\n"),
        "{}",
        stdout(&out)
    );
}

/// `dotenv` format on a dotenv store prints `sops exec-env FILE 'CMD'` (no
/// file written, no value printed), while `nix`, `hm`, `env`, and `systemd`
/// exit 3 because sops-nix only exposes dotenv whole.
#[test]
fn dotenv_target_on_dotenv_store_prints_sops_exec_env() {
    let env = TestEnv::with_format("dotenv");
    assert_eq!(
        code(&env.store_value("API_KEY", b"dotenv-canary-9a3f\n")),
        0
    );

    let out = env.run(["wire", "API_KEY", "--format", "dotenv"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        format!("sops exec-env {} 'CMD'\n", env.store_file.display())
    );
    assert!(!stdout(&out).contains("dotenv-canary-9a3f"));

    for args in [
        &["wire", "API_KEY", "--owner", "u", "--format", "nix"][..],
        &["wire", "API_KEY", "--format", "hm"][..],
        &["wire", "API_KEY", "--format", "env"][..],
        &["wire", "API_KEY", "--owner", "u", "--format", "systemd"][..],
    ] {
        let out = env.run(args, None);
        let err = stderr(&out);
        assert_eq!(code(&out), 3, "{args:?}: {err}");
        assert!(out.stdout.is_empty(), "{args:?} wrote stdout");
        assert!(err.contains("systemd-creds, compose, k8s, dotenv"), "{err}");
    }
}

/// Opaque backend (`pass`): `nix`, `hm`, `env`, `systemd` exit 3 and name
/// the formats that work; `systemd-creds`, `compose`, `k8s`, and `dotenv`
/// succeed with exact output.
#[test]
fn opaque_pass_backend_refuses_sops_targets_and_allows_generic_targets() {
    let f = PassFixture::new();
    let out = f.store_value("api-token", b"v\n");
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    for format in ["nix", "hm", "env", "systemd"] {
        let out = f.run(["wire", "api-token", "--format", format], None);
        let err = stderr(&out);
        assert_eq!(code(&out), 3, "{format}: {err}");
        assert!(out.stdout.is_empty(), "{format} wrote stdout");
        assert!(err.contains("uses the pass backend"), "{format}: {err}");
        assert!(err.contains("systemd-creds, compose, k8s, dotenv"), "{err}");
    }

    let out = f.run(["wire", "api-token", "--format", "systemd-creds"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main get --stdout api-token | sudo systemd-creds encrypt --name=api-token - /etc/credstore.encrypted/api-token\n\n[Service]\nLoadCredentialEncrypted=api-token\n"
    );

    let out = f.run(["wire", "api-token", "--format", "compose"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrets:\n  api-token:\n    environment: API_TOKEN\n\nsecrit --store main run --env API_TOKEN=api-token -- docker compose up -d\n"
    );

    let out = f.run(["wire", "api-token", "--format", "k8s"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main run --file API_TOKEN=api-token -- sh -c 'kubectl create secret generic SECRET --from-file=api-token=\"$API_TOKEN\"'\n"
    );

    let out = f.run(["wire", "api-token", "--format", "dotenv"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "secrit --store main run --env API_TOKEN=api-token -- CMD\n"
    );
}

/// Shell quoting of store names, config paths, and dotenv file paths with
/// spaces or shell metacharacters.
#[test]
fn shell_quoting_of_printed_paths_and_store_names() {
    let env = TestEnv::new();
    let odd_dir = env.root.path().join("my dir's");
    std::fs::create_dir_all(&odd_dir).unwrap();
    let odd_cfg = odd_dir.join("cfg file.toml");
    let odd_env = odd_dir.join("app $1.env");
    // Create a valid dotenv store at `odd_env` with a matching `.sops.yaml`.
    std::fs::write(
        odd_dir.join(".sops.yaml"),
        format!(
            "creation_rules:\n  - path_regex: '.*\\.env$'\n    age: {}\n",
            env.recipients.join(",")
        ),
    )
    .unwrap();
    let cfg_text = format!(
        "default_store = \"prod box\"\n\n[stores.\"prod box\"]\nbackend = \"sops\"\nfile = \"{}\"\nformat = \"dotenv\"\nage_key_file = \"{}\"\n\n[tools]\nsops = \"{}\"\n",
        odd_env.display(),
        env.key_file.display(),
        env.sops.display(),
    );
    std::fs::write(&odd_cfg, cfg_text).unwrap();
    std::fs::set_permissions(&odd_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();

    // `dotenv` target quotes the `.env` path with spaces and `$1`.
    let out = env.run(
        [
            "--config",
            odd_cfg.to_str().unwrap(),
            "wire",
            "TOKEN",
            "--format",
            "dotenv",
        ],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let expected_env = format!("'{}'", odd_env.to_string_lossy().replace('\'', "'\\''"));
    assert_eq!(
        stdout(&out),
        format!("sops exec-env {expected_env} 'CMD'\n")
    );

    // `compose`, `k8s`, `systemd-creds` quote both `--config` and `--store`.
    let expected_cfg = format!("'{}'", odd_cfg.to_string_lossy().replace('\'', "'\\''"));
    let out = env.run(
        [
            "--config",
            odd_cfg.to_str().unwrap(),
            "wire",
            "TOKEN",
            "--format",
            "compose",
        ],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains(&format!(
            "secrit --config {expected_cfg} --store 'prod box' run --env TOKEN=TOKEN -- docker compose up -d\n"
        )),
        "{}",
        stdout(&out)
    );

    let out = env.run(
        [
            "--config",
            odd_cfg.to_str().unwrap(),
            "wire",
            "TOKEN",
            "--format",
            "systemd-creds",
        ],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(
        stdout(&out).contains(&format!(
            "secrit --config {expected_cfg} --store 'prod box' get --stdout TOKEN |"
        )),
        "{}",
        stdout(&out)
    );
}

/// Binary and `yaml-dir` per-name sops stores emit accurate `nix`, `hm`,
/// and `systemd` stanzas.
#[test]
fn binary_and_yaml_dir_store_stanzas() {
    // Binary store
    let env = TestEnv::new();
    let _dir = setup_binary_dir(&env);
    std::fs::create_dir(env.root.path().join("store").join(".git")).unwrap();
    std::fs::write(env.root.path().join("store").join("flake.nix"), "{}\n").unwrap();
    assert_eq!(
        code(&env.run(["store", "--binary", "tls.key"], Some(b"\x00\x01bin"))),
        0
    );

    let out = env.run(
        ["wire", "tls.key", "--owner", "nginx", "--format", "nix"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  sopsFile = ./blobs/tls.key.bin;"), "{text}");
    assert!(text.contains("  format = \"binary\";\n"), "{text}");
    assert!(text.contains("  owner = \"nginx\";\n};\n"), "{text}");

    let out = env.run(["wire", "tls.key", "--format", "hm"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  sopsFile = ./blobs/tls.key.bin;"), "{text}");
    assert!(text.contains("  format = \"binary\";\n};\n"), "{text}");
    assert!(!text.contains("owner ="), "{text}");

    let out = env.run(
        ["wire", "tls.key", "--owner", "nginx", "--format", "systemd"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("  format = \"binary\";\n"), "{text}");
    assert!(
        text.ends_with("\n[Service]\nLoadCredential=tls.key:/run/secrets/tls.key\n"),
        "{text}"
    );

    // yaml-dir store
    let env = TestEnv::new();
    let _dir = setup_yaml_dir(&env);
    std::fs::create_dir(env.root.path().join("store").join(".git")).unwrap();
    std::fs::write(env.root.path().join("store").join("flake.nix"), "{}\n").unwrap();
    assert_eq!(code(&env.store_value("api_key", b"v\n")), 0);

    let out = env.run(["wire", "api_key", "--format", "hm"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("  sopsFile = ./vault/api_key.yaml;"),
        "{text}"
    );
    assert!(text.contains("  format = \"yaml\";\n};\n"), "{text}");
    assert!(!text.contains("owner ="), "{text}");

    let out = env.run(
        ["wire", "api_key", "--owner", "app", "--format", "systemd"],
        None,
    );
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("  sopsFile = ./vault/api_key.yaml;"),
        "{text}"
    );
    assert!(text.contains("  format = \"yaml\";\n"), "{text}");
    assert!(
        text.ends_with("\n[Service]\nLoadCredential=api_key:/run/secrets/api_key\n"),
        "{text}"
    );
}
