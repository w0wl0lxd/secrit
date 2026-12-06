//! Integration tests for tool resolution without Nix (v0.2 plan 8.1, S16):
//! `PATH` trust for `sops` and `gpg` (T52), version-manager shim refusal with
//! hints, `doctor` tool-source rows (`baked`, `config`, `PATH`), and the
//! `NotFound` hint.
//!
//! In `nix flake check`, `SECRIT_SOPS_BIN`, `SECRIT_AGE_KEYGEN_BIN` and
//! `SECRIT_GPG_BIN` are baked into the binary at build time. Tests that
//! exercise the `PATH` fallback check `secrit --version` first and skip the
//! `PATH`-only assertions when a baked path would take precedence over
//! `PATH` (unit tests in `src/tools.rs` and `src/cmd/doctor.rs` always cover
//! the unbaked branch regardless of build environment).

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::fixture::Fixture;
use common::fixture_pass::PassFixture;
use common::{TestEnv, code, run_cmd, stderr};
use serde_json::Value;

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Whether this binary has no baked-in tool path for `tool` (`sops` or `gpg`).
fn is_unbaked(tool: &str) -> bool {
    let out = Command::new(common::BIN).arg("--version").output().unwrap();
    assert!(out.status.success());
    let text = stdout(&out);
    text.lines()
        .any(|l| l.starts_with(&format!("{tool}: ")) && l.contains("not baked in"))
}

/// Make an executable wrapper script at `dir/name` forwarding to `target`.
fn wrapper(dir: &Path, name: &str, target: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join(name);
    std::fs::write(
        &p,
        format!("#!/bin/sh\nexec '{}' \"$@\"\n", target.display()),
    )
    .unwrap();
    chmod(&p, 0o755);
    p
}

/// T52 (v0.2 plan 8.1): a `sops` in a group-writable `PATH` directory is
/// refused with exit 3 before it can run, and the same holds when configured
/// or symlinked from a group-writable directory.
#[test]
fn sops_in_group_writable_dir_is_refused() {
    let env = TestEnv::new();
    let shared = env.root.path().join("shared-sops");
    let marker = env.root.path().join("sops-ran");
    std::fs::create_dir_all(&shared).unwrap();
    let sops = shared.join("sops");
    std::fs::write(
        &sops,
        format!("#!/bin/sh\n: > '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    chmod(&sops, 0o755);
    chmod(&shared, 0o775);

    // Configured path in a group-writable directory: always exercised, even
    // when the binary has baked Nix paths.
    env.write_config_with(&sops, "");
    let out = env.store_value("n", b"secret-canary-t52");
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("writable by group or others"),
        "{}",
        stderr(&out)
    );
    assert!(!marker.exists(), "the untrusted sops ran");

    // PATH fallback (when built without baked paths, e.g. `cargo nextest`).
    if is_unbaked("sops") {
        env.write_store_config(&env.sops_section(), "sops = \"auto\"\n", 120);
        let mut cmd = env.cmd();
        cmd.env("PATH", &shared);
        let out = run_cmd(cmd, ["store", "n"], Some(b"secret-canary-t52"));
        assert_eq!(code(&out), 3, "{}", stderr(&out));
        assert!(
            stderr(&out).contains("writable by group or others"),
            "{}",
            stderr(&out)
        );
        assert!(!marker.exists(), "the untrusted PATH sops ran");
    }

    chmod(&shared, 0o755);
}

/// T52 (v0.2 plan 8.1): a `gpg` in a group-writable `PATH` directory is
/// refused with exit 3 before it runs.
#[test]
fn gpg_in_group_writable_dir_is_refused() {
    let f = PassFixture::new();
    let shared = f.root.path().join("shared-gpg");
    let marker = f.root.path().join("gpg-ran");
    std::fs::create_dir_all(&shared).unwrap();
    let gpg = shared.join("gpg");
    std::fs::write(
        &gpg,
        format!("#!/bin/sh\n: > '{}'\nexit 0\n", marker.display()),
    )
    .unwrap();
    chmod(&gpg, 0o755);
    chmod(&shared, 0o775);

    // Configured path in a group-writable directory.
    f.write_config_with(&gpg, "");
    let out = f.store_value("n", b"secret-canary-gpg-t52");
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("writable by group or others"),
        "{}",
        stderr(&out)
    );
    assert!(!marker.exists(), "the untrusted gpg ran");

    // PATH fallback when unbaked.
    if is_unbaked("gpg") {
        f.write_store_config(&f.config_section(), "gpg = \"auto\"\n", 120);
        let mut cmd = f.cmd();
        cmd.env("PATH", &shared);
        let out = run_cmd(cmd, ["store", "n"], Some(b"secret-canary-gpg-t52"));
        assert_eq!(code(&out), 3, "{}", stderr(&out));
        assert!(
            stderr(&out).contains("writable by group or others"),
            "{}",
            stderr(&out)
        );
        assert!(!marker.exists(), "the untrusted PATH gpg ran");
    }

    chmod(&shared, 0o755);
}

/// v0.2 plan 8.1: a `sops` under a `mise/shims` directory is refused with
/// exit 3 and a hint pointing at `tools.sops` and `mise which sops`.
#[test]
fn mise_shim_sops_is_refused_with_hint() {
    let env = TestEnv::new();
    let shims = env.root.path().join("mise").join("shims");
    let shim = wrapper(&shims, "sops", &env.sops);
    chmod(&shims, 0o755);

    // Configured shim: always exercised.
    env.write_config_with(&shim, "");
    let out = env.store_value("n", b"v");
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("is a version-manager shim"), "{err}");
    assert!(err.contains("tools.sops"), "{err}");
    assert!(err.contains("mise which sops"), "{err}");

    // PATH shim when unbaked.
    if is_unbaked("sops") {
        env.write_store_config(&env.sops_section(), "sops = \"auto\"\n", 120);
        let mut cmd = env.cmd();
        cmd.env("PATH", &shims);
        let out = run_cmd(cmd, ["store", "n"], Some(b"v"));
        assert_eq!(code(&out), 3, "{}", stderr(&out));
        let err = stderr(&out);
        assert!(err.contains("is a version-manager shim"), "{err}");
        assert!(err.contains("mise which sops"), "{err}");
    }
}

/// v0.2 plan 8.1: `doctor` shows the tool source (`config`, `baked`, or
/// `PATH`) on its tool rows, and `PATH` tools warn while working.
#[test]
fn doctor_shows_tool_source_including_path() {
    let env = TestEnv::new();
    // Default TestEnv sets `tools.sops = "..."` in config.toml.
    let out = env.run(["doctor", "--json"], None);
    assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
    let rows: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    let sops_row = rows.iter().find(|r| r["check"] == "sops").unwrap();
    assert_eq!(sops_row["status"], "ok", "{sops_row}");
    assert!(
        sops_row["detail"].as_str().unwrap().contains("(config)"),
        "{sops_row}"
    );

    if is_unbaked("sops") {
        // Point PATH at a safe directory holding a wrapper to real sops.
        let safe_bin = env.root.path().join("safe-bin");
        wrapper(&safe_bin, "sops", &env.sops);
        wrapper(&safe_bin, "age-keygen", &env.age_keygen);
        chmod(&safe_bin, 0o755);
        env.write_store_config(
            &env.sops_section(),
            "sops = \"auto\"\nage_keygen = \"auto\"\n",
            120,
        );
        let mut cmd = env.cmd();
        cmd.env("PATH", &safe_bin);
        let out = run_cmd(cmd, ["doctor", "--json"], None);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let rows: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
        let sops_row = rows.iter().find(|r| r["check"] == "sops").unwrap();
        assert_eq!(sops_row["status"], "warn", "{sops_row}");
        assert!(
            sops_row["detail"].as_str().unwrap().contains("(PATH"),
            "{sops_row}"
        );
    } else {
        // Baked build: `sops = "auto"` resolves to the baked Nix store path.
        env.write_store_config(&env.sops_section(), "sops = \"auto\"\n", 120);
        let out = env.run(["doctor", "--json"], None);
        assert_eq!(code(&out), 0, "{}{}", stdout(&out), stderr(&out));
        let rows: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
        let sops_row = rows.iter().find(|r| r["check"] == "sops").unwrap();
        assert_eq!(sops_row["status"], "ok", "{sops_row}");
        assert!(
            sops_row["detail"].as_str().unwrap().contains("(baked)"),
            "{sops_row}"
        );
    }
}

/// v0.2 plan 8.1: when `sops` is missing on an unbaked build, `init` prints
/// the non-Nix install hint naming brew, nix, distribution packages, and
/// release binaries.
#[test]
fn init_not_found_hint_names_non_nix_install_methods() {
    if !is_unbaked("sops") {
        return;
    }
    let env = TestEnv::new();
    let empty_bin = env.root.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let fresh_cfg = env.root.path().join("fresh-config.toml");
    let fresh_store = env.store_dir.join("brand-new.yaml");
    let mut cmd = env.cmd();
    cmd.env("SECRIT_CONFIG", &fresh_cfg).env("PATH", &empty_bin);
    let out = run_cmd(
        cmd,
        [
            "init",
            "--dry-run",
            "--sops-file",
            fresh_store.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("brew install sops age"), "{err}");
    assert!(err.contains("nix profile add"), "{err}");
    assert!(err.contains("distribution package"), "{err}");
    assert!(err.contains("release binary"), "{err}");
}
