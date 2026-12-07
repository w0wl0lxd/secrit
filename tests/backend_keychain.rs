//! The conformance suite (v0.2 plan 10.1) on a macOS Keychain store, and
//! the checks specific to the Keychain backend (v0.2 plan 6.5, S18). Each
//! test creates an isolated temporary keychain file (V23 recipe) and deletes
//! it on drop.

#![cfg(target_os = "macos")]

mod common;

use std::io::Write;
use std::process::{Output, Stdio};

use common::conformance::get_to_file;
use common::fixture::Fixture;
use common::fixture_keychain::KeychainFixture;
use common::{code, no_tty, run_cmd, stderr};

crate::conformance_suite!(common::fixture_keychain::KeychainFixture);

fn fixture() -> KeychainFixture {
    KeychainFixture::new()
}

fn ok(out: &Output) {
    assert_eq!(code(out), 0, "{}", stderr(out));
}

/// Nested names (`a/b`) are supported as flat account strings on Keychain.
#[test]
fn nested_names_round_trip() {
    let f = fixture();
    ok(&f.dirs().store_value("app/db/pass", b"nested-val"));
    assert_eq!(f.dirs().ls(), ["app/db/pass"]);
    assert_eq!(f.names(), ["app/db/pass"]);
    let (out, got) = get_to_file(&f, false, "app/db/pass");
    ok(&out);
    assert!(got == b"nested-val", "nested get bytes differ");
    ok(&f.dirs().run(["rm", "app/db/pass", "--yes"], None));
    assert_eq!(f.names(), Vec::<String>::new());
}

/// Two stores sharing one keychain with different `service` names do not
/// see each other's items.
#[test]
fn stores_are_isolated_by_service() {
    let f = fixture();
    ok(&f.dirs().store_value("tok", b"main-val"));
    let kc = f.keychain_path.display();
    let section = format!(
        "backend = \"keychain\"\nkeychain = \"{kc}\"\n\n[stores.other]\nbackend = \"keychain\"\nkeychain = \"{kc}\"\n"
    );
    f.dirs().write_store_config(&section, "", 60);
    let out = f.dirs().run(["--store", "other", "ls"], None);
    ok(&out);
    assert!(out.stdout.is_empty(), "other store saw main items");
    ok(&f
        .dirs()
        .run(["--store", "other", "store", "tok"], Some(b"other-val")));
    assert_eq!(f.names_for_service("secrit.main"), ["tok"]);
    assert_eq!(f.names_for_service("secrit.other"), ["tok"]);
    assert_eq!(f.read_back("tok").as_deref(), Some(&b"main-val"[..]));
}

/// Parallel `CreateOnly` writes for the same name succeed exactly once; all
/// other writers exit 3 (`already exists`) via atomic `SecKeychainAddGenericPassword`.
#[test]
fn parallel_create_only_makes_one_item() {
    let f = fixture();
    let children: Vec<_> = (0..10)
        .map(|i| {
            let mut c = f.dirs().cmd();
            c.args(["store", "n"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = c.spawn().unwrap();
            let value = format!("writer-{i}");
            match child.stdin.take().unwrap().write_all(value.as_bytes()) {
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                r => r.unwrap(),
            }
            child
        })
        .collect();
    let outs: Vec<Output> = children
        .into_iter()
        .map(|c| c.wait_with_output().unwrap())
        .collect();
    let codes: Vec<i32> = outs.iter().map(code).collect();
    assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 3).count(), 9, "{codes:?}");
    for out in outs.iter().filter(|o| code(o) == 3) {
        assert!(stderr(out).contains("already exists"), "{}", stderr(out));
    }
    assert_eq!(f.names(), ["n"]);
}

/// T55: `rm` without `--yes` and with no terminal exits 3 and leaves the
/// item intact; with `--yes` it prints `no backup; the old value is gone`.
#[test]
fn rm_without_backup_notes_and_confirms() {
    let f = fixture();
    ok(&f.dirs().store_value("n", b"old"));

    let mut cmd = no_tty(&f.dirs().cmd());
    cmd.args(["rm", "n"]);
    let out = run_cmd(cmd, std::iter::empty::<&str>(), None);
    assert_eq!(code(&out), 3, "{}", stderr(&out));
    assert_eq!(f.read_back("n").as_deref(), Some(&b"old"[..]));

    let out = f.dirs().run(["rm", "n", "--yes"], None);
    ok(&out);
    assert!(
        stderr(&out).contains("no backup; the old value is gone"),
        "{}",
        stderr(&out)
    );
    assert_eq!(f.names(), Vec::<String>::new());
}

/// T29, T38: `doctor` checks the keychain, counts items, warns on the ad-hoc
/// test binary's code signature, and prints the exact ACL readers row
/// (`other programs need your approval to read; secrit itself is trusted`).
#[test]
fn doctor_reports_keychain_and_acl_row() {
    let f = fixture();
    ok(&f.dirs().store_value("a", b"one"));
    let out = f.dirs().run(["doctor", "--json"], None);
    ok(&out);
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
    let find = |check: &str| {
        rows.iter()
            .find(|r| r["check"].as_str() == Some(check))
            .unwrap_or_else(|| panic!("missing doctor row '{check}': {rows:?}"))
    };
    let kc = find("store main: keychain");
    assert_eq!(kc["status"].as_str(), Some("ok"), "{kc}");
    let items = find("store main: items");
    assert_eq!(items["status"].as_str(), Some("ok"), "{items}");
    assert!(
        items["detail"]
            .as_str()
            .unwrap_or("")
            .contains("1 secrit item(s)"),
        "{items}"
    );
    let signing = find("store main: signing");
    assert_eq!(signing["status"].as_str(), Some("warn"), "{signing}");
    assert!(
        signing["detail"]
            .as_str()
            .unwrap_or("")
            .contains("Keychain ACL identity"),
        "{signing}"
    );
    let readers = find("store main: readers");
    assert_eq!(readers["status"].as_str(), Some("info"), "{readers}");
    assert_eq!(
        readers["detail"].as_str(),
        Some("other programs need your approval to read; secrit itself is trusted")
    );
}

/// `wire` is refused (exit 3) on a Keychain store, and `wire_hint` is
/// refused in config.
#[test]
fn wire_is_refused_on_a_keychain_store() {
    let f = fixture();
    let kc = f.keychain_path.display();
    f.dirs().write_store_config(
        &format!("backend = \"keychain\"\nkeychain = \"{kc}\"\nwire_hint = true\n"),
        "",
        60,
    );
    let out = f.dirs().run(["ls"], None);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    assert!(
        stderr(&out).contains(
            "config key stores.main.wire_hint does not apply to the keychain backend; remove it"
        ),
        "{}",
        stderr(&out)
    );
    f.dirs().write_store_config(&f.config_section(), "", 60);
    ok(&f.dirs().store_value("n", b"v"));
    for format in ["nix", "hm", "env", "systemd"] {
        let out = f.dirs().run(["wire", "n", "--format", format], None);
        assert_eq!(code(&out), 3, "{format}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{format}: wire printed a stanza");
        let err = stderr(&out);
        assert!(
            err.contains("uses the keychain backend") && err.contains("needs a sops store"),
            "{format}: {err}"
        );
        assert!(err.contains("systemd-creds, compose, k8s, dotenv"), "{err}");
    }
    for format in ["systemd-creds", "compose", "k8s", "dotenv"] {
        let out = f.dirs().run(["wire", "n", "--format", format], None);
        assert_eq!(code(&out), 0, "{format}: {}", stderr(&out));
        assert!(!out.stdout.is_empty(), "{format}: empty stdout");
    }
}

/// `init --backend keychain` refuses sops flags, checks an existing
/// configured keychain store cleanly, and preserves an existing config.
#[test]
fn init_checks_keychain_and_refuses_sops_flags() {
    let f = fixture();
    let d = f.dirs();
    let out = d.run(
        ["init", "--backend", "keychain", "--sops-file", "x.yaml"],
        None,
    );
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stderr(&out).contains("--sops-file apply only to a sops store"));

    let out = d.run(["init", "--backend", "keychain"], None);
    ok(&out);
    assert!(
        stderr(&out).contains("is reachable (0 secrit items)"),
        "{}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("exists; unchanged"),
        "{}",
        stderr(&out)
    );

    let out = d.run(["init", "--backend", "sops"], None);
    assert_eq!(code(&out), 2, "{}", stderr(&out));
    assert!(stderr(&out).contains("with the keychain backend"));
}

/// Locking the temp keychain lets `ls` succeed (attributes only) while `get`
/// and `store` are refused (`Locked`, exit 3) with a Keychain-specific hint
/// (never recommending `unlock = "prompt"`); unlocking restores `get`.
#[test]
fn locked_keychain_refuses_get_and_allows_ls() {
    let f = fixture();
    ok(&f.dirs().store_value("n", b"secret-v"));
    f.lock_values();
    assert_eq!(f.dirs().ls(), ["n"]);

    let (out, got) = get_to_file(&f, false, "n");
    let get_err = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
    assert_eq!(code(&out), 3, "{get_err}");
    assert!(got.is_empty(), "locked keychain returned data");
    assert!(get_err.contains("is locked"), "{get_err}");
    assert!(
        get_err.contains("security unlock-keychain"),
        "expected Keychain unlock hint: {get_err}"
    );
    assert!(
        !get_err.contains("unlock = \"prompt\""),
        "Keychain locked error must not recommend foreign key unlock = \"prompt\": {get_err}"
    );

    let store_out = f.dirs().store_value("m", b"other-v");
    assert_eq!(code(&store_out), 3, "{}", stderr(&store_out));
    let store_err = stderr(&store_out);
    assert!(store_err.contains("is locked"), "{store_err}");
    assert!(
        !store_err.contains("unlock = \"prompt\""),
        "Keychain locked error must not recommend foreign key unlock = \"prompt\": {store_err}"
    );

    f.unlock();
    let (out, got) = get_to_file(&f, false, "n");
    ok(&out);
    assert!(got == b"secret-v", "unlocked keychain value mismatch");
}

/// An explicit `keychain = "/nonexistent.keychain-db"` path fails cleanly
/// (exit 1) instead of relying on `SecKeychainOpen`'s lazy success.
#[test]
fn missing_explicit_keychain_path_fails_cleanly() {
    let f = fixture();
    let missing = f.dirs().root.path().join("nonexistent.keychain-db");
    f.dirs().write_store_config(
        &format!(
            "backend = \"keychain\"\nkeychain = \"{}\"\n",
            missing.display()
        ),
        "",
        60,
    );
    let out = f.dirs().run(["ls"], None);
    assert_eq!(code(&out), 1, "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("does not exist"), "{err}");
    assert!(err.contains("nonexistent.keychain-db"), "{err}");
}
