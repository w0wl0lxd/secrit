//! Integration tests for opt-in structured logging via `SECRIT_LOG`.
//!
//! Verifies:
//! 1. `SECRIT_LOG=secrit=debug` emits structured diagnostic lines to stderr
//!    without altering stdout or exit codes.
//! 2. Secret values NEVER appear in `SECRIT_LOG=trace` output during `store`,
//!    `get --stdout`, `generate`, or `seal`.
//! 3. Default runs without `SECRIT_LOG` emit zero tracing lines on stderr.

mod common;

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt;

use common::{TestEnv, assert_absent, code, run_cmd, stderr};

#[test]
fn default_run_without_secrit_log_emits_zero_tracing_lines() {
    let env = TestEnv::new();
    let out = env.run(["ls"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    let err = stderr(&out);
    assert!(
        !err.contains("DEBUG") && !err.contains("INFO") && !err.contains("TRACE"),
        "unexpected tracing output without SECRIT_LOG: {err}"
    );
}

#[test]
fn secrit_log_debug_emits_structured_diagnostics_without_changing_stdout_or_exit() {
    let env = TestEnv::new();
    let mut cmd = env.cmd();
    cmd.env("SECRIT_LOG", "secrit=debug");
    let out = run_cmd(cmd, ["ls"], None);
    assert_eq!(code(&out), 0, "{}", stderr(&out));
    assert!(out.stdout.is_empty(), "ls stdout should remain empty");
    let err = stderr(&out);
    assert!(
        err.contains("dispatching command") && err.contains("command=\"ls\""),
        "expected structured dispatch log on stderr, got: {err}"
    );
    assert!(
        err.contains("opened store backend") && err.contains("backend=\"sops\""),
        "expected backend open log on stderr, got: {err}"
    );
    assert!(
        err.contains("command finished") && err.contains("exit_code=0"),
        "expected completion log on stderr, got: {err}"
    );
}

#[test]
fn secret_values_never_appear_in_trace_logs_for_store_get_generate_and_seal() {
    let env = TestEnv::new();
    let sentinel = "s3cr1t-TRACE-leak-sentinel-9f4e2a1c";

    // 1. `store` with SECRIT_LOG=trace
    let mut store_cmd = env.cmd();
    store_cmd.env("SECRIT_LOG", "trace");
    let store_out = run_cmd(store_cmd, ["store", "tok"], Some(sentinel.as_bytes()));
    assert_eq!(code(&store_out), 0, "{}", stderr(&store_out));
    assert_absent(&store_out, sentinel);
    let store_err = stderr(&store_out);
    assert!(
        store_err.contains("writing secret to backend"),
        "expected trace/info diagnostics during store, got: {store_err}"
    );

    // 2. `get --stdout` with SECRIT_LOG=trace (under a pty so `get` allows it)
    let dest = env.root.path().join("get_trace.out");
    let err_log = env.root.path().join("get_trace.err");
    let _ = std::fs::remove_file(&dest);
    let _ = std::fs::remove_file(&err_log);
    let envs = [
        ("GET_BIN", OsStr::new(common::BIN)),
        ("GET_OUT", dest.as_os_str()),
        ("GET_ERR", err_log.as_os_str()),
        ("SECRIT_LOG", OsStr::new("trace")),
    ];
    let inner = "umask 077; exec \"$GET_BIN\" get tok --stdout > \"$GET_OUT\" 2> \"$GET_ERR\"";
    let read_out = env.under_script_env(inner, &envs);
    assert_eq!(
        code(&read_out),
        0,
        "{}",
        String::from_utf8_lossy(&read_out.stdout)
    );
    let got_bytes = std::fs::read(&dest).unwrap();
    assert_eq!(got_bytes, sentinel.as_bytes());
    let read_err = std::fs::read_to_string(&err_log).unwrap();
    assert!(
        !read_err.contains(sentinel),
        "secret sentinel leaked into get trace stderr: {read_err}"
    );
    assert!(
        read_err.contains("reading secret from backend"),
        "expected get diagnostics on stderr, got: {read_err}"
    );

    // 3. `generate` with SECRIT_LOG=trace
    let mut gen_cmd = env.cmd();
    gen_cmd.env("SECRIT_LOG", "trace");
    let created_out = run_cmd(gen_cmd, ["generate", "gen_tok"], None);
    assert_eq!(code(&created_out), 0, "{}", stderr(&created_out));
    assert!(created_out.stdout.is_empty());
    let decrypted = env.decrypt();
    let generated_value = decrypted["gen_tok"].as_str().unwrap();
    assert!(!generated_value.is_empty());
    assert_absent(&created_out, generated_value);
    let created_err = stderr(&created_out);
    assert!(
        created_err.contains("writing generated secret to backend"),
        "expected generate diagnostics on stderr, got: {created_err}"
    );

    // 4. `seal` with SECRIT_LOG=trace
    let seal_sentinel = "s3cr1t-SEAL-trace-sentinel-7a8b9c0d";
    let recip_file = env.root.path().join("recipients.txt");
    std::fs::write(&recip_file, format!("{}\n", env.recipients.join("\n"))).unwrap();
    std::fs::set_permissions(&recip_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out_yaml = env.root.path().join("sealed_tok.yaml");
    let mut seal_cmd = env.cmd();
    seal_cmd.env("SECRIT_LOG", "trace");
    let seal_out = run_cmd(
        seal_cmd,
        [
            "seal",
            "sealed_tok",
            "--recipients",
            recip_file.to_str().unwrap(),
            "--out",
            out_yaml.to_str().unwrap(),
        ],
        Some(seal_sentinel.as_bytes()),
    );
    assert_eq!(code(&seal_out), 0, "{}", stderr(&seal_out));
    assert_absent(&seal_out, seal_sentinel);
    let seal_err = stderr(&seal_out);
    assert!(
        seal_err.contains("sealing per-name yaml entry"),
        "expected seal diagnostics on stderr, got: {seal_err}"
    );
}
