//! Test harness (PLAN section 15.1, v0.2 plan 10.1).
//!
//! - `env`: the temp directories, the secrit command and the pty helpers.
//!   Its items are re-exported here, so a test file uses `common::TestEnv`.
//! - `fixture`: the `Fixture` trait, one implementation per backend.
//! - `fixture_pass`: the pass layout fixture, with a temp `GNUPGHOME`.
//! - `fixture_secret_service`: the Secret Service fixture, with its own
//!   session bus and gnome-keyring (Linux only).
//! - `conformance`: the cases that every backend passes, and the
//!   `conformance_suite!` macro that makes one test per case.

#![allow(dead_code)]

pub mod conformance;
pub mod env;
pub mod fixture;
#[cfg(target_os = "macos")]
pub mod fixture_keychain;
pub mod fixture_pass;
#[cfg(target_os = "linux")]
pub mod fixture_secret_service;

// backend_sops.rs reaches env through the fixture only.
#[allow(unused_imports)]
pub use env::*;
