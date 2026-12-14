# AGENTS.md

Repository instructions for `secrit`, a Rust CLI for storing secrets without placing values on argv.

## Stack & Layout

- **Language:** Rust (edition 2024, `rust-version = "1.98"`, pinned via `rust-toolchain.toml` to `1.98.1`).
- **Build & packaging:** Cargo + Nix flake (`flake.nix`, `nix/`), `cargo-dist` (`dist-workspace.toml`).
- **Key directories:**
  - `src/` — CLI and backend implementations (sops + age, Linux Secret Service, `pass`, macOS Keychain).
  - `tests/` — integration tests (some use the `test-hooks` feature for `SECRIT_TEST_HOOK` fault injection).
  - `docs/` — design plans (`PLAN.md`, `PLAN-v0.2.md`).
  - `nix/` — NixOS and Home Manager modules.

## Commands

- Format check: `cargo fmt --all -- --check`
- Lint: `cargo clippy --all-targets -- -D warnings`
- Tests: `cargo nextest run` (or `cargo nextest run --features test-hooks` for fault-injection integration tests)
- Doctests: `cargo test --doc`
- Dependency policy: `cargo deny check`
- Nix build / dev shell: `nix build` / `nix develop`

## Engineering Rules

- `unsafe_code = "forbid"` is enforced in `Cargo.toml`; do not introduce `unsafe`.
- `clippy::pedantic` is enabled as a warning workspace-wide; keep code warning-free.
- `missing_debug_implementations = "warn"` is enabled; avoid leaking secret values in `Debug` impls (use `secrecy` / `zeroize` and redact secret fields).
- Never pass secret values on argv, log them, or leave them unzeroized in plain `String`/`Vec` buffers.
- Keep `test-hooks` strictly dev/test-only; never enable it in release or Nix package builds.
- Keep `rust-toolchain.toml` aligned with the `rustc` version in the locked `flake.lock`.
