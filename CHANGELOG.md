# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `secrit seal NAME [--store X] [--recipients FILE] [--out PATH] [--multiline] [--raw]`
  for encrypt-only per-name `yaml-dir` sops file production (v0.2 plan 6.7.10, slice S8c,
  T62):
  - Reads UTF-8 text from stdin into `SecretValue` (`Zeroizing`), refusing `--binary`
    (exit 3) so key-path name binding (`{NAME: value}`) always holds.
  - Resolves explicit age recipients strictly from `--recipients FILE` (trust-checked
    file, one age recipient per line with `#` comments; rejects non-age keys, invalid
    bech32, fido2-hmac v2, and plain user keys) or from the root-owned pin of `--store X`,
    never from `.sops.yaml` or store metadata.
  - Shares the `yaml-dir` encrypt and validation path in `src/backend/sops/dir.rs`
    (`sops --config /dev/null encrypt --input-type json --output-type yaml --age ...`),
    verifying exact top-level keys `{NAME, sops}` and exact age-only recipients with no
    decryption identity, no `/dev/tty`, no write gate, and 0 touches.
  - Writes ciphertext to stdout by default, or creates a new file at `--out PATH` with
    `O_CREAT | O_EXCL | O_NOFOLLOW` (mode `0600`) plus file and parent-directory fsync,
    refusing existing files and symlinks with exit 3 (T62).
  - Added integration tests in `tests/seal.rs` covering `no_tty()` + `CLAUDECODE=1`,
    CI/configless `--recipients FILE` mode, T62 refusal matrix, and gated-store
    pre-sign refusal followed by `secrit sign` + `secrit get`.
- Gated `yaml-dir` store with root-owned pins, signed manifests, `secrit sign`,
  `secrit init --gated`, and `nixosModules.default` (v0.2 plan 6.7, slice S8b; ships with
  `touch` as the default gated level while PC/SC `session` waits for owner hardware lab
  tests LT1–LT8):
  - `trust::check_root_file` and `trust::check_root_dir` enforce root ownership and
    non-group/world-writable permissions across every traversed directory and `/nix/store`
    symlink target (with test-only `SECRIT_TEST_PIN_FILE`/`SECRIT_TEST_PIN_DIR`/
    `SECRIT_TEST_ALLOW_USER_PIN` hooks gated strictly behind `#[cfg(feature = "test-hooks")]`).
  - `src/pin.rs` loads `/etc/secrit/pins.toml` and `/etc/secrit/pins/<store>.toml`,
    keyed by store name and directory `(st_dev, st_ino)` so user config cannot redirect
    or alias a pinned directory; enforces pinned recipients, plugin binary path,
    `min_level`, optional `attestation_digest`, and `manifest_verify_key`
    (`BackendError::PinMismatch`, exit 3).
  - `src/manifest.rs` implements canonical `<dir>/MANIFEST` + `<dir>/MANIFEST.sig`
    (`ssh-keygen -Y sign`/`verify` in namespace `secrit-manifest`, `tools.ssh_keygen`,
    `identity.manifest_sign_key`), verified before every gated read and re-signed after
    every write.
  - Pre-touch checks on gated `yaml-dir` stores verify pin, single YAML key `{NAME, sops}`,
    age-only recipients equal to pin, manifest signature, file digest coverage, and no
    stray files before any sops or plugin invocation (unwrap count == 0 on every refusal).
  - Under agent detection (`CLAUDECODE=1`, etc.) or with no `/dev/tty`, every gated
    decrypt (including `run --file`) is refused with exit 3; multi-name gated reads print
    `<N> names in <store>: <N> touches` first; gated backups are enforced outside the
    store directory.
  - Added `secrit sign [--store NAME]`, `secrit init --gated`, gated `doctor` rows (pin,
    recipients, plugin, manifest, `.sops.yaml` plain-key warning, level, file domain,
    card hardening, backups — all read-only with 0 unwraps), and `nixosModules.default`
    (`programs.secrit.pins`) with a `nixos-module` flake check.
  - Added integration tests in `tests/gated.rs` with counting fake-plugin and fake-signer
    wrappers.
- macOS Keychain backend (v0.2 plan 6.5, S18):
  - Added `security-framework = "3.7.0"` under `[target.'cfg(target_os = "macos")'.dependencies]`
    (keeping Linux and `dist-linux` musl builds untouched; all 4 transitive crates are
    `MIT OR Apache-2.0`).
  - Added `backend = "keychain"` config support (`service`, default `secrit.<store>`;
    optional `keychain` file path for non-default or temporary keychains) and
    `secrit init --backend keychain`. On non-macOS builds, `backend = "keychain"` returns
    a clear platform error naming macOS.
  - Added `src/backend/keychain.rs` (`KeychainBackend`, macOS-only) and
    `Location::Keychain` (`cfg(target_os = "macos")`): attribute-only `list`/`exists`
    without decrypting, atomic `CreateOnly` via `SecKeychain::add_generic_password`
    (`errSecDuplicateItem`), in-place `Replace` / `remove` with no-backup confirmation
    (T55), 60 s per-call deadline and signal handling, non-interactive locked-keychain
    refusal (exit 3), and `doctor` rows noting unsigned/ad-hoc binaries (T38) and
    `other programs need your approval to read; secrit itself is trusted` (T29).
  - Added macOS Keychain conformance and backend-specific tests in
    `tests/common/fixture_keychain.rs` and `tests/backend_keychain.rs` using isolated temp
    keychains (V23 recipe), a 60 s per-test nextest timeout in `.config/nextest.toml`,
    and temp default keychain setup/cleanup in `.github/workflows/ci.yml`'s `macos` job.
- macOS port and GitHub Actions macOS CI job (v0.2 plan 8.2, S17):
  - Lock directory fallback on macOS: when `XDG_RUNTIME_DIR` is unset, `resolve_runtime_dir`
    falls back to `$TMPDIR` only when it resolves strictly under
    `/private/var/folders/` and passes `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` + `fstat`
    ownership (`getuid()`) and exact mode `0700` checks (surfacing invalid candidates as
    `LockError::UnsafeDir`).
  - Durable sync on macOS: `atomic::sync` calls `rustix::fs::fcntl_fullfsync` (`F_FULLFSYNC`),
    falling back to `fsync` only on `ENOTSUP` / `EOPNOTSUPP` / `EINVAL` / `ENOTTY`.
  - macOS terminal handling: per-OS `CANON_LINE_MAX` (`1023` on macOS for `PC_MAX_CANON = 1024`,
    `4095` on Linux); `tty::open`, `confirm_typed`, and `confirm_yes` treat detached/background
    `EIO` / `ENXIO` / `ENOTTY` as `NO_TTY_REFUSAL` (exit 3); `/dev/tty` reads use `O_NONBLOCK`
    to work around XNU `poll(2)` returning `POLLNVAL` on `/dev/tty`.
  - macOS hardening warning: `HardenReport::warnings` on macOS reports the lack of
    `PT_DENY_ATTACH` (which requires `unsafe` code, forbidden by the crate) instead of the
    Linux-specific `PR_SET_DUMPABLE` message (T39).
  - macOS default sops age key path: `$XDG_CONFIG_HOME/sops/age/keys.txt`, else
    `~/Library/Application Support/sops/age/keys.txt` (matching sops / Go's
    `os.UserConfigDir()`).
  - Cross-platform test harness: `tests/common/env.rs` invokes BSD
    `script -q /dev/null /bin/sh -c …` on macOS and detaches `no_tty` sessions without
    util-linux `setsid`; Linux-only `/proc` and Secret Service tests are gated with
    `#[cfg(target_os = "linux")]`.
  - Flake and CI: `flake.nix` adds `aarch64-darwin` to `packages`, `apps`, and `devShells`,
    widens `meta.platforms` to `unix`, and makes Linux-only `testTools` / `testEnv`
    conditional on `stdenv.hostPlatform.isLinux`; `.github/workflows/ci.yml` adds a `macos`
    job (`macos-15`) running `fmt`, `clippy`, and `cargo nextest run --all-features --locked`
    inside `nix develop`.
- `secrit wire` targets `hm`, `systemd`, `systemd-creds` (with `--user`), `compose`,
  `k8s`, and print-only `dotenv` (v0.2 plan S15).
  - Refactored `src/cmd/wire.rs` into `src/wire/{mod,nix,hm,env,systemd,compose,k8s,dotenv}.rs`.
  - Formats requiring `WireSource::SopsFile` (`nix`, `hm`, `env`, `systemd`) exit 3 on
    opaque (`secret-service`, `pass`) and whole-file (`dotenv`, `ini`) stores and name the
    backend-independent formats (`systemd-creds`, `compose`, `k8s`, `dotenv`).
  - Nested names map `/` to `_` in environment variables (`A_B_FILE=/run/secrets/a/b`) and
    systemd credential IDs (`LoadCredential=a_b:/run/secrets/a/b`), with store-wide
    collision detection that exits 3 and names both colliding secrets (e.g. `a/b` and
    `a_b`).
  - `dotenv` prints `sops exec-env FILE 'CMD'` on a dotenv store and
    `secrit ... run --env VAR=NAME -- CMD` on any other store, writing no file and
    printing no value.
- `secrit generate NAME` (v0.2 plan S14, T46): generate random secrets in memory using
  unbiased rejection sampling from `getrandom::fill` into `Zeroizing` buffers and store
  them without printing the value.
  - Supports `--length N` (default 32), `--charset alnum|alnum-symbols|hex|base64url`
    (default `alnum`), `--strict` (redraws the whole value until every character class
    appears without positional bias), `--bytes N` (raw random bytes on binary-capable
    stores, exit 3 on text-only stores), `--replace`, `--yes`, and `--allow-weak`.
  - Refuses parameters below 128 bits of entropy with exit 3 unless `--allow-weak` is
    passed. Applies the write gate and the same backend pre-checks and backup rules as
    `store`, printing only `stored NAME (<N> chars|bytes, ~<B> bits)` to stderr.
- `secrit store --binary NAME`, binary sops stores (`format = "binary"`), and per-name YAML
  sops stores (`format = "yaml-dir"`) (v0.2 plan S9).
  - `store --binary` reads up to 64 KiB of raw bytes from stdin (pipe or file only;
    terminal input is refused) and is refused with exit 3 on stores without binary support
    (`Capabilities::binary_values`, `ValueKind::Binary`). `get --stdout` writes exact bytes;
    the reveal screen shows `NAME (N bytes, binary)` and base64.
  - `format = "binary"` stores one sops binary file per name (`<dir>/<NAME>.bin`, `dir` in
    config), raises the encrypt stdout cap to fit a 64 KiB binary value plus metadata,
    refuses `store --replace` when `.sops.yaml` recipients differ from the existing file
    (T53), lists recipients in the write-gate create prompt, and refuses a plugin identity
    because sops binary files have no key-path name binding.
  - `format = "yaml-dir"` stores one sops YAML file per name (`<dir>/<NAME>.yaml`, mode
    0700), refuses a file whose YAML key does not match its file name before running sops
    (T67), encrypts every write fresh with explicit `--age` and `--config /dev/null` (T76),
    and verifies readback using an ephemeral in-memory X25519 recipient whose stanza is
    removed before moving the file into place.
  - `secrit init --format binary|yaml-dir --sops-dir PATH` creates the store directory and
    prints the `[^/]+\.bin$` rule for binary stores; `secrit wire` emits per-name stanzas
    with `format = "binary"` or `format = "yaml"`.
- Install without Nix, `PATH` tool trust, shim refusal, Linux `/run/user/<uid>` lock
  fallback, and CI release builds (v0.2 plan S16):
  - `sops`, `age-keygen` and `gpg` resolved from `PATH` pass the same ownership and mode
    trust check as configured tools (T52; exit 3 on an untrusted file or directory,
    including symlinks in a group-writable directory).
  - Version-manager shims (`/mise/shims/`, `/.asdf/shims/`, `/aquaproj-aqua/bin/`) are
    refused with exit 3 and a hint pointing `tools.<name>` at the real binary.
  - Tool-not-found hints now list non-Nix install options (`brew install sops age`,
    distribution packages, release binaries) alongside `nix profile add`.
  - `secrit doctor` shows the source of each resolved tool (`baked`, `config`, or `PATH`).
  - On Linux, when `XDG_RUNTIME_DIR` is unset, lock acquisition falls back to
    `/run/user/<uid>` if it exists, is not a symlink, is owned by the current uid, and has
    mode `0700`.
  - Added `dist-workspace.toml` (`cargo-dist` 0.33, `dist = true`, musl x86_64/aarch64 and
    aarch64-apple-darwin), `[profile.dist]`, and a build-only `dist-linux` CI job that
    builds both static musl artifacts with `cargo-zigbuild` and smoke-tests the `x86_64`
    binary inside Alpine Linux (nothing is published until Q29).
- `secrit store NAME`: read a value from a no-echo prompt or stdin and write it to a sops
  file through a locked, validated copy-and-rename protocol. `--replace` keeps a 0600
  ciphertext backup. `--multiline` and `--raw` control newlines.
- `secrit ls [--json]`: list names from the cleartext keys; decrypts nothing.
- `secrit rm NAME [--yes]`: remove a name through the same protocol, with a backup.
- `secrit get NAME [--stdout]`: reveal on the alternate screen, or write the exact bytes to
  a pipe. Refused when an agent is detected, and `--stdout` is refused on a terminal.
- Hidden `secrit completions bash|fish|zsh`.
- `secrit init`: makes a missing age key, checks or (with `--write-sops-config`) creates
  the `.sops.yaml` rule, creates the empty store file with `RENAME_NOREPLACE`, and writes
  the config with `O_EXCL`. It never replaces or edits a file that exists. `--dry-run`
  prints the plan.
- `secrit doctor [--json]`: read-only checks of the tools, the age key, the store file and
  directory, the `.sops.yaml` rule, cleartext entries and regex rules, leftover temp copies,
  old in-tree backups, the backup directory, and the git state. Exit 1 when a check fails.
- `secrit wire NAME [--owner USER] [--format nix|env]`: prints the sops-nix stanza, and
  on stderr the `git add` and `nixos-rebuild` commands. It runs neither.
- `store` prints the `secrit wire NAME` hint when the store sets `wire_hint = true`.
- Config loader with a fixed search order, `~` expansion, unknown-key errors and
  ownership and mode checks.
- Process hardening: no core dumps, not dumpable, umask 077, a payload-free panic hook. A
  step that fails prints a warning.
- `secrit --version` prints the baked-in `sops` and `age-keygen` paths.
- Nix flake: package with baked-in `sops` and `age-keygen` paths, devShell, overlay,
  home-manager module (`homeManagerModules.default`, `programs.secrit`), and checks (fmt,
  clippy, nextest, cargo-deny, the package, the home-manager module).
- GitHub Actions CI: one cargo job (fmt, clippy, nextest, cargo-deny) and `nix flake check`.
- README section "Set up a store": age key, `.sops.yaml` rule, the empty sops file, the
  `.gitignore` line, and a sops-nix stanza.
- `wire` prints the `.gitignore` line for temp copies when the store repository does not
  ignore them, as `init` does.
- `init` and `wire` print a reminder to exclude the store file from a pre-commit spell
  checker, next to the `git add` line (PLAN Q1).
- sops JSON stores (v0.2 plan S4). A store's `format` key takes `yaml` or `json`. With no
  `format`, a file name that ends in `.json` means JSON and any other name means YAML; a
  `.env` or `.ini` name is refused with exit 3 until secrit supports that format. Every
  sops run passes the store's format as `--input-type` and `--output-type`, and temp
  copies end in the format's extension. `doctor` lists a leftover temp copy with the
  extension of any format, so a copy from before a `format` change shows too. A JSON
  store must be strict JSON: one value, no byte order mark and no key twice in one object.
- `secrit init --format yaml|json` creates a store in that format and writes the
  `format` key into a new config. A flag that does not match the file name exits 3
  before init makes a file.
- `secrit wire` prints the store's format in the sops-nix stanza (`format = "json";`).
- Nested names for sops YAML and JSON stores (v0.2 plan S5). A name is a key path:
  segments joined by `/`, at most 8 segments and 255 bytes, each segment in the v0.1
  name grammar. `secrit store a/b/c` writes a nested key and creates the missing maps;
  `get`, `rm` and `ls` take the same path. `rm` removes each map that it leaves empty.
  `store` refuses (exit 3, before the value) a path through a value that is not a map
  (T49), and `store` and `rm` refuse a name that holds other names. The copy validation
  compares the whole tree: only the target changes, and only missing parent maps are new.
- `secrit wire a/b/c` prints `key = "a/b/c";` in the sops-nix stanza, so sops-nix reads
  the nested key; the value appears at `/run/secrets/a/b/c`.
- A store whose backend cannot hold a nested name refuses one with exit 3 (the
  `nested_names` capability). The sops YAML and JSON formats hold nested names.
- sops dotenv stores (v0.2 plan S6). `format = "dotenv"`, or a file name that ends in
  `.env`, gives a store of `NAME=value` lines. A name is a variable name with no `sops_`
  prefix; any other name, and a nested name, is refused with exit 3 before the value is
  read. `store` and `rm` refuse a file that is not strict dotenv lines (a line with no
  `=`, an empty key, a key twice) or whose `sops_` lines do not form the sops metadata
  tree. The copy validation reads that flat metadata as it reads the `sops` map of a
  YAML store. `secrit init --format dotenv` creates the store.
- `secrit wire` refuses a dotenv store with exit 3, because sops-nix gives a dotenv file
  to a consumer only as one whole file. The message names `sops exec-env`. `store`
  prints no `wire` hint for a dotenv store.
- sops INI stores (v0.2 plan S6b). `format = "ini"`, or a file name that ends in `.ini`,
  gives a store of `[section]` headers and `KEY = value` lines. A name is `section/key`:
  two segments, each a variable name, and the section is not `sops`. Any other name is
  refused with exit 3 before the value is read. `store` and `rm` refuse a file that is
  not strict INI lines (a quoted value, a `:` separator, an inline comment, a continued
  line, an indented line, a `[DEFAULT]` header, a section twice, a key twice) or that
  has no `[sops]` section. The copy validation reads the flat lines of the `[sops]`
  section as it reads the `sops` map of a YAML store. `secrit init --format ini` creates
  the store. An `.ini` file name is no longer refused.
- `secrit wire` refuses an INI store with exit 3, because sops-nix gives an INI file to a
  consumer only as one whole file. The message names `sops decrypt`. `store` prints no
  `wire` hint for an INI store.
- README: the screen (Kitty remote control, a screen recorder or share) can read a
  revealed value; sops is dumpable again after exec, so `PR_SET_DUMPABLE=0` covers secrit
  only; v0.1 has no clipboard support; all ten agent variables are listed.
- Secret Service backend (`backend = "secret-service"`, Linux): each name is one item of
  a collection on the D-Bus session bus (gnome-keyring, KWallet, or the KeePassXC Secret
  Service server), with the label `secrit: NAME` and the attributes `application=secrit`,
  `secrit-store=<store>` and `secrit-name=NAME`, so
  `secret-tool lookup application secrit secrit-store STORE secrit-name NAME` reads it too. The store keys are `collection` (an alias or an object path, default
  `default`) and `unlock` (`refuse`, the default, or `prompt`). `store`, `get`, `ls`, `rm`
  and `doctor` work on it. `ls` reads the item attributes only.
- `init --backend sops|secret-service`. For a Secret Service store, `init` checks that the
  daemon answers and that the collection exists and is unlocked, then writes the config
  section. It creates nothing in the daemon and refuses the sops flags.
- `doctor` rows for a Secret Service store: the bus address, the daemon, the DH session,
  the collection and its lock state, the count of secrit items, and a note that any
  process of the user on the session bus can read the values. `doctor` needs `sops` only
  when a store that it checks uses sops.
- `store --replace --yes`: on a store that keeps no backup, `--yes` confirms the
  replacement without a question. Under agent detection the write gate still asks for the
  name, and the question says that the store keeps no backup.
- Tests: the conformance suite runs on a Secret Service store too
  (`tests/backend_secret_service.rs`), with a private `dbus-daemon` and
  `gnome-keyring-daemon` per test and `secret-tool` to read values back. It runs in
  `nix flake check`: the Nix build sandbox can run both daemons.
- sops key sources (v0.2 plan S8): `age_ssh_key_file` (an SSH key with no passphrase),
  `age_key_cmd` (an absolute, trusted program; `age_key_cmd_timeout_secs`, default 20)
  and `age_plugin_dir` (the only `PATH` that sops gets; it holds only trusted
  `age-plugin-*` programs). An unsafe key command or plugin directory exits 3.
- A `[stores.NAME.identity]` table with `kind` `file`, `ssh-file`, `key-cmd` or `plugin`.
  A plugin identity never falls back to the age key file, needs `/dev/tty`, writes one
  touch line per decrypting sops run, and uses `touch_timeout_secs` (default 30) as the
  sops deadline. It refuses a fido2-hmac v2 recipient, a plain key that the user can
  read, a non-age key type, a YubiKey slot with touch policy `cached`, and a `level`
  stricter than the slot. This build serves levels up to `touch`. A stub file that holds
  a plain age key, or that is larger than 16 KiB, exits 3. A store name shows in the
  touch line with its control characters escaped, and a run that secrit refuses before
  sops starts writes no touch line.
- `doctor` rows for the SSH key (owner, mode and passphrase, from the key header only),
  the key command (trust rule and shebang), the plugin directory and the plugin identity.
  `doctor` runs `age-plugin-yubikey --list` only from a plugin directory that passes the
  trust rule.
- The write gate (owner ruling Q13(b), PLAN-v0.2 section 4). Under agent detection,
  `store` (also `--replace`), `rm` (also `--yes`) and `init` (once, before its first write)
  ask on `/dev/tty` for the name: `an agent runs secrit (CLAUDECODE is set). To store
  'NAME' in FILE, type the name:`. `init` asks for the store name and lists the files it
  creates and the recipients. Only the exact name confirms; anything else exits 3 with
  `not confirmed`. secrit discards input typed before the question. `store` asks after its
  checks and before it reads the value.
- With no terminal, `store`, `rm` and `init` exit 3 with `refused: no terminal to confirm
  on. CI or a remote job: use 'secrit seal'. A scheduled job: run it as its own system
  service. Over ssh: use ssh -t.` (owner ruling Q19). No variable, config key or flag
  turns this off. So a write from cron, a systemd unit or CI is refused.
- `secrit --version` prints `features: test-hooks`, and `doctor` shows a `warn` row
  `build: test hooks are compiled in`, when the test hooks are compiled in. The flake check
  `release-features` fails when the package's `--version` names `test-hooks`.
- README "What secrit does not protect against" lists the ways around the write gate.
- `secrit run [--file VAR=NAME]... [--env VAR=NAME]... [--pristine] [--no-mask] -- CMD`
  (v0.2, Linux). It reads every value first, then starts CMD. `--file` hands a value
  through a sealed memfd named `secrit` (`VAR=/dev/fd/N`, readable more than once).
  `--env` puts the value in the environment and refuses a value with NUL. `--pristine`
  starts CMD with only those variables. When stdout or stderr is not a terminal, or an
  agent is detected, the output is masked; otherwise, and with `--no-mask`, secrit
  replaces itself with CMD. Under agent detection `--env` and `--no-mask` exit 3, and
  `--file` runs with masking. Ctrl-C and Ctrl-Z reach CMD; when CMD stops, secrit stops
  too, and `fg` resumes both. TERM and HUP are forwarded. A signal that the caller ignores
  (`nohup`, `trap '' HUP`) stays ignored in secrit and in CMD and is not forwarded
  (Linux). secrit exits with CMD's exit code, or ends by the signal that ended CMD. CMD
  gets the umask that secrit started with.
  Held output goes out after 100 ms with no new output, so a prompt with no newline is
  shown. When that output is the start of a value and the rest follows later, the rest is
  masked. While secrit masks, the copy of the output stops when CMD has exited and the
  output stays idle for 100 ms, so a background process that CMD leaves running gets
  `EPIPE` or `SIGPIPE` when it writes later. CMD keeps `RLIMIT_CORE=0` on purpose.
- Internal: the output masker for `secrit run` (v0.2).
  It replaces a value and its base64 (both alphabets, three byte offsets, with and without
  padding), percent, JSON and hex forms with `[secrit:NAME]`. It holds back only a
  possible start of a match, so a prompt with no newline goes out at once. A value shorter
  than 4 bytes is not masked, with a warning.
  - It also masks uppercase hex; percent-encoding with lowercase hex digits, with `+` for a
    space (Python `quote_plus`, Go `QueryEscape`), as JavaScript `encodeURIComponent`
    writes it, and as Python `quote` writes it; and the JSON escapes of Go `json.Marshal`
    and Python `json.dumps`, with an escaped `/` and with uppercase hex digits.
  - It also masks a value without its final `\n` or `\r\n`, as `--raw` can store it.
  - Overlapping values are masked as one region, labelled `[secrit:A+B]`. Before, the
    second value of an overlap stayed partly visible.
  - `flush_held` releases held bytes after an idle period, so a prompt that starts like a
    value is shown. It never shows a full match. The masker keeps the last released
    bytes, so the rest of a value that follows later becomes the label; the released
    prefix stays shown.
  - Comparisons of secret bytes run in constant time. A small write after a large one no
    longer wipes the whole output buffer.
  - A constant-time compare of the first 8 bytes of each pattern runs before the full
    compare (issue #10). With a 4 KiB value and 64 MiB of output that often holds the
    first byte of the value, a release build masked about 0.4 MiB/s before and about
    120 MiB/s after.

- pass layout backend (`backend = "pass"`, v0.2 plan 6.4): one gpg file per name in a
  password-store directory, read and written with `gpg`; secrit never runs `pass` or
  `gopass`. Store keys `dir`, `prefix`, `gnupg_home`, `value` (`whole` or `first-line`)
  and `pinentry` (`error` or `agent`), and `tools.gpg` (config or baked-in path only, no
  `PATH`). Recipients come from the nearest `.gpg-id`; `encrypt-to` in `gpg.conf` adds
  none. secrit lists the packets of each new file and checks its recipients before the
  rename. A `.gpg-id.sig` refuses writes. `get` uses `--pinentry-mode error`, so a needed
  passphrase fails at once. Values reach gpg on stdin only, and gpg gets only
  `GNUPGHOME`. Exact-byte interop with pass 1.7.4 and gopass (`gpgcli`, `fs`) is tested
  both ways.
- `store` and `rm` on a pass store in a git repository print the `git add` and
  `git commit` commands; secrit never commits.
- `init --backend pass --pass-dir DIR` checks a pass store and its recipient keys, then
  writes the config or prints the store section. It never creates the store.
- `doctor` rows for pass stores: the gpg version, the store directory, the `GNUPGHOME`
  mode, the `.gpg-id`, each recipient key, a `.gpg-id.sig` (warn), the entry count and
  the git state. The tool rows show only the tools of the backends in use.
- `secrit --version` prints the baked-in `gpg` path. The Nix package bakes in `gpg`, and
  the devShell and checks add `gnupg`, `pass` and `gopass`.

### Changed

- `secrit ls` lists the leaves of a nested map by their key paths, not the map's name.
  A v0.1 store file in which another tool wrote a nested map (`app: {db: ..., key: ...}`)
  listed `app` before; it now lists `app/db` and `app/key`. `ls --json` changes the same
  way, and the `doctor` name count and cleartext rows count and name leaves. A file with
  only top-level names lists the same names as before.
- The sops name rules (`sops` reserved, the suffix rules) run when `store` checks the
  store file, after the config loads, not when the name is parsed. `store sops` and
  `store x_unencrypted` still exit 3 before a value is read. `get` and `rm` no longer
  refuse such a name by its form: `get sops` and `rm sops` say that it does not exist,
  and `rm x_unencrypted` removes a cleartext entry of that name.
- The message for a sops run that stopped to ask on the terminal names the configured key
  source, not "v0.1 supports only an age key file". A key command that fails because it
  needs `PATH` gets a note on the cleared environment. A run that hits the shorter key
  source deadline says what it may wait on.
- The default age key file applies only when the store names no other key source.
- The `.gitignore` line for temp copies is now `.*.secrit-*`, for all formats. `init`,
  `wire` and `doctor` print it. The v0.1 line `.*.secrit-*.yaml` still covers a YAML
  store, so `doctor` passes it there; for a JSON store, `doctor` warns and names the new
  line.
- Agent detection adds `OPENCODE` and `COPILOT_CLI`, and reads the environment of the
  ancestor processes through `/proc` (at most 64 levels). A variable that an agent removes
  only for secrit (`env -u CLAUDECODE secrit ...`) is still found in its shell; the
  question then names that process. `get` uses the same detection. Each environment
  goes through one fixed 64 KiB buffer that is wiped, at most 4 MiB per process. A
  process reports the environment it had at start, so a long-lived process that started
  in an agent session (for example a terminal multiplexer server) makes every shell under
  it an agent. The README says how to find and restart it.
- `rm` with no terminal and no `--yes` prints the Q19 text above instead of `pass --yes to
  remove without asking`.
- The `doctor` agent row says what the gate does: `get` and `run --env` are off; every
  decrypt of a gated store is off; `store`, `rm`, `generate` and `init` need the typed
  name, or are off with no terminal; `seal` works.
- `store --replace` and `rm` on a store that keeps no backup (Secret Service) print
  `no backup; the old value is gone` and ask for `y` on the terminal, even for the owner;
  `--yes` skips that question. Under agent detection the typed name of the write gate
  replaces the `y`. With no terminal the write gate refuses them (exit 3). The value is
  not read before the answer. `rm` also says that the daemon may keep the old value in its
  own files.
- `store --replace` without `--yes` on a free name of a store that keeps no backup does
  not replace an item that another process makes before the write. secrit checks again
  under its lock, keeps that item, and exits 3.
- `wire` exits 3 on a store that is not a sops store, for every format, and prints no
  stanza. `store` prints the `secrit wire` hint only for a sops store.
- A key of another backend in a `[stores.NAME]` table is an error that names the key and
  the backend, for example `config key stores.desk.file does not apply to the
  secret-service backend; remove it`. `wire_hint` applies to a sops store only. A sops store with no `file` gives `config key stores.NAME.file is
  required for the sops backend`.
- Internal refactor for v0.2 backends, with no change to the config format, the messages
  or the exit codes. A `[stores.NAME]` table now parses to one settings type per
  `backend` value, and each type refuses unknown keys. Every command and `doctor` build a
  store through one backend factory. The sops error variants are generic tool errors
  that print the v0.1 text for sops. The test hooks moved into one module.
- The code type-checks for `aarch64-apple-darwin`; it is not built or run there yet. On
  macOS, `harden` skips `PR_SET_DUMPABLE` and prints its existing warning. Linux behaviour
  is unchanged.
- CI: a `darwin-clippy` job runs clippy for `aarch64-apple-darwin` on Linux, to catch
  macOS cfg errors without a Mac.
- Tests: a backend conformance suite. Each backend gets the same cases: the round trip,
  create-only, replace with a backup when the backend keeps backups, `rm`, `ls` with no
  key, `get` to a pipe, no value on a child argv or in child stderr, and the `get`
  refusal for agents. `tests/backend_sops.rs` runs it on the sops store. The test
  helpers moved from `tests/common/mod.rs` into `env.rs` (directories, the secrit
  command, the pty helpers), `fixture.rs` and `conformance.rs`.
- A config parse error names the line and column of the bad key or value, for example
  `invalid config file PATH: line 6, column 1: unknown field ...`. The unknown-key error
  inside `[stores.NAME]` lists `backend` among the expected keys again.
- Internal refactor with no change in behaviour: the sops backend is split into one module
  each for the sops runs, the file format, the edit and the `doctor` rows. The write
  protocol, store-file creation, backups and the fsync helpers move into a module that is
  not specific to sops, and the default paths (age key, backups, locks) move into one
  module.

### Fixed

- `store` checks the store file's own cleartext rules (`unencrypted_suffix`,
  `encrypted_suffix`, and the refusal of a file with a regex rule) before it reads the
  value, so nobody types a value that is then refused.
- A write that finds the store file changed now retries 3 times (4 attempts) before exit
  4, as documented; it gave up after 2 retries. The change check also compares the
  modification time.
- The write protocol checks the store directory's owner and mode again after it takes the
  lock, and on each retry.
- The copy validation refuses a new file in which any entry is not encrypted, also an
  entry that was cleartext before the write. `store` and `rm` find such an entry before they read a value or
  ask, and refuse with exit 3; NAME itself may be the cleartext entry. An empty string
  or a null is not cleartext: sops never encrypts it, and it holds no secret.
- sops errors name the step, the secret name and the store file (`sops set failed for
  'NAME' in FILE`), and so do the validation, timeout, prompt and output-size errors.
  `rm` of a missing name names the file. age-keygen run errors no longer show Debug text
  such as `Timeout`.
- A sops error with more than 20 lines of stderr says how many lines were cut.
- With a config that does not name the store, `init` prints only the `[stores.NAME]`
  table. It printed a `default_store` line too, which broke the config when appended.
- `init` and `doctor` announce a config picked by `SECRIT_CONFIG` on stderr, like the
  other commands; `-q` hides the line.
- `store` and `rm` refuse a store file whose content or name does not match the store's
  format, with exit 3, and leave it unchanged: sops JSON (also after a UTF-8 byte order
  mark) or a `.json` name in a YAML store, and a file that is not strict JSON or a
  `.yaml` or `.yml` name in a JSON store. Before, a write turned a JSON store into YAML,
  which a reader that expects JSON cannot parse. `init` refuses such a file too, and
  `doctor` shows it as a failed `file` row; `ls` and `get` still read a file that the
  store's own parser reads.

### Security

- A sops run can no longer hang secrit. A sops that waits for a terminal (a
  passphrase-protected key) is stopped at once with a clear message. A run that takes more
  than 120 s, or a SIGINT, SIGTERM, SIGHUP or SIGQUIT, kills the sops process group. Every
  path reaps the child.
- sops gets `HOME=/nonexistent` and an explicit `SOPS_AGE_KEY_FILE`, so it never uses an
  SSH key from `~/.ssh`.
- Reveal mode shows control characters in a value as `\xNN` in reverse video, so a value
  cannot leave the alternate screen or send terminal commands. `ls` escapes names too.
- Every message that names a store file, a backup or the sops binary escapes control
  characters in the path. Before, the `stored ... in PATH` and backup lines and some errors
  (`refusing PATH`, `could not parse PATH`) printed the path as is.
- A signal during reveal clears the screen and restores the terminal (exit 130).
- `get --stdout` refuses a regular file that group or others can read, or that another
  user owns, and a block device.
- The terminal prompt keeps tab characters and holds echo off for the whole multiline
  read.
- A group-writable store directory is refused unless it is sticky.
- The `.sops.yaml` and a configured `tools.sops` must pass an owner and mode check. A
  `SECRIT_CONFIG` in use is announced on stderr.
- `get` decrypts each name from the checked snapshot bytes on stdin, not from the file by
  path, and no longer leaves value copies in JSON parser buffers.
- sops stderr lines that may hold the value are dropped, not redacted inline.
- SIGQUIT is deferred like SIGINT, so it cannot leave a temp copy behind.
- INT, TERM, HUP and QUIT are deferred only inside critical sections (the write protocol,
  child runs, terminal and stdin waits, the reveal screen). Elsewhere they keep their
  default action, so TERM ends a `get --stdout` or `ls` that blocks on a stalled pipe. The
  first fix deferred them for the whole command, and only SIGKILL could stop such a write
  (REG-1). A signal that arrives with the end of piped input now exits 130 as well: poll
  reports the ready input, not EINTR, so the wait checks the flag after every poll. A
  signal that arrives as a sops, age-keygen or git child exits is no longer lost.
- Piped input is read with `read(2)` straight into the fixed value buffer. std's stdin
  buffer kept up to 8 KiB of a value between 56 and 64 KiB, and never wiped it (REG-2).
- A signal while `doctor`, `wire` or `init` waits for sops or git exits 130. Before, the
  stopped child showed as a failed or warning row, or as a missing hint, and the command
  exited 0 or 1.
- `init` makes a new age key in a temp directory next to the key path and renames it into
  place with `RENAME_NOREPLACE`. A signal during `age-keygen -o` left an empty key file,
  which the next `init` took for the key. `init` and `doctor` now refuse an empty key file.
- A signal during `init` says that the files of the finished steps are kept and that a
  rerun finishes the setup. It said "nothing was changed".
- `init` refuses (exit 2) a `--sops-file`, `--sops-config` or `--age-key` that differs
  from the store the config already names. Before, it created the new file, kept the old
  config and exited 0.
- `doctor` reports a symlinked age key, as `init` refuses it, and shell-quotes the
  `chmod` hint.
- `wire` writes a control character in a quoted store path as
  `${builtins.fromJSON ''"\uNNNN"''}`, so it never reaches the terminal raw and the Nix
  string keeps the same path.
- A Secret Service store accepts only a `unix:path=<absolute path>` session bus address,
  from `DBUS_SESSION_BUS_ADDRESS` or `$XDG_RUNTIME_DIR/bus`. The socket must belong to the
  user, its directory must not be writable by group or others, and the bus daemon must
  run as the user (peer credentials). Anything else exits 3. secrit connects to the
  checked socket itself, so zbus never reads the environment. `doctor` uses the same
  checks, peer credentials included, and shows a refused bus as a failed row.
- A Secret Service session is always DH-encrypted; there is no plain-session code path.
  secrit takes the value that the daemon returns without a copy and wipes it on drop,
  and wipes its own copy of a value that it sends. The `secret-service` and `zbus`
  crates keep more copies that secrit cannot wipe (documented in the README).
- A locked collection exits 3. With `unlock = "prompt"`, secrit asks the daemon to unlock
  only when no agent is detected and a terminal exists. Each daemon call runs in its own
  thread with a 120 s deadline (exit 1); SIGINT, SIGTERM, SIGHUP or SIGQUIT during a call
  exits 130 and releases the lock. The daemon can still finish a call that secrit sent, so
  a 130 does not prove that nothing changed.
- `store` without `--replace` on a Secret Service store searches, creates and searches
  again under the secrit lock. When another item of the same name appears meanwhile, it
  deletes its own item and exits 3, so parallel writers make one item.

### Changed from docs/PLAN.md

`docs/PLAN.md` now describes these choices; this list records where the code moved away
from the first draft.

- The write lock is keyed by the store directory and a hash of the file name, not by the
  store file's inode. Each write renames a new inode over the file, so an inode key let
  two writers hold "the" lock at once.
- The lock is taken before the store-file checks, not after them.
- The cleartext-name rules come from the store file's own sops metadata (which
  `sops set` applies), not from `.sops.yaml`. A file with `unencrypted_regex` or
  `encrypted_regex` is not written in v0.1.
- `Backend::list` returns the names as the file holds them (`Vec<String>`), so a key that
  another tool wrote with a name secrit would reject still shows in `ls`.
- `Backend::remove` returns the backup path like `put`.
- Signals: SIGINT, SIGTERM, SIGHUP and SIGQUIT are deferred while secrit waits for the
  lock, writes, prompts or reveals. A signal before the rename cancels the write with exit
  130 and kills a running sops. sops runs in its own process group, not its own session
  (`setsid` needs unstable or `unsafe` code); stop detection gives the same fail-fast
  result. The first draft of this entry said a signal always cancelled the write; that was
  not true while sops waited for a terminal.
- Backups go to `$XDG_STATE_HOME/secrit/backups/<id>-<basename>/` (mode 0700), not next to
  the store file, and only the newest 10 per store are kept. A failed rename removes the
  new backup.
- `get` runs one `sops decrypt --extract` per name instead of one whole-file decrypt.
- Reveal mode clears on any key, not only Enter.
- The terminal prompt is secrit's own `/dev/tty` reader; `rpassword` was dropped. A line
  is limited to 4095 bytes (the terminal's canonical-mode limit). `--multiline` at the
  prompt is asked once.
- Exit codes: an unsafe config file, lock directory, `.sops.yaml` or `sops` binary exits 3,
  like an unsafe store file. A bad name exits 3 even with no config.
- A sops older than 3.11 is refused before the first run.
- `mlock` and `MADV_DONTDUMP` on value buffers are deferred: rustix offers them only as
  `unsafe fn`, and the crate forbids `unsafe` code (PLAN open question Q14).
- Crates: `signal-hook` added; `rpassword` and `anyhow` dropped; `base64` and the rustix
  `mm` feature wait for the commands that need them; the tests use
  `std::process::Command` instead of `assert_cmd`, `assert_fs` and `predicates`.
- `insta` is not used. The `wire` test compares stdout exactly with no Nix setup and asserts each stderr hint line,
  and the `doctor` tests assert the `--json` rows of one broken item at a time. No new
  dependency was needed.
- The flake builds `x86_64-linux` only, and `rust-toolchain.toml` pins 1.98.1.
- The licence texts are in `LICENSE-MIT` and `LICENSE-APACHE`.
- `run` moved to v0.2 (milestone M6, open question Q12), so goal G3 moved too. v0.1 does
  not parse `run`; the earlier stubs that exited 1 for `run`, `init`, `doctor` and `wire`
  are gone (PF-1).
- `doctor` has no `--fix` in v0.1. A missing `.sops.yaml`, or one with no rule for the
  store file, is a warning, not a failure: writes keep the file's own recipients. Only the
  regex rules (`unencrypted_regex`, `encrypted_regex`) warn; sops writes
  `unencrypted_suffix` into every file, and the name check enforces the suffixes.
- `init` encrypts `{}` with `--input-type json` and needs a `.sops.yaml` only for a new
  store file. A new `.sops.yaml` goes to the git repository root, else the store directory.
- External programs (sops, age-keygen, git) all run through one bounded child runner
  (`src/child.rs`).
