# secrit

secrit is a small Rust CLI for storing secrets without ever placing values on the command
line. It reads values from a no-echo prompt or stdin, writes crash-safely under a lock,
and keeps values out of terminal scrollback and shell history.

Backends across Linux and macOS:

- **sops + age:** `yaml`, `json`, `dotenv`, `ini`, `binary`, `yaml-dir`, and
  hardware-gated `yaml-dir` with root-owned pins and signed manifests
- **Secret Service** (Linux): gnome-keyring, KWallet, or KeePassXC over D-Bus
- **pass:** `gpg`-encrypted password-store layout, compatible with `pass` and `gopass`
- **macOS Keychain** (macOS): generic password items via `Security.framework`

Status: all v0.2 features are landed on `main` (Linux and macOS). Physical YubiKey
hardware-lab verification for PC/SC `session` mode and tagging v0.2.0 remain; see
[`CHANGELOG.md`](CHANGELOG.md), [`docs/PLAN.md`](docs/PLAN.md), and
[`docs/PLAN-v0.2.md`](docs/PLAN-v0.2.md).

## What secrit does not protect against

Read this first.

- **A hostile process of your own user.** It can run `sops decrypt` with your key, read
  `/run/secrets/*`, or read your terminal. secrit's agent and terminal rules stop
  accidents, not a hostile same-uid process.
- **An agent working around the write gate.** The typed-name prompt stops accidents only.
  An agent can allocate a PTY, unset its env var, and spawn secrit outside its process
  tree (e.g. `systemd-run --user --pty`), drive a terminal (`tmux send-keys`, terminal
  remote control), or edit the store directly with `sops` or `git`. Some agents set no
  env var.
- **Secret names.** sops keeps key names in cleartext in the store file and git history;
  `secrit ls` prints them without a key.
- **Copies outside secrit.** `sops` is a separate Go process whose memory secrit cannot
  wipe; after exec it is dumpable again, so `PR_SET_DUMPABLE=0` covers secrit only.
  Anything a consumer prints, logs, or sends is outside secrit's control. secrit does not
  `mlock` memory, so values can reach swap; it keeps values small and zeroizes its own
  buffers.
- **The screen and clipboard.** While `secrit get` reveals a value on the alternate
  screen, terminal remote control, screen recorders, and screen shares can read it. secrit
  has no clipboard mode because clipboard history daemons persist values to disk; pipe
  `secrit get --stdout` instead.
- **`secrit run` hands values to another program.** Output masking prevents accidents
  only. A command can print a value in an unrecognised encoding or wrap base64 across
  lines. Masking covers stdout and stderr only, and CMD sees pipes rather than a TTY.
  After 100 ms idle, held bytes flush so a split prefix can show (the rest is masked if it
  follows); 100 ms idle after CMD exits stops copying, so surviving background children
  get `EPIPE`/`SIGPIPE`. Same-user processes can read `--env` via `/proc/PID/environ`
  (`ps eww`, `docker inspect`) and `--file` via `/proc/PID/fd/N`. Memfds and env vars
  inherit to grandchildren; programs closing fds above 2 (`sudo`) lose `--file` values;
  memfd pages can swap.
- **gpg-agent (pass stores).** Any process reaching your `gpg-agent` can decrypt pass
  entries while a passphrase is cached, or anytime an unencrypted key is used.
- **Old values.** On sops and pass stores, `rm` and `store --replace` retain the newest 10
  ciphertext backups per store in `$XDG_STATE_HOME/secrit/backups/` (default
  `~/.local/state/secrit/backups/`). Git history, backups, and rendered `/run/secrets`
  keep old values. Rotate leaked secrets at their source.
- **Secret Service stores.** Any same-user process on the D-Bus session bus can read every
  item in an unlocked collection without secrit. Secret Service keeps no backup
  (`store --replace` and `rm` destroy the old value after confirmation), and the daemon
  may retain old data on disk. Transport uses a DH session, but `secret-service` and
  `zbus` keep copies in memory that secrit cannot wipe.
- **macOS Keychain stores.** Item ACLs trust the `secrit` binary itself: other programs
  need your approval, but an agent running `secrit` passes the ACL once secrit's own env
  and terminal checks pass. Rebuilding the binary or changing its Nix store path breaks
  ACL identity and opens a macOS approval dialog on the next read. Keychain keeps no
  backup (`store --replace` and `rm` destroy old values after confirmation), and Keychain
  files may retain old data. `Security.framework` and `CFData` keep copies in memory that
  secrit cannot wipe; secrit copies into a zeroized buffer immediately.
- **Gated stores (same-uid residuals).** Until coding agents run under a separate uid, a
  same-uid agent that gains root, reads keystrokes, or drives your terminal bypasses every
  gate (`doctor` reports host boundary conditions). An agent can race a hardware touch
  while you touch for another command (the prompt names the file and count; an extra blink
  is the only other signal) or trigger a decrypt you touch for — touch only for a command
  you typed yourself. `sops-nix` does not verify the signed manifest, and rollback to an
  older signed `(MANIFEST, files)` pair is undetected without a trusted counter. Any
  process reaching the card can lock PIN/PUK and wipe the token key (the required backup
  recipient recovers the store). During a write, a same-uid process can read the ephemeral
  readback key for that file. An agent can also alter shell rc files or `PATH` to wrap
  `secrit`.

Report vulnerabilities privately; see [`SECURITY.md`](SECURITY.md).

## Install

### Nix (recommended)

The Nix package bakes in absolute store paths for `sops`, `age-keygen`, `gpg`, and
`ssh-keygen` (`secrit --version` prints all four):

```sh
nix profile add github:w0wl0lxd/secrit
# or run without installing:
nix run github:w0wl0lxd/secrit -- ls
```

In a flake, add `inputs.secrit.url = "github:w0wl0lxd/secrit";` and use
`inputs.secrit.packages.${system}.default` or `inputs.secrit.overlays.default` (adds
`pkgs.secrit` built against your `nixpkgs`).

- **Home Manager:** import `inputs.secrit.homeManagerModules.default`:

  ```nix
  programs.secrit = {
    enable = true;
    settings = {
      default_store = "main";
      stores.main = {
        backend = "sops";
        file = "/etc/nixos/secrets/secrit.yaml";
        sops_config = "/etc/nixos/.sops.yaml";
      };
    };
  };
  ```

- **NixOS:** import `inputs.secrit.nixosModules.default` to declare root-owned pins for
  gated stores (`programs.secrit.pins.<store>` writes `/etc/secrit/pins/<store>.toml`).

### Cargo (without Nix)

Requires Rust 1.98 or newer:

```sh
cargo install --locked --git https://github.com/w0wl0lxd/secrit
```

Install external tools with your package manager (`sops` 3.11+ and `age` for sops stores,
`gnupg` for pass stores, `openssh` for gated manifest signing; e.g. `brew install sops
age`). Non-Nix builds resolve tools from `PATH` under the same ownership and permission
trust check as configured paths (exiting 3 on untrusted files or directories) and warn
until pinned in `[tools]`.

- **Homebrew on macOS:** `/opt/homebrew/bin` often defaults to `0775` (group `admin`),
  which the trust check refuses. Run `chmod g-w /opt/homebrew/bin` or set
  `tools.sops = "$(brew --prefix sops)/bin/sops"` (Cellar `0755`).
- **Version-manager shims:** shims under `/mise/shims/`, `/.asdf/shims/`, and
  `/aquaproj-aqua/bin/` exit 3 because tools run with `HOME=/nonexistent`. Pin
  `tools.<name>` to the real binary (e.g. `mise which sops`).

`secrit doctor` reports each tool's source (`baked`, `config`, or `PATH`).

## Set up a store

`secrit init` creates only what is missing and never overwrites an existing file:

```sh
secrit init --sops-file /etc/nixos/secrets/secrit.yaml --dry-run
secrit init --sops-file /etc/nixos/secrets/secrit.yaml
secrit init --sops-file /etc/nixos/secrets/secrit.json
secrit init --format yaml-dir --sops-dir /etc/nixos/secrets/vault
secrit init --backend secret-service --store desk              # Linux D-Bus
secrit init --backend pass --pass-dir ~/.password-store --store pw
secrit init --backend keychain --store mac                     # macOS Keychain
secrit doctor
```

For a sops store, `init` creates a missing age key (back it up: losing it loses your
secrets), checks that `.sops.yaml` has a matching rule (or creates `.sops.yaml` with
`--write-sops-config`; never edits an existing one), creates the empty store, writes the
config, and prints `.gitignore` and `git add` steps. `--format
yaml|json|dotenv|ini|binary|yaml-dir` sets the format and exits 3 if it conflicts with the
file extension.

For a **gated store**, run `secrit init --gated` with `--identity-file`, `--plugin-dir`,
`--host-recipient`, `--backup-recipient`, `--sops-dir`, and optional
`--manifest-sign-key` / `--manifest-verify-key`. It refuses plain user keys and missing
backup recipients, signs an initial empty manifest, and prints the NixOS
`programs.secrit.pins` snippet.

Manual single-file sops setup:

```sh
mkdir -p -m 700 ~/.config/sops/age
age-keygen -o ~/.config/sops/age/keys.txt   # add the age1... recipient to .sops.yaml
printf '{}\n' | sops --config /etc/nixos/.sops.yaml encrypt --input-type yaml \
  --output-type yaml --filename-override /etc/nixos/secrets/secrit.yaml /dev/stdin \
  > /etc/nixos/secrets/secrit.yaml
echo '.*.secrit-*' >> /etc/nixos/.gitignore
git -C /etc/nixos add .gitignore secrets/secrit.yaml
secrit store github-token && secrit wire github-token
```

In git repos with pre-commit spell checkers (e.g. `typos`), exclude ciphertext store
files.

## Usage

```sh
# Store (no value on argv)
secrit store github-token                           # no-echo prompt, asked twice
gh auth token | secrit store gh-token               # piped; strips one trailing newline
secrit store tls-key --multiline < key.pem          # tty reads until a line with '.'
secrit store blob --raw < file                      # keep exact piped bytes
secrit store cert --binary < cert.der               # raw bytes up to 64 KiB (binary store)
secrit store github-token --replace                 # overwrite (sops/pass keep backup)
secrit store app/db/pass                            # nested key (yaml/json/keychain/pass)
secrit --store desk store tok --replace --yes       # confirm no-backup overwrite

# Generate in memory (never prints the value)
secrit generate db-pass                             # 32 alnum chars (~190 bits)
secrit generate api-key --length 40 --charset base64url --strict
secrit --store blobs generate enc-key --bytes 32    # raw random bytes (binary store)

# List, read, remove
secrit ls [--json]                                  # names only; decrypts nothing
secrit get github-token                             # alternate screen; any key clears
secrit get github-token --stdout | some-cmd         # exact bytes to pipe (refused on tty)
secrit rm github-token [--yes]                      # confirms on tty (--yes asks under agent)

# Run a command with injected secrets (masked under agent or non-tty)
secrit run --file TOKEN_FILE=github-token -- some-cmd   # sealed memfd /dev/fd/N (Linux)
secrit run --env TOKEN=github-token -- some-cmd         # env var (refused under agent)
secrit run --pristine --file KEY=db-pass -- server      # only --file/--env vars

# Gated manifest signing and CI/headless sealing
secrit sign [--store vault]                         # review diff and sign MANIFEST (1 touch)
printf 'secret' | secrit seal db-pass --recipients recipients.txt --out db-pass.yaml

# Diagnostics and consumer wiring (read-only)
secrit doctor [--json]
secrit wire github-token [--owner USER] [--format nix|hm|env|systemd|systemd-creds|compose|k8s|dotenv] [--user]
```

Global flags: `--config PATH`, `--store NAME`, `-q` / `--quiet` (errors only). Hidden
`secrit completions bash|fish|zsh` prints shell completions (installed by the Nix
package).

- **`run`:** reads all values first, then starts CMD. `--file VAR=NAME` (Linux) creates a
  re-openable sealed memfd named `secrit` (`VAR=/dev/fd/N`). `--env VAR=NAME` refuses
  values with NUL. Under an agent or when stdout/stderr is not a TTY, secrit supervises
  CMD and masks each value (plus base64, URL-safe base64, hex, percent-encoded, and
  JSON-escaped variants) as `[secrit:NAME]` (values < 4 bytes warn and are not masked).
  Otherwise (or with `--no-mask`), secrit `exec`s CMD. Signals, exit codes, and original
  umask are preserved while `RLIMIT_CORE=0` stays enforced.
- **`wire`:** prints text only and never modifies files or runs commands. `sops-nix`
  formats (`nix`, `hm`, `env`, `systemd`) need a key-addressable sops store (`yaml`,
  `json`, `binary`, `yaml-dir`) and exit 3 on whole-file (`dotenv`, `ini`) or opaque
  stores. `systemd-creds`, `compose`, `k8s`, and `dotenv` work on every backend. Formats
  that flatten names (`a/b` -> `A_B` / `a_b`) check the whole store and exit 3 on
  collisions.
- **`get --stdout`:** writes to a pipe, socket, or character device; writes to a regular
  file only if owned by you with no group/other read bits (`umask 077`).
- **Prompt limits:** tabs are preserved; canonical lines cap at 4095 bytes on Linux and
  1023 bytes on macOS (`MAX_CANON = 1024`) — pipe longer values. `--multiline` on a TTY
  reads until `.` and asks once.
- **Structured diagnostics (`SECRIT_LOG`):** off by default (zero stderr change). Set
  `SECRIT_LOG=secrit=debug` (or any `tracing_subscriber` filter) for plain, non-ANSI
  structured events on stderr; invalid filters fall back to `secrit=info`. Logs record
  non-secret metadata only — never values, passphrases, keys, or raw child stderr.
- **Exit codes:** `0` ok, `1` error, `2` usage (argument text never echoed), `3` safety
  refusal (agent, no tty, overwrite, bad name, untrusted path/tool, locked store,
  pin/manifest failure), `4` lock timeout or concurrent change, `130` signal. Once
  `secrit run` launches CMD, it returns CMD's exit code or signal.

## Configure

Lookup order: `--config PATH`, `$SECRIT_CONFIG` (announced on stderr unless `-q`),
`$XDG_CONFIG_HOME/secrit/config.toml`, `~/.config/secrit/config.toml`. Must be owned by
you (or read-only in `/nix/store`) and not group/world-writable. Unknown keys fail; all
paths must be absolute or start with `~/`.

```toml
default_store = "main"

[stores.main]
backend = "sops"                              # "sops", "secret-service", "pass", "keychain"
file = "/etc/nixos/secrets/secrit.yaml"       # single-file sops formats
format = "yaml"                               # yaml|json|dotenv|ini|binary|yaml-dir
sops_config = "/etc/nixos/.sops.yaml"         # default: nearest .sops.yaml upward
age_key_file = "~/.config/sops/age/keys.txt"  # default: OS/XDG sops age keys.txt
wire_hint = false                             # optional: print `secrit wire` hint after `store`

[stores.vault]
backend = "sops"
format = "yaml-dir"                           # or "binary" (<dir>/<NAME>.bin)
dir = "/etc/nixos/secrets/vault"

[tools]
sops = "auto"        # "auto" (baked path, else trusted PATH) or absolute path
age_keygen = "auto"
gpg = "auto"
ssh_keygen = "auto"

[lock]
timeout_secs = 30

# Optional: enables `nixos-rebuild` hint in `secrit wire`
# [nix]
# flake = "/etc/nixos"
# host = "myhost"
```

Every configured or `PATH`-resolved tool and `.sops.yaml` must be owned by you, root, or
the Nix store, with neither file nor directory group/world-writable.

### sops store formats

Without `format`, `.json` picks JSON, `.env` picks dotenv, `.ini` picks INI, and anything
else picks YAML. `store` and `rm` exit 3 if contents or extension disagree with `format`.

- **`yaml` / `json`:** single file with nested paths (`a/b/c`). JSON must be strict (one
  value, no BOM, no duplicate keys).
- **`dotenv`:** `NAME=value` lines; variable names only (`[A-Za-z][A-Za-z0-9_]*`, not
  starting with `sops_`); newlines store as `\n`.
- **`ini`:** `[section]` headers and `KEY = value`; names are `section/key` (section
  cannot be `sops`). Strict INI only (no quoted values, `:` separators, inline comments,
  trailing `\`, indented lines, `[DEFAULT]`, or duplicate sections/keys). Removing the
  last key removes its section.
- **`binary`:** `0700` directory (`dir`) of `<dir>/<NAME>.bin` files, one-segment names
  only. `store --binary NAME < FILE` stores up to 64 KiB (pipe/file only); `get` reveals
  base64 and `get --stdout` writes exact bytes. `store --replace` refuses recipient drift
  against `.sops.yaml` (run `sops updatekeys` first). Refuses plugin identities.
- **`yaml-dir`:** `0700` directory (`dir`) of `<dir>/<NAME>.yaml` files, each holding one
  top-level key `NAME`. Writes encrypt fresh to explicit `--age` recipients with
  `--config /dev/null` and verify readback through an ephemeral X25519 stanza that is
  stripped before rename (0 hardware touches, new data key each write). Use
  `secrit store --replace NAME`, not `sops set`/`sops edit`.

### Keys

secrit runs `sops` with a cleared environment and `HOME=/nonexistent`, so `sops` never
reads ambient SSH keys or env vars. Only configured store key sources are passed:

| Store key | sops variable | Rules |
|---|---|---|
| `age_key_file` | `SOPS_AGE_KEY_FILE` | Default when no other key source is set: `$XDG_CONFIG_HOME/sops/age/keys.txt`, else `~/Library/Application Support/sops/age/keys.txt` (macOS) or `~/.config/sops/age/keys.txt` (Linux). |
| `age_ssh_key_file` | `SOPS_AGE_SSH_PRIVATE_KEY_FILE` | Unencrypted OpenSSH ed25519/RSA key, mode `0600`, not a symlink. |
| `age_key_cmd` | `SOPS_AGE_KEY_CMD` | Trusted absolute executable (no args, spaces, quotes, `\`, or `#`). Timeout: `age_key_cmd_timeout_secs` (default 20 s). |
| `age_plugin_dir` | `PATH` | Trusted directory holding only `age-plugin-*` binaries; becomes `sops`'s sole `PATH`. |

Because `sops` gets no TTY, `HOME=/nonexistent`, and no `PATH` (unless `age_plugin_dir`),
passphrase-protected keys fail immediately and `age_key_cmd` wrappers must use an absolute
shebang (`doctor` warns on `#!/usr/bin/env`) and set their own `PATH`/`HOME`:

```sh
#!/run/current-system/sw/bin/bash
# sops-age-key: prints one age identity for sops. Mode 0700.
export PATH=/run/current-system/sw/bin HOME=/home/alice
exec secret-tool lookup service sops-age
```

### Plugin identity and gated stores

A store may use `[stores.NAME.identity]` (`kind = "file" | "ssh-file" | "key-cmd" |
"plugin"`) instead of flat key-source fields:

```toml
[stores.vault.identity]
kind = "plugin"
stub = "~/.config/secrit/yubikey.identity"
plugin_dir = "~/.local/lib/age-plugins"
level = "touch"                 # default: strictest supported by this build
touch_timeout_secs = 30
manifest_sign_key = "~/.ssh/secrit_manifest_sk"  # gated stores
```

For `kind = "plugin"`, secrit requires `/dev/tty` on decrypt, rejects stubs > 16 KiB or
holding plain age keys, prompts on `/dev/tty` with the secret name and count, enforces
`touch_timeout_secs`, rejects non-age recipients, fido2-hmac v2 recipients, and readable
plain user keys, and checks `age-plugin-yubikey --list` slot policy (refusing `cached`
touch or levels stricter than the slot). This build serves up to `touch` (`always` touch,
`never` PIN); `session` awaits physical YubiKey lab verification, and `strict` is planned
for v0.3.

Combining `format = "yaml-dir"` with a `plugin` identity enables a **gated store**:

- **Root-owned pin** (`/etc/secrit/pins.toml` or `/etc/secrit/pins/<store>.toml`, written
  by `nixosModules.default`). Verified root-owned and non-group/world-writable along every
  path segment; keyed by store name and directory `(st_dev, st_ino)`. Pins directory,
  exact age recipients (token, host, required backup), plugin path, `min_level`, optional
  attestation digest, and `manifest_verify_key`.
- **Signed manifest (`MANIFEST` + `MANIFEST.sig`).** SHA-256 digests of every
  `<NAME>.yaml`, signed with `ssh-keygen -Y sign -n secrit-manifest`. Verified against the
  pin before any decrypt or token touch; tampered, uncovered, or stray files exit 3 with 0
  touches.
- **Touches & gating.** `store`/`rm`/`sign`: 0 decrypt touches, 1 manifest-signing touch;
  `ls`/`doctor`: 0; `get`: 1 decrypt touch; multi-name `run --file` announces total
  touches first. Under agent detection or no `/dev/tty`, every gated decrypt exits 3.
  Backups stay outside the store directory.
- **`secrit seal NAME`** encrypts `<NAME>.yaml` from stdin to `--recipients FILE` or the
  store's root pin (never `.sops.yaml`) with no key, no tty, no write gate, and 0 touches
  for CI and remote producers. Writes to stdout or a new `0600` file via `--out PATH`
  (`O_CREAT | O_EXCL | O_NOFOLLOW`; never overwrites or follows symlinks). Refuses
  `--binary`. Sealed files in a gated store cannot be read until covered by `secrit sign`.

## Other backends

### Secret Service (Linux)

Stores items in a D-Bus Secret Service collection (gnome-keyring, KWallet, KeePassXC)
with label `secrit: NAME` and attributes `application=secrit`, `secrit-store=<store>`,
`secrit-name=NAME` (readable with `secret-tool lookup application secrit secrit-store
<store> secrit-name NAME`).

```toml
[stores.desk]
backend = "secret-service"
collection = "default"   # alias or '/' object path
unlock = "refuse"        # "refuse" (default) or "prompt" (never under agent or no tty)
```

Connects directly to `DBUS_SESSION_BUS_ADDRESS` (or `$XDG_RUNTIME_DIR/bus`), accepting only
uid-owned `unix:path=<abs>` sockets in safe directories served by your uid, over a
DH-encrypted session. `ls` reads attributes only; locked collections exit 3 unless
`unlock = "prompt"` is allowed. Keeps no backup (`store --replace`/`rm` warn and confirm;
120 s deadline, `SIGINT`/`SIGTERM` exits 130).

### pass layout

Reads and writes `<dir>/<prefix>/<name>.gpg` via `gpg --batch --no-tty` with a cleared
environment (`GNUPGHOME` only), compatible with `pass` and `gopass` (no auto-sync or git
commits; initialize first with `pass init KEY`).

```toml
[stores.pw]
backend = "pass"
dir = "~/.password-store"
prefix = "secrit"           # optional subdirectory
gnupg_home = "~/.gnupg"     # default: absolute $GNUPGHOME else ~/.gnupg
value = "whole"             # "whole" (exact round-trip) or "first-line"
pinentry = "error"          # "error" (default, cached only) or "agent" (tty + no agent)
```

Encrypts to the nearest `.gpg-id` up to `dir` (ignoring `gpg.conf` `encrypt-to`) and
verifies output packets match only those recipients before renaming. Refuses `store`/`rm`
(exit 3) when `.gpg-id.sig` is present. Keeps ciphertext backups; `ls` walks up to 8
levels without decrypting and skips symlinks and hidden names.

### macOS Keychain (macOS)

Stores generic password items (`kSecClassGenericPassword`) via `Security.framework` (never
`security -w` on argv). Refused on non-macOS builds.

```toml
[stores.mac]
backend = "keychain"
service = "secrit.mac"                             # default "secrit.<store>"
keychain = "~/Library/Keychains/test.keychain-db"  # default login keychain
```

Uses `kSecAttrService = <service>` and `kSecAttrAccount = NAME` (nested names stored
flat) with atomic `SecKeychainAddGenericPassword` on create. Keeps no backup
(`store --replace`/`rm` warn and confirm). Disables Keychain GUI prompts so a locked
keychain exits 3; `ls` reads attributes without decrypting. 60 s deadline;
`SIGINT`/`SIGTERM` exits 130. `doctor` reports ACL trust and warns on unsigned/ad-hoc
binaries.

## Rules secrit enforces

- **No value on argv.** Extra positionals on `store`/`seal` exit 2 with a fixed message;
  clap parse errors strip argument text.
- **Names.** Slash-separated paths up to 8 segments and 255 bytes; each segment matches
  `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`; `sops` is reserved as the first segment only.
  Refuses cleartext suffixes (`_unencrypted`, `unencrypted_suffix`, missing
  `encrypted_suffix`) and regex rules (`unencrypted_regex`, `encrypted_regex`). On
  YAML/JSON stores, `store` refuses traversing non-maps or overwriting subtrees, and `rm`
  prunes emptied parent maps.
- **Values.** UTF-8 text up to 64 KiB (no control chars except tab, plus newline with
  `--multiline`/`--raw`), stored as strings; or raw bytes up to 64 KiB on `binary` stores.
- **Agent detection.** Fires when any coding-agent env var is non-empty — `CLAUDECODE`,
  `CLAUDE_CODE_ENTRYPOINT`, `AI_AGENT`, `AGENT`, `CODEX_SANDBOX` (macOS),
  `CODEX_THREAD_ID`, `CURSOR_AGENT`, `GEMINI_CLI`, `CLINE_ACTIVE`, `OPENCODE`,
  `OPENCODE_CLIENT`, or `COPILOT_CLI` — in secrit's env or (Linux) any ancestor up to 64
  levels up, or when `/dev/tty` cannot be opened. No override exists. Under an agent:
  `get`, `run --env`, and `run --no-mask` exit 3; `run --file` forces masking (refused on
  gated stores). Restart multiplexers started inside agent sessions outside them (`doctor`
  names the ancestor PID and process).
- **Write gate.** Under an agent, `store`, `generate`, `rm`, `sign`, and `init` discard
  type-ahead and require typing the exact secret or store name on `/dev/tty` (`--yes` does
  not skip it). With no terminal, all writes exit 3 (use `secrit seal` in CI/headless jobs
  or `ssh -t` over SSH). `ls`, `doctor`, and `wire` remain available.
- **Terminal escaping.** `get` and `ls` render control characters as reverse-video `\xNN`.
- **Crash-safe locked writes.** Locks live in `$XDG_RUNTIME_DIR/secrit/` (fallback:
  uid-owned `0700` `/run/user/<uid>/secrit/` on Linux; uid-owned `0700` `$TMPDIR/secrit/`
  strictly under `/private/var/folders/` on macOS; never `/tmp`). Distinct
  `XDG_RUNTIME_DIR`/`TMPDIR` values yield separate locks. sops writes copy to a
  same-directory temp file, verify recipients, settings, sibling values, encryption, and
  readback, then atomically rename (`F_FULLFSYNC` on macOS). Symlinked, hard-linked, or
  group/world-writable store files and unsafe directories are refused. Concurrent raw
  `sops set`/`edit` does not hold secrit's lock (pre-rename drift retries up to 3 times).
- **Bounded subprocesses & hardening.** Child tools run in their own process group with
  cleared env, no TTY, 120 s timeout (20 s for `age_key_cmd`), and cleanup on signals.
  secrit sets `RLIMIT_CORE=0`, umask `077`, payload-free panic hook, `panic = "abort"` in
  release builds, and `PR_SET_DUMPABLE=0` on Linux. On macOS, `PT_DENY_ATTACH` requires
  `unsafe` (forbidden by `#![forbid(unsafe_code)]`), so `secrit` and `doctor` warn that
  process memory is not ptrace-protected.

## Develop

```sh
nix develop                       # Rust, sops, age, ssh-keygen, gnupg, pass, gopass, dbus/gnome-keyring (Linux), nextest, deny
cargo nextest run --all-features  # unit, integration, and terminal tests
nix flake check                   # fmt, clippy, nextest, cargo-deny, package, HM & NixOS modules
```

Integration tests run real `sops`, `age-keygen`, `ssh-keygen`, `gpg`, `pass`, `gopass`
(and on Linux, private per-test `dbus-daemon` and `gnome-keyring-daemon` instances) in
temp directories via `SECRIT_TEST_*` set by `nix develop` (`x86_64-linux` and
`aarch64-darwin`) or `PATH` (mise shims panic). The `test-hooks` feature compiles in
`SECRIT_TEST_HOOK` fault injection for crash/signal tests and is never enabled in release
or Nix package builds (`doctor` warns and `--version` flags it if present).

## Licence

Dual-licensed under MIT ([`LICENSE-MIT`](LICENSE-MIT)) or Apache-2.0
([`LICENSE-APACHE`](LICENSE-APACHE)), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 licence, shall be dual licensed
as above, without any additional terms or conditions.
