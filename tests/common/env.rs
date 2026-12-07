//! The temp environment, the secrit command and the pty helpers (PLAN
//! section 15.1, v0.2 plan 10.1).
//!
//! [`Dirs`] is the part that every backend shares: a temp HOME,
//! `XDG_CONFIG_HOME` and `XDG_RUNTIME_DIR`, the config file, and the secrit
//! command with a cleared environment. [`TestEnv`] adds the sops store of
//! v0.1 and dereferences to its [`Dirs`].
//!
//! Every [`TestEnv`] gets two new age keys from `age-keygen`, a `.sops.yaml`,
//! an empty sops store and a config naming them. HOME also holds a decoy
//! `~/.ssh/id_ed25519`: it has a passphrase and is not a recipient, so a sops
//! that reads it would prompt (PLAN 15.1, T19). The secrit child runs with a
//! cleared environment, so sops can never pick up the user's real key. Tests
//! compare decrypted values in the test process and never print them.

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::ops::Deref;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use tempfile::TempDir;

pub const BIN: &str = env!("CARGO_BIN_EXE_secrit");

/// A test tool: the path in `env_var` when it is set, else `name` on `PATH`.
pub fn tool(env_var: &str, name: &str) -> PathBuf {
    if let Some(p) = std::env::var_os(env_var).filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    let found = which::which(name).unwrap_or_else(|_| {
        panic!("{name} not found: set {env_var} to its absolute path, or run in 'nix develop'")
    });
    assert!(
        !found.to_string_lossy().contains("/mise/shims/"),
        "{name} resolves to a mise shim, which needs the real HOME; set {env_var} to a Nix store path"
    );
    found
}

/// The directories and the secrit command that every backend fixture
/// shares.
pub struct Dirs {
    pub root: TempDir,
    pub home: PathBuf,
    pub config_home: PathBuf,
    pub runtime: PathBuf,
    pub config_file: PathBuf,
    /// `PATH` for the secrit child: the directories of the given tools.
    path: OsString,
    /// More variables for the secrit child, such as the session bus
    /// address of a daemon fixture.
    envs: Vec<(OsString, OsString)>,
}

impl Dirs {
    /// A new temp root with HOME, `XDG_CONFIG_HOME` and a 0700
    /// `XDG_RUNTIME_DIR`. The secrit child gets the directories of `tools`
    /// as its `PATH`.
    pub fn new(tools: &[&Path]) -> Self {
        let root = tempfile::tempdir().expect("tempdir");
        let r = root.path();
        let home = r.join("home");
        let config_home = r.join("config");
        let runtime = r.join("runtime");
        for d in [&home, &config_home, &runtime] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path =
            std::env::join_paths(tools.iter().filter_map(|p| p.parent()).collect::<Vec<_>>())
                .unwrap();
        Self {
            config_file: config_home.join("secrit").join("config.toml"),
            root,
            home,
            config_home,
            runtime,
            path,
            envs: Vec::new(),
        }
    }

    /// Give the secrit child `key=value` too.
    pub fn set_env(&mut self, key: &str, value: impl Into<OsString>) {
        self.envs.push((key.into(), value.into()));
    }

    /// Write a mode 0600 config with one store, `main`. `store_section` is
    /// the body of `[stores.main]` and `tools` the body of `[tools]`.
    pub fn write_store_config(&self, store_section: &str, tools: &str, lock_timeout_secs: u64) {
        std::fs::create_dir_all(self.config_file.parent().unwrap()).unwrap();
        let text = format!(
            "default_store = \"main\"\n\n[stores.main]\n{store_section}\n[tools]\n{tools}\n\n[lock]\ntimeout_secs = {lock_timeout_secs}\n",
        );
        std::fs::write(&self.config_file, text).unwrap();
        std::fs::set_permissions(&self.config_file, std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    /// The secrit command with a cleared, controlled environment.
    pub fn cmd(&self) -> Command {
        let mut c = Command::new(BIN);
        c.env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("XDG_RUNTIME_DIR", &self.runtime)
            .env("SECRIT_CONFIG", &self.config_file)
            .env("PATH", &self.path)
            // The write gate (PLAN-v0.2 4.3): most tests run `store` and `rm`
            // with no terminal, which the gate refuses. The `test-hooks`
            // build opens the gate for them; the gate tests use `gate_cmd`.
            .env("SECRIT_TEST_GATE", "allow")
            // The ancestor walk stops at this test process, so an agent
            // variable in the environment of the test runner does not count.
            .env("SECRIT_TEST_ANCESTOR_STOP", std::process::id().to_string())
            .envs(self.envs.iter().map(|(k, v)| (k, v)))
            .current_dir(self.root.path())
            .stdin(Stdio::null());
        c
    }

    /// [`Self::cmd`] with the write gate in force.
    pub fn gate_cmd(&self) -> Command {
        let mut c = self.cmd();
        c.env_remove("SECRIT_TEST_GATE");
        c
    }

    pub fn run<I, S>(&self, args: I, stdin: Option<&[u8]>) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        run_cmd(self.cmd(), args, stdin)
    }

    pub fn store_value(&self, name: &str, value: &[u8]) -> Output {
        self.run(["store", name], Some(value))
    }

    pub fn ls(&self) -> Vec<String> {
        let out = self.run(["ls"], None);
        assert!(out.status.success(), "ls failed: {}", stderr(&out));
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The backup directory root: `$HOME/.local/state/secrit/backups`
    /// (the tests set no `XDG_STATE_HOME`).
    pub fn backup_root(&self) -> PathBuf {
        self.home
            .join(".local")
            .join("state")
            .join("secrit")
            .join("backups")
    }

    /// Every backup file, in every per-store directory.
    pub fn backups(&self) -> Vec<PathBuf> {
        let Ok(dirs) = std::fs::read_dir(self.backup_root()) else {
            return Vec::new();
        };
        let mut all: Vec<PathBuf> = dirs
            .flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap())
            .map(|e| e.unwrap().path())
            .collect();
        all.sort();
        all
    }

    /// A shell script in the temp dir, mode 0700.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        let p = self.root.path().join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    /// A directory for the `pause` test hook.
    pub fn hook_dir(&self) -> PathBuf {
        let d = self.root.path().join("hook");
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Wait until the hook log holds `want` lines, at most 30 s.
    pub fn wait_for_hook(&self, want: usize) -> Vec<String> {
        let log = self.hook_dir().join("log");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let lines: Vec<String> = std::fs::read_to_string(&log)
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect();
            if lines.len() >= want {
                return lines;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the hook log never reached {want} line(s)"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    /// Run `inner` through `/bin/sh` under `script` (util-linux on Linux,
    /// BSD `script` on macOS), which gives it a controlling terminal, with
    /// `input` typed into that terminal. Panics when `script` is missing, so
    /// a pty test never passes unrun.
    pub fn under_script(&self, inner: &str) -> Output {
        self.under_script_with(inner, b"")
    }

    pub fn under_script_with(&self, inner: &str, input: &[u8]) -> Output {
        run_script_input(self.script_cmd_for(&self.cmd(), inner), input)
    }

    /// [`Self::under_script`], with `envs` added to the environment. `script`
    /// joins a command's arguments into one shell string, so a path or a
    /// name reaches `inner` safely only as a variable.
    pub fn under_script_env(&self, inner: &str, envs: &[(&str, &OsStr)]) -> Output {
        let mut s = self.script_cmd_for(&self.cmd(), inner);
        s.envs(envs.iter().copied());
        run_cmd(s, std::iter::empty::<&str>(), None)
    }

    /// [`Self::under_script_env`], with `input` typed into the terminal.
    pub fn under_script_env_with(
        &self,
        inner: &str,
        envs: &[(&str, &OsStr)],
        input: &[u8],
    ) -> Output {
        let mut s = self.script_cmd_for(&self.cmd(), inner);
        s.envs(envs.iter().copied());
        run_script_input(s, input)
    }

    /// [`Self::under_script`], with `script`'s stdin held open until it
    /// exits, so no end-of-input reaches the terminal.
    pub fn under_script_held(&self, inner: &str) -> Output {
        self.under_script_held_with(&self.cmd(), inner)
    }

    /// [`Self::under_script_held`] with the environment of `base`.
    pub fn under_script_held_with(&self, base: &Command, inner: &str) -> Output {
        self.under_script_held_env_with(base, inner, &[])
    }

    /// [`Self::under_script_held_with`], with `envs` added to the environment.
    pub fn under_script_held_env_with(
        &self,
        base: &Command,
        inner: &str,
        envs: &[(&str, &OsStr)],
    ) -> Output {
        let mut s = self.script_cmd_for(base, inner);
        s.envs(envs.iter().copied());
        s.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = s.spawn().expect("spawn script");
        let held = child.stdin.take();
        let mut out_pipe = child.stdout.take().unwrap();
        let mut err_pipe = child.stderr.take().unwrap();
        let out = std::thread::spawn(move || {
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut out_pipe, &mut b).unwrap();
            b
        });
        let err = std::thread::spawn(move || {
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut err_pipe, &mut b).unwrap();
            b
        });
        let status = child.wait().unwrap();
        drop(held);
        Output {
            status,
            stdout: out.join().unwrap(),
            stderr: err.join().unwrap(),
        }
    }

    /// `script` running `inner` through `/bin/sh`, with the environment of
    /// `base`. Uses util-linux `script -q -e -c <cmd> /dev/null` on Linux and
    /// BSD `script -q /dev/null /bin/sh -c <cmd>` on macOS (macOS 13+ BSD
    /// `script` propagates the child's exit code directly).
    pub fn script_cmd_for(&self, base: &Command, inner: &str) -> Command {
        let mut s = self.script_base(base);
        #[cfg(target_os = "macos")]
        s.args(["-q", "/dev/null", "/bin/sh", "-c", inner]);
        #[cfg(not(target_os = "macos"))]
        s.args(["-q", "-e", "-c", inner, "/dev/null"]);
        s
    }

    fn script_base(&self, base: &Command) -> Command {
        let script = which::which("script")
            .expect("'script' is needed for the pty tests; run in 'nix develop' on Linux or ensure /usr/bin/script is on PATH on macOS");
        let mut s = Command::new(script);
        s.env_clear();
        for (k, v) in base.get_envs() {
            if let Some(v) = v {
                s.env(k, v);
            }
        }
        s.env("SHELL", "/bin/sh").current_dir(self.root.path());
        s
    }

    /// Run `inner` under `script` with the environment of `base`. Wait until
    /// the terminal output holds `prompt`, then type `answer` and end the
    /// input. The write gate discards input typed before its prompt (T28).
    pub fn under_script_answer(
        &self,
        base: &Command,
        inner: &str,
        prompt: &[u8],
        answer: &[u8],
    ) -> Output {
        self.under_script_typing(base, inner, |_| {}, prompt, answer)
    }

    /// [`Self::under_script_answer`], with `before` run on the terminal
    /// input first, before the wait for the prompt.
    pub fn under_script_typing(
        &self,
        base: &Command,
        inner: &str,
        before: impl FnOnce(&mut std::process::ChildStdin),
        prompt: &[u8],
        answer: &[u8],
    ) -> Output {
        use std::sync::{Arc, Mutex};
        let mut s = self.script_cmd_for(base, inner);
        s.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = s.spawn().expect("spawn script");
        let mut input = child.stdin.take().unwrap();
        before(&mut input);
        let mut out_pipe = child.stdout.take().unwrap();
        let mut err_pipe = child.stderr.take().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let reader = {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut b = [0u8; 4096];
                loop {
                    match std::io::Read::read(&mut out_pipe, &mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => seen.lock().unwrap().extend_from_slice(&b[..n]),
                    }
                }
            })
        };
        let err = std::thread::spawn(move || {
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut err_pipe, &mut b).unwrap();
            b
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let found = loop {
            if seen
                .lock()
                .unwrap()
                .windows(prompt.len())
                .any(|w| w == prompt)
            {
                break true;
            }
            if std::time::Instant::now() > deadline || child.try_wait().unwrap().is_some() {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        if found {
            // script may have ended already.
            let _ = input.write_all(answer);
            let _ = input.flush();
        }
        if !found {
            // A command that never asked would keep the session open.
            let _ = child.kill();
        }
        // On macOS BSD script(1), closing stdin immediately after writing an
        // answer causes script to inject `^D` (EOF) into the PTY master, which
        // can race ahead of `answer` and make `read(2)` return 0 bytes. Keep
        // stdin open until the child exits whenever a non-empty answer was
        // sent; close immediately when testing EOF (`answer.is_empty()`) or
        // after killing a stalled child.
        let held_input = if found && !answer.is_empty() {
            Some(input)
        } else {
            drop(input);
            None
        };
        // The exit wait is bounded too: a stall after the prompt must fail
        // the test, not block the suite.
        let exit_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let (status, exited) = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break (st, true);
            }
            if std::time::Instant::now() > exit_deadline {
                let _ = child.kill();
                break (child.wait().unwrap(), false);
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        drop(held_input);
        reader.join().unwrap();
        let stdout = std::mem::take(&mut *seen.lock().unwrap());
        assert!(
            found,
            "the prompt never appeared: {}",
            String::from_utf8_lossy(&stdout)
        );
        assert!(
            exited,
            "the command did not exit after the answer: {}",
            String::from_utf8_lossy(&stdout)
        );
        Output {
            status,
            stdout,
            stderr: err.join().unwrap(),
        }
    }
}

/// The v0.1 environment: [`Dirs`] plus a sops store and its age keys.
pub struct TestEnv {
    dirs: Dirs,
    /// The sops format of the store file: `yaml` (`main.yaml`), `json`
    /// (`main.json`), `dotenv` (`main.env`) or `ini` (`main.ini`). The
    /// config names no
    /// `format`, so secrit takes it from the file name.
    pub format: &'static str,
    pub store_dir: PathBuf,
    pub store_file: PathBuf,
    pub sops_config: PathBuf,
    pub key_file: PathBuf,
    pub second_key_file: PathBuf,
    pub recipients: Vec<String>,
    pub sops: PathBuf,
    pub age_keygen: PathBuf,
    pub ssh_keygen: PathBuf,
}

impl Deref for TestEnv {
    type Target = Dirs;

    fn deref(&self) -> &Dirs {
        &self.dirs
    }
}

/// `p` as one single-quoted shell word, also when it holds a quote.
pub fn sh_quote(p: &Path) -> String {
    format!("'{}'", p.display().to_string().replace('\'', r"'\''"))
}

/// The git binary for the repository tests.
pub fn git() -> PathBuf {
    tool("SECRIT_TEST_GIT", "git")
}

/// The absolute path of a helper program for shell scripts that secrit or
/// sops run with a cleared PATH.
pub fn bin(name: &str) -> PathBuf {
    which::which(name).unwrap_or_else(|_| panic!("{name} not found on PATH"))
}

impl TestEnv {
    pub fn new() -> Self {
        Self::with_format("yaml")
    }

    /// A [`TestEnv`] whose store file is sops `format` (`yaml`, `json`,
    /// `dotenv` or `ini`).
    pub fn with_format(format: &'static str) -> Self {
        let sops = tool("SECRIT_TEST_SOPS", "sops");
        let age_keygen = tool("SECRIT_TEST_AGE_KEYGEN", "age-keygen");
        let ssh_keygen = tool("SECRIT_TEST_SSH_KEYGEN", "ssh-keygen");
        let dirs = Dirs::new(&[&sops, &age_keygen]);
        let r = dirs.root.path();
        let store_root = r.join("store");
        let store_dir = store_root.join("secrets");
        std::fs::create_dir_all(&store_dir).unwrap();
        let key_file = r.join("keys").join("key1.txt");
        let second_key_file = r.join("keys").join("key2.txt");
        std::fs::create_dir_all(key_file.parent().unwrap()).unwrap();
        let recipients = [&key_file, &second_key_file]
            .iter()
            .map(|k| keygen(&age_keygen, k))
            .collect::<Vec<_>>();
        let sops_config = store_root.join(".sops.yaml");
        write_sops_config(&sops_config, &recipients);
        let env = Self {
            store_file: store_dir.join(format!("main.{}", format_ext(format))),
            format,
            dirs,
            store_dir,
            sops_config,
            key_file,
            second_key_file,
            recipients,
            sops,
            age_keygen,
            ssh_keygen,
        };
        env.ssh_key(
            &env.home.join(".ssh").join("id_ed25519"),
            Some("decoy-pass"),
        );
        env.create_store(&env.store_file);
        env.write_config("");
        env
    }

    /// Make an ed25519 SSH key at `path` and return its public key line.
    pub fn ssh_key(&self, path: &Path, passphrase: Option<&str>) -> String {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("pub"));
        let st = Command::new(&self.ssh_keygen)
            .env_clear()
            .args([
                "-q",
                "-t",
                "ed25519",
                "-C",
                "decoy",
                "-N",
                passphrase.unwrap_or(""),
            ])
            .arg("-f")
            .arg(path)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(st.success(), "ssh-keygen failed");
        std::fs::read_to_string(path.with_extension("pub"))
            .unwrap()
            .trim()
            .to_owned()
    }

    /// The body of `[stores.main]` for the sops store, with no extra keys.
    pub fn sops_section(&self) -> String {
        format!(
            "backend = \"sops\"\nfile = \"{}\"\nage_key_file = \"{}\"\n",
            self.store_file.display(),
            self.key_file.display(),
        )
    }

    /// Write the config. `extra` is appended inside `[stores.main]`.
    pub fn write_config(&self, extra: &str) {
        self.write_config_with(&self.sops, extra);
    }

    pub fn write_config_with(&self, sops: &Path, extra: &str) {
        self.write_config_full(sops, extra, 120);
    }

    pub fn write_config_full(&self, sops: &Path, extra: &str, lock_timeout_secs: u64) {
        self.write_store_config(
            &format!("{}{extra}", self.sops_section()),
            &format!("sops = \"{}\"", sops.display()),
            lock_timeout_secs,
        );
    }

    /// An empty sops file encrypted to both recipients, made by the real sops.
    pub fn create_store(&self, path: &Path) {
        self.create_store_with(path, &[], b"{}\n");
    }

    /// A sops file in the store's format with the JSON `content`, made by
    /// the real sops. `extra` is passed to `sops encrypt` (for example
    /// `--age <recipient>`).
    pub fn create_store_with(&self, path: &Path, extra: &[&str], content: &[u8]) {
        let mut child = self
            .sops_cmd()
            .arg("encrypt")
            .args(extra)
            .args(["--input-type", "json", "--output-type", self.format])
            .arg("--filename-override")
            .arg(path)
            .arg("/dev/stdin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(content).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "sops encrypt failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::write(path, &out.stdout).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// sops in the test process, with a cleared environment and the temp key.
    pub fn sops_cmd(&self) -> Command {
        let mut c = Command::new(&self.sops);
        c.env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env("SOPS_DISABLE_VERSION_CHECK", "1")
            .env("SOPS_AGE_KEY_FILE", &self.key_file)
            .arg("--config")
            .arg(&self.sops_config);
        c
    }

    /// Decrypt the whole store in the test process, with the store's own
    /// format as the input type. Never printed.
    pub fn decrypt(&self) -> serde_json::Map<String, Value> {
        let out = self
            .sops_cmd()
            .args([
                "decrypt",
                "--input-type",
                self.format,
                "--output-type",
                "json",
            ])
            .arg(&self.store_file)
            .output()
            .unwrap();
        assert!(out.status.success(), "test decrypt failed");
        match serde_json::from_slice(&out.stdout).unwrap() {
            Value::Object(m) => m,
            _ => panic!("decrypt output is not an object"),
        }
    }

    /// The decrypted value at the name `name`, where each `/` goes one
    /// map down; `None` when the store has no such key path.
    pub fn decrypt_at(&self, name: &str) -> Option<Value> {
        let mut v = Value::Object(self.decrypt());
        for key in name.split('/') {
            v = v.as_object_mut()?.remove(key)?;
        }
        Some(v)
    }

    /// The names of the decrypted store, sorted: one for each value that
    /// is not a map, with `/` between the keys of its path, and one for
    /// each empty map. sops shows a `DEFAULT` section for every INI file;
    /// an empty one is not listed.
    pub fn decrypt_names(&self) -> Vec<String> {
        fn walk(prefix: &str, map: &serde_json::Map<String, Value>, out: &mut Vec<String>) {
            for (k, v) in map {
                let name = format!("{prefix}{k}");
                match v {
                    Value::Object(m) if !m.is_empty() => walk(&format!("{name}/"), m, out),
                    _ => out.push(name),
                }
            }
        }
        let mut all = self.decrypt();
        if all
            .get("DEFAULT")
            .and_then(Value::as_object)
            .is_some_and(serde_json::Map::is_empty)
        {
            all.remove("DEFAULT");
        }
        let mut names = Vec::new();
        walk("", &all, &mut names);
        names.sort();
        names
    }

    /// Assert that `name` decrypts to the string `want`, without printing it.
    pub fn assert_value(&self, name: &str, want: &str) {
        let all = self.decrypt();
        match all.get(name) {
            Some(Value::String(s)) => {
                assert!(s == want, "stored value of {name} differs from the input");
            }
            Some(_) => panic!("{name} is not stored as a string"),
            None => panic!("{name} is missing"),
        }
    }

    pub fn store_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.store_file).unwrap()
    }

    /// Leftover temp copies in the store directory.
    pub fn temp_files(&self) -> Vec<PathBuf> {
        std::fs::read_dir(&self.store_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .contains(".secrit-")
                    && !p.to_string_lossy().contains("secrit-bak")
            })
            .collect()
    }

    /// A fake sops: answers `--version` as sops 3.13.3, else runs `body`.
    pub fn fake_sops(&self, name: &str, body: &str) -> PathBuf {
        self.script(
            name,
            &format!(
                "for a in \"$@\"; do [ \"$a\" = --version ] && {{ echo 'sops 3.13.3'; exit 0; }}; done\n{body}"
            ),
        )
    }

    /// The `recipient:` values in the store file's sops block.
    pub fn file_recipients(&self) -> Vec<String> {
        let text = String::from_utf8(self.store_bytes()).unwrap();
        let mut r: Vec<String> = text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("recipient: "))
            .map(str::to_owned)
            .collect();
        r.sort();
        r
    }
}

/// `cmd` in a new session with no controlling terminal, so a no-tty case is
/// tested even when the test runner itself runs inside a terminal.
///
/// On Linux this uses util-linux `setsid -w`. On macOS (which lacks a
/// `setsid` command), it falls back to `setsid` if installed on `PATH`, or
/// `python3` with `subprocess.run(..., start_new_session=True)` so no-tty
/// tests run on macOS too without needing `unsafe` `pre_exec`.
pub fn no_tty(cmd: &Command) -> Command {
    #[cfg(target_os = "macos")]
    let mut c = if let Ok(setsid) = which::which("setsid") {
        let mut c = Command::new(setsid);
        c.arg("-w").arg(cmd.get_program()).args(cmd.get_args());
        c
    } else {
        let py = which::which("python3").unwrap_or_else(|_| PathBuf::from("/usr/bin/python3"));
        let mut c = Command::new(py);
        c.args([
            "-c",
            "import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], start_new_session=True).returncode)",
        ])
        .arg(cmd.get_program())
        .args(cmd.get_args());
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut c = {
        let mut c = Command::new(bin("setsid"));
        c.arg("-w").arg(cmd.get_program()).args(cmd.get_args());
        c
    };
    c.env_clear();
    for (k, v) in cmd.get_envs() {
        if let Some(v) = v {
            c.env(k, v);
        }
    }
    if let Some(d) = cmd.get_current_dir() {
        c.current_dir(d);
    }
    c.stdin(Stdio::null());
    c
}

pub fn run_cmd<I, S>(mut c: Command, args: I, stdin: Option<&[u8]>) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        c.stdin(Stdio::piped());
    }
    let mut child = c.spawn().expect("spawn secrit");
    if let Some(data) = stdin {
        // secrit may refuse and exit before it reads stdin.
        match child.stdin.take().unwrap().write_all(data) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
            r => r.unwrap(),
        }
    }
    child.wait_with_output().unwrap()
}

fn keygen(age_keygen: &Path, out: &Path) -> String {
    let st = Command::new(age_keygen)
        .env_clear()
        .arg("-o")
        .arg(out)
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "age-keygen failed");
    let pubkey = Command::new(age_keygen)
        .env_clear()
        .arg("-y")
        .arg(out)
        .output()
        .unwrap();
    assert!(pubkey.status.success());
    String::from_utf8(pubkey.stdout).unwrap().trim().to_owned()
}

/// The file name extension that sops reads as the sops `format`.
pub fn format_ext(format: &str) -> &str {
    match format {
        "dotenv" => "env",
        other => other,
    }
}

pub fn write_sops_config(path: &Path, recipients: &[String]) {
    let text = format!(
        "creation_rules:\n  - path_regex: secrets/.*\\.(yaml|json|env|ini)$\n    age: {}\n",
        recipients.join(",")
    );
    std::fs::write(path, text).unwrap();
}

/// Run a `script` command with `input` written to its stdin. On macOS BSD
/// `script(1)`, closing stdin immediately after writing injects `^D` (EOF)
/// into the PTY master ahead of the typed bytes; when `input` is non-empty,
/// hold stdin open until the child exits so the child reads `input` cleanly.
fn run_script_input(mut s: Command, input: &[u8]) -> Output {
    if !cfg!(target_os = "macos") || input.is_empty() {
        return run_cmd(s, std::iter::empty::<&str>(), Some(input));
    }
    s.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = s.spawn().expect("spawn script");
    let mut stdin = child.stdin.take().unwrap();
    let _ = stdin.write_all(input);
    let _ = stdin.flush();
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let out = std::thread::spawn(move || {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut out_pipe, &mut b).unwrap();
        b
    });
    let err = std::thread::spawn(move || {
        let mut b = Vec::new();
        std::io::Read::read_to_end(&mut err_pipe, &mut b).unwrap();
        b
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    drop(stdin);
    Output {
        status,
        stdout: out.join().unwrap(),
        stderr: err.join().unwrap(),
    }
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

pub fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

/// Assert that `needle` is in neither stdout nor stderr.
pub fn assert_absent(out: &Output, needle: &str) {
    let n = needle.as_bytes();
    let has = |hay: &[u8]| hay.windows(n.len()).any(|w| w == n);
    assert!(!has(&out.stdout), "a secret reached stdout");
    assert!(!has(&out.stderr), "a secret reached stderr");
}
