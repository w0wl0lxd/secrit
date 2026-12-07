//! The macOS Keychain fixture (v0.2 plan S18, V23). Each fixture creates an
//! isolated temporary `.keychain-db` in a temp directory, sets no auto-lock,
//! unlocks it with a fixed test password, and configures partition-list
//! access (`apple-tool:,apple:,codesign:`) so neither `secrit` nor the test
//! process hangs on a GUI dialog. Account names are queried directly through
//! `security-framework` (attributes only), while values are read back via
//! `secrit get --stdout` (never `security find-generic-password -w` and never
//! printed) so macOS Keychain ACLs match the creating binary. `Drop` deletes
//! the temporary keychain before the temp directory goes.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
use security_framework::os::macos::keychain::SecKeychain;

use super::env::Dirs;
use super::fixture::{Caps, Fixture};

/// The password protecting only the temporary test keychain.
const KEYCHAIN_PASSWORD: &str = "secrit-test-kc";
/// The service name used by the default `main` store.
pub const DEFAULT_SERVICE: &str = "secrit.main";

/// Security.framework `errSecItemNotFound`.
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// An isolated temporary macOS Keychain file for one test.
pub struct KeychainFixture {
    dirs: Dirs,
    pub keychain_path: PathBuf,
    pub service: String,
}

impl KeychainFixture {
    /// Run `/usr/bin/security` with a minimal environment and assert success.
    fn run_security(args: &[&str], keychain: &Path) {
        let out = Command::new("/usr/bin/security")
            .args(args)
            .arg(keychain)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("run /usr/bin/security");
        assert!(
            out.status.success(),
            "security {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Create and unlock a fresh temporary keychain at `path` using the V23
    /// recipe (`create-keychain`, `set-keychain-settings`, `unlock-keychain`,
    /// `set-key-partition-list`).
    fn create_temp_keychain(path: &Path) {
        Self::run_security(&["create-keychain", "-p", KEYCHAIN_PASSWORD], path);
        // No auto-lock timeout or lock-on-sleep for the temp keychain.
        Self::run_security(&["set-keychain-settings"], path);
        Self::run_security(&["unlock-keychain", "-p", KEYCHAIN_PASSWORD], path);
        // V23: allow non-interactive access for Apple tools and unsigned
        // binaries on the temp keychain so reads do not open a GUI dialog.
        // `set-key-partition-list` may exit non-zero on an empty keychain
        // with no keys yet; ignore failure here and also allow direct reads
        // via `security-framework` in the same process.
        let _ = Command::new("/usr/bin/security")
            .args([
                "set-key-partition-list",
                "-S",
                "apple-tool:,apple:,codesign:",
                "-s",
                "-k",
                KEYCHAIN_PASSWORD,
            ])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// Run `secrit get NAME --stdout` through a PTY (`script`) on the fixture,
    /// reading values through the creating binary so macOS Keychain ACLs do
    /// not open a cross-process dialog against the test binary.
    fn get_via_secrit(&self, name: &str) -> Option<Vec<u8>> {
        let (out, got) = super::conformance::get_to_file(self, false, name);
        if out.status.success() {
            return Some(got);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if err.contains("does not exist") || stdout.contains("does not exist") {
            return None;
        }
        panic!(
            "read_back via secrit get failed ({}): stdout={stdout} stderr={err}",
            out.status
        );
    }

    /// Open this fixture's temp keychain directly via `security-framework`.
    fn open(&self) -> SecKeychain {
        SecKeychain::open(&self.keychain_path).expect("open temp keychain")
    }

    /// Unlock the temp keychain again after [`Fixture::lock_values`].
    pub fn unlock(&self) {
        Self::run_security(
            &["unlock-keychain", "-p", KEYCHAIN_PASSWORD],
            &self.keychain_path,
        );
    }

    /// List account names for an explicit `service`.
    pub fn names_for_service(&self, service: &str) -> Vec<String> {
        let kc = self.open();
        let mut opts = ItemSearchOptions::new();
        opts.keychains(std::slice::from_ref(&kc))
            .class(ItemClass::generic_password())
            .service(service)
            .load_attributes(true)
            .limit(Limit::All);
        let results = match opts.search() {
            Ok(r) => r,
            Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => return Vec::new(),
            Err(e) => panic!("search failed: {e} (code {})", e.code()),
        };
        let mut names: Vec<String> = results
            .into_iter()
            .filter_map(|r| r.simplify_dict()?.remove("acct"))
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

impl Fixture for KeychainFixture {
    const CAPS: Caps = Caps {
        names_without_decrypt: true,
        backups: false,
        child_tool: false,
    };
    const REDACTION_NOTE: &'static str = "";

    fn new() -> Self {
        let dirs = Dirs::new(&[]);
        let keychain_path = dirs.root.path().join("secrit-test.keychain-db");
        Self::create_temp_keychain(&keychain_path);
        let f = Self {
            dirs,
            keychain_path,
            service: DEFAULT_SERVICE.to_owned(),
        };
        let section = f.config_section();
        f.dirs.write_store_config(&section, "", 60);
        f
    }

    fn dirs(&self) -> &Dirs {
        &self.dirs
    }

    fn config_section(&self) -> String {
        format!(
            "backend = \"keychain\"\nkeychain = \"{}\"\n",
            self.keychain_path.display()
        )
    }

    fn read_back(&self, name: &str) -> Option<Vec<u8>> {
        self.get_via_secrit(name)
    }

    fn names(&self) -> Vec<String> {
        self.names_for_service(&self.service)
    }

    /// Lock the temp keychain: attribute-only search (`ls`) keeps working,
    /// while `get` fails with `Locked` because user interaction is disabled.
    fn lock_values(&self) {
        Self::run_security(&["lock-keychain"], &self.keychain_path);
    }

    fn log_tool_argv(&self, _: &Path) {
        unreachable!("the macOS Keychain backend runs no child tool");
    }

    fn fail_tool_echoing_stdin(&self) {
        unreachable!("the macOS Keychain backend runs no child tool");
    }
}

impl Drop for KeychainFixture {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/security")
            .arg("delete-keychain")
            .arg(&self.keychain_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}
