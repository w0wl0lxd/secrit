//! The macOS Keychain backend (v0.2 plan 6.5, slice S18).
//!
//! Each secrit name is one generic password item (`kSecClassGenericPassword`)
//! with service `secrit.<store>` (or the configured `service`) and account
//! `NAME`. A configured `keychain` path opens that keychain file instead of
//! the user's default login keychain (used for temp keychains in tests and
//! secondary keychains).
//!
//! - **No `security` CLI.** secrit uses `security-framework` 3.7.0 directly
//!   and never invokes `security add-generic-password -w` (which would place
//!   the value on argv). The crate holds the `unsafe` FFI; secrit keeps
//!   `unsafe_code = "forbid"`.
//! - **`CreateOnly` atomicity.** `CreateOnly` uses `SecKeychain::add_generic_password`
//!   (`SecKeychainAddGenericPassword`), which returns `errSecDuplicateItem`
//!   atomically when the `(service, account)` item already exists.
//! - **Deadline and signals.** Every Keychain call runs in a spawned thread
//!   and sends its result on a channel while the main thread polls in 100 ms
//!   steps inside a [`Critical`] section, with a 60 s deadline (v0.2 plan
//!   S18: a Keychain dialog can otherwise hang a caller). A signal exits 130;
//!   the abandoned worker ends with the process.
//! - **Memory.** `SecKeychain::find_generic_password` hands back a buffer
//!   managed by `Security.framework` (and `SecItemCopyMatching` uses
//!   `CFData`) that secrit cannot wipe; secrit copies it into a
//!   [`SecretValue`] at once and wipes its own copies (T56).
//! - **ACL.** On macOS, a Keychain item trusts the creating binary. A rebuilt
//!   binary or a new Nix store path loses that identity, and the next read
//!   opens a dialog (T38). Other programs need the owner's approval to read,
//!   while secrit itself is trusted once its own agent and terminal checks
//!   pass (T29).
//! - **No backup.** The Keychain replaces and deletes items in place, so
//!   `store --replace` and `rm` say so and ask first (T55, Q37).

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use security_framework::base::Error as SecError;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::os::macos::keychain::SecKeychain;
use zeroize::Zeroizing;

use super::{
    Backend, BackendError, Capabilities, DoctorCtx, Location, PutMode, ValueKind, WireSource,
    WriteReport,
};
use crate::config::{BackendKind, Env, KeychainStore};
use crate::display::{escape, escape_path};
use crate::lock;
use crate::name::Name;
use crate::paths;
use crate::report::{Report, Status};
use crate::secret::{MAX_VALUE_BYTES, SecretValue};
use crate::signals::{self, Critical};
use crate::testhook;

/// The daemon name in messages.
pub const DAEMON: &str = "Keychain";

/// The `doctor` row that explains the Keychain ACL boundary (v0.2 plan 5.2,
/// 6.5, T29).
pub const DOCTOR_ACL_DETAIL: &str =
    "other programs need your approval to read; secrit itself is trusted";

/// Security.framework `OSStatus` codes we map explicitly.
const ERR_SEC_USER_CANCELED: i32 = -128;
const ERR_SEC_AUTH_FAILED: i32 = -25293;
const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
const ERR_SEC_INVALID_KEYCHAIN: i32 = -25295;
const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
const ERR_SEC_NO_DEFAULT_KEYCHAIN: i32 = -25307;
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

/// How long secrit waits for one Keychain call (v0.2 plan S18).
const DEADLINE: Duration = Duration::from_secs(60);
/// How often the wait checks for a signal.
const STEP: Duration = Duration::from_millis(100);

/// Disable Security.framework GUI prompts once for the lifetime of this
/// CLI process. `SecKeychainSetUserInteractionAllowed` is process-global, so
/// leaking the guard via `std::mem::forget` keeps interaction disabled even
/// when worker threads overlap or time out.
fn ensure_no_user_interaction(step: &Step) -> Result<(), BackendError> {
    static DISABLED: OnceLock<Result<(), i32>> = OnceLock::new();
    match DISABLED.get_or_init(|| match SecKeychain::disable_user_interaction() {
        Ok(lock) => {
            std::mem::forget(lock);
            Ok(())
        }
        Err(e) => Err(e.code()),
    }) {
        Ok(()) => Ok(()),
        Err(code) => Err(step.err(SecError::from_code(*code))),
    }
}

#[derive(Debug)]
pub struct KeychainBackend {
    service: String,
    keychain: Option<PathBuf>,
    location: Location,
    runtime_dir: lock::RuntimeDir,
    lock_timeout: Duration,
}

impl KeychainBackend {
    pub fn new(config: &KeychainStore, lock_timeout: Duration, env: &Env) -> Self {
        Self {
            service: config.service.clone(),
            keychain: config.keychain.clone(),
            location: Location::keychain(&config.service, config.keychain.clone()),
            runtime_dir: paths::runtime_dir(env),
            lock_timeout,
        }
    }

    /// Check that the keychain opens and can be searched without decrypting
    /// values; `init --backend keychain` runs this before writing the config.
    pub fn check(&self) -> Result<usize, BackendError> {
        let service = self.service.clone();
        self.call("check", move |kc, step| {
            list_accounts(kc, &service, step).map(|n| n.len())
        })
    }

    fn call<T, F>(&self, step: &'static str, f: F) -> Result<T, BackendError>
    where
        T: Send + 'static,
        F: FnOnce(&SecKeychain, &Step) -> Result<T, BackendError> + Send + 'static,
    {
        let step_name = step;
        let started = Instant::now();
        tracing::debug!(
            daemon = DAEMON,
            step = step_name,
            location = %self.location,
            "starting keychain operation"
        );
        let step = Step::new(step, self.location.clone());
        let path = self.keychain.clone();
        let (tx, rx) = mpsc::channel();
        let worker_step = step.clone();
        std::thread::Builder::new()
            .name("secrit-keychain".into())
            .spawn(move || {
                let step = worker_step;
                let result = ensure_no_user_interaction(&step)
                    .and_then(|()| open_keychain(path.as_deref(), &step))
                    .and_then(|kc| f(&kc, &step));
                let _ = tx.send(result);
            })
            .map_err(|e| step.failed(format!("could not start the Keychain thread: {e}")))?;
        let res = wait(&rx, &step, DEADLINE);
        tracing::debug!(
            daemon = DAEMON,
            step = step_name,
            location = %self.location,
            ok = res.is_ok(),
            elapsed_ms = started.elapsed().as_millis(),
            "keychain operation finished"
        );
        res
    }

    /// Take the secrit lock of this store (v0.2 plan 5.3). Serialises secrit
    /// writers only; other programs can still change items.
    fn lock(&self) -> Result<lock::StoreLock, BackendError> {
        let dir = self.runtime_dir.as_path()?;
        Ok(lock::acquire_in(
            &self.runtime_dir,
            &self.lock_path(dir),
            self.lock_timeout,
        )?)
    }

    fn lock_path(&self, runtime_dir: &Path) -> PathBuf {
        let kind = BackendKind::Keychain.name();
        match &self.keychain {
            None => {
                lock::keyed_lock_path(runtime_dir, kind, &[b"default", self.service.as_bytes()])
            }
            Some(path) => {
                let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                lock::keyed_lock_path(
                    runtime_dir,
                    kind,
                    &[
                        b"path",
                        resolved.as_os_str().as_bytes(),
                        self.service.as_bytes(),
                    ],
                )
            }
        }
    }

    fn missing(&self, name: &Name) -> BackendError {
        BackendError::Missing {
            name: name.clone(),
            location: self.location.clone(),
        }
    }

    fn exists_error(&self, name: &Name) -> BackendError {
        BackendError::Exists {
            name: name.clone(),
            location: self.location.clone(),
        }
    }
}

/// The step of a Keychain call, for its errors and cancellation.
#[derive(Debug, Clone)]
struct Step {
    name: &'static str,
    location: Location,
    cancelled: Arc<AtomicBool>,
}

impl Step {
    fn new(name: &'static str, location: Location) -> Self {
        Self {
            name,
            location,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    fn before_change(&self) -> Result<(), BackendError> {
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(BackendError::DaemonInterrupted {
                daemon: DAEMON,
                step: self.name,
            });
        }
        Ok(())
    }

    fn failed(&self, what: String) -> BackendError {
        BackendError::Daemon {
            daemon: DAEMON,
            step: self.name,
            what,
        }
    }

    fn err(&self, e: SecError) -> BackendError {
        match e.code() {
            ERR_SEC_INTERACTION_NOT_ALLOWED | ERR_SEC_AUTH_FAILED | ERR_SEC_USER_CANCELED => {
                BackendError::Locked(self.location.clone())
            }
            ERR_SEC_NO_SUCH_KEYCHAIN => self.failed("the keychain file does not exist".into()),
            ERR_SEC_INVALID_KEYCHAIN => self.failed("the file is not a valid keychain".into()),
            ERR_SEC_NO_DEFAULT_KEYCHAIN => self.failed("no default keychain is set".into()),
            code => {
                let msg = e
                    .message()
                    .map_or_else(|| format!("OSStatus {code}"), |m| escape(&m).into_owned());
                self.failed(format!("{msg} (OSStatus {code})"))
            }
        }
    }
}

/// Wait for the worker's result, at most `deadline`. A signal ends the wait
/// with exit 130 (R13).
fn wait<T>(
    rx: &Receiver<Result<T, BackendError>>,
    step: &Step,
    deadline: Duration,
) -> Result<T, BackendError> {
    let _critical = Critical::enter();
    testhook::hook("in-wait");
    let end = Instant::now() + deadline;
    loop {
        match rx.recv_timeout(STEP) {
            Ok(result) => {
                if signals::pending() {
                    return Err(BackendError::DaemonInterrupted {
                        daemon: DAEMON,
                        step: step.name,
                    });
                }
                return result;
            }
            Err(RecvTimeoutError::Timeout) => {
                if signals::pending() {
                    step.cancelled.store(true, Ordering::SeqCst);
                    return Err(BackendError::DaemonInterrupted {
                        daemon: DAEMON,
                        step: step.name,
                    });
                }
                if Instant::now() >= end {
                    step.cancelled.store(true, Ordering::SeqCst);
                    return Err(step.failed(format!(
                        "no answer within {} s; Keychain may be waiting for a dialog or unlock prompt",
                        deadline.as_secs()
                    )));
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(step.failed("the Keychain thread ended with no result".into()));
            }
        }
    }
}

/// Open the configured keychain file (failing when it does not exist on disk:
/// `SecKeychainOpen` succeeds lazily for missing paths), or the user's
/// default login keychain.
fn open_keychain(path: Option<&Path>, step: &Step) -> Result<SecKeychain, BackendError> {
    match path {
        Some(p) => {
            if !p.exists() {
                return Err(step.failed(format!("keychain file {} does not exist", escape_path(p))));
            }
            SecKeychain::open(p).map_err(|e| step.err(e))
        }
        None => SecKeychain::default().map_err(|e| step.err(e)),
    }
}

/// Search item attributes only (`load_attributes(true)`, no `load_data`),
/// returning the sorted unique account names for `service`. Does not decrypt
/// item data and works even while the keychain is locked.
fn list_accounts(
    kc: &SecKeychain,
    service: &str,
    step: &Step,
) -> Result<Vec<String>, BackendError> {
    let mut opts = ItemSearchOptions::new();
    opts.keychains(std::slice::from_ref(kc))
        .class(ItemClass::generic_password())
        .service(service)
        .load_attributes(true)
        .limit(Limit::All);
    let results = match opts.search() {
        Ok(items) => items,
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => return Ok(Vec::new()),
        Err(e) => return Err(step.err(e)),
    };
    let mut names = Vec::with_capacity(results.len());
    for item in results {
        if let Some(mut dict) = item.simplify_dict()
            && let Some(acct) = dict.remove("acct")
        {
            names.push(acct);
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// Check whether an item `(service, account)` exists using attributes only
/// (no data load, no decryption).
fn item_exists(
    kc: &SecKeychain,
    service: &str,
    account: &str,
    step: &Step,
) -> Result<bool, BackendError> {
    let mut opts = ItemSearchOptions::new();
    opts.keychains(std::slice::from_ref(kc))
        .class(ItemClass::generic_password())
        .service(service)
        .account(account)
        .load_attributes(true)
        .limit(Limit::Max(1));
    match opts.search() {
        Ok(items) => Ok(!items.is_empty()),
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
        Err(e) => Err(step.err(e)),
    }
}

/// Read the value of `(service, account)` from `kc`. User interaction is
/// already disabled for the process by [`ensure_no_user_interaction`], so a
/// locked keychain fails cleanly with `errSecInteractionNotAllowed`.
fn read_value(
    kc: &SecKeychain,
    service: &str,
    name: &Name,
    location: &Location,
    step: &Step,
) -> Result<SecretValue, BackendError> {
    match kc.find_generic_password(service, name.as_str()) {
        Ok((password, _item)) => {
            let bytes = password.as_ref();
            if bytes.len() > MAX_VALUE_BYTES {
                return Err(step.failed(format!(
                    "'{name}' holds more than {MAX_VALUE_BYTES} bytes; secrit handles values up to 64 KiB"
                )));
            }
            // Copy into secrit's zeroized SecretValue immediately; drop
            // `password` right after so Security.framework frees its buffer.
            let secret = SecretValue::new(bytes.to_vec());
            drop(password);
            Ok(secret)
        }
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Err(BackendError::Missing {
            name: name.clone(),
            location: location.clone(),
        }),
        Err(e) => Err(step.err(e)),
    }
}

/// Update an existing `(service, account)` item in `kc` without decrypting its
/// current password (unlike `SecKeychain::set_generic_password`, which calls
/// `find_generic_password` first and swallows errors into `errSecDuplicateItem`).
/// If another process deleted the item between `add` and `search`, retry
/// `add_generic_password` once.
fn replace_existing_password(
    kc: &SecKeychain,
    service: &str,
    account: &str,
    secret: &[u8],
    step: &Step,
) -> Result<(), BackendError> {
    let mut opts = ItemSearchOptions::new();
    opts.keychains(std::slice::from_ref(kc))
        .class(ItemClass::generic_password())
        .service(service)
        .account(account)
        .load_refs(true)
        .limit(Limit::Max(1));
    let results = match opts.search() {
        Ok(items) => items,
        Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => {
            return kc
                .add_generic_password(service, account, secret)
                .map_err(|err| step.err(err));
        }
        Err(e) => return Err(step.err(e)),
    };
    let Some(SearchResult::Ref(Reference::KeychainItem(mut item))) = results.into_iter().next()
    else {
        return kc
            .add_generic_password(service, account, secret)
            .map_err(|err| step.err(err));
    };
    item.set_password(secret).map_err(|e| step.err(e))
}

impl Backend for KeychainBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Keychain
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            nested_names: true,
            backups: false,
            binary_values: false,
            gated: false,
        }
    }

    fn location(&self) -> &Location {
        &self.location
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        let service = self.service.clone();
        self.call("list", move |kc, step| list_accounts(kc, &service, step))
    }

    fn exists(&self, name: &Name) -> Result<bool, BackendError> {
        let service = self.service.clone();
        let account = name.as_str().to_owned();
        self.call("search", move |kc, step| {
            item_exists(kc, &service, &account, step)
        })
    }

    fn check_put(&self, name: &Name, mode: PutMode, kind: ValueKind) -> Result<(), BackendError> {
        self.capabilities().check_value_kind(kind, &self.location)?;
        let service = self.service.clone();
        let account = name.as_str().to_owned();
        let found = self.call("search", move |kc, step| {
            item_exists(kc, &service, &account, step)
        })?;
        if mode == PutMode::CreateOnly && found {
            return Err(self.exists_error(name));
        }
        Ok(())
    }

    fn check_remove(&self, name: &Name) -> Result<(), BackendError> {
        if !self.exists(name)? {
            return Err(self.missing(name));
        }
        Ok(())
    }

    fn get_many(&self, names: &[Name]) -> Result<Vec<(Name, SecretValue)>, BackendError> {
        let service = self.service.clone();
        let location = self.location.clone();
        let names = names.to_vec();
        self.call("read", move |kc, step| {
            names
                .into_iter()
                .map(|n| {
                    let v = read_value(kc, &service, &n, &location, step)?;
                    Ok((n, v))
                })
                .collect()
        })
    }

    fn put(
        &self,
        name: &Name,
        value: &SecretValue,
        mode: PutMode,
    ) -> Result<WriteReport, BackendError> {
        let lock = self.lock()?;
        testhook::hook("after-lock");
        let service = self.service.clone();
        let account = name.as_str().to_owned();
        let secret = Zeroizing::new(value.expose().to_vec());
        let outcome = self.call("write", move |kc, step| {
            let _lock = lock;
            step.before_change()?;
            match mode {
                PutMode::CreateOnly => match kc.add_generic_password(&service, &account, &secret) {
                    Ok(()) => Ok(Put::Done),
                    Err(e) if e.code() == ERR_SEC_DUPLICATE_ITEM => Ok(Put::Exists),
                    Err(e) => Err(step.err(e)),
                },
                PutMode::Replace => {
                    // Try atomic add first; on duplicate, look up the item
                    // reference without loading its secret and update it in place.
                    match kc.add_generic_password(&service, &account, &secret) {
                        Ok(()) => Ok(Put::Done),
                        Err(e) if e.code() == ERR_SEC_DUPLICATE_ITEM => {
                            replace_existing_password(kc, &service, &account, &secret, step)?;
                            Ok(Put::Done)
                        }
                        Err(e) => Err(step.err(e)),
                    }
                }
            }
        })?;
        match outcome {
            Put::Done => Ok(WriteReport::default()),
            Put::Exists => Err(self.exists_error(name)),
        }
    }

    fn remove(&self, name: &Name) -> Result<WriteReport, BackendError> {
        let lock = self.lock()?;
        testhook::hook("after-lock");
        let service = self.service.clone();
        let account = name.as_str().to_owned();
        let removed = self.call("delete", move |kc, step| {
            let _lock = lock;
            step.before_change()?;
            let mut opts = ItemSearchOptions::new();
            opts.keychains(std::slice::from_ref(kc))
                .class(ItemClass::generic_password())
                .service(&service)
                .account(&account);
            match opts.delete() {
                Ok(()) => Ok(true),
                Err(e) if e.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(false),
                Err(e) => Err(step.err(e)),
            }
        })?;
        if !removed {
            return Err(self.missing(name));
        }
        Ok(WriteReport::default())
    }

    fn doctor(&self, report: &mut Report, ctx: &DoctorCtx<'_>) {
        doctor_rows(report, self, ctx.store);
    }

    fn wire_source(&self, _name: &Name) -> Option<WireSource> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Put {
    Done,
    Exists,
}

fn doctor_rows(r: &mut Report, b: &KeychainBackend, store: &str) {
    let row = |what: &str| format!("store {store}: {what}");
    match b.check() {
        Ok(n) => {
            r.add(row("keychain"), Status::Ok, b.location.to_string());
            r.add(row("items"), Status::Ok, format!("{n} secrit item(s)"));
        }
        Err(e) => {
            r.add(row("keychain"), Status::Fail, e.to_string());
        }
    }
    // T38: warn when the current executable is not stably code-signed, because
    // a rebuilt binary or new Nix store path loses its Keychain ACL identity.
    match binary_signing_status() {
        SigningStatus::Signed(id) => {
            r.add(row("signing"), Status::Ok, format!("code-signed ({id})"));
        }
        SigningStatus::AdHocOrUnsigned(detail) => {
            r.add(
                row("signing"),
                Status::Warn,
                format!(
                    "{detail}; a rebuilt binary or new Nix store path loses its Keychain ACL identity and the next read opens a dialog"
                ),
            );
        }
        SigningStatus::Unknown(why) => {
            r.add(row("signing"), Status::Info, why);
        }
    }
    // T29: explain what the Keychain ACL stops and does not stop.
    r.add(row("readers"), Status::Info, DOCTOR_ACL_DETAIL);
}

#[derive(Debug)]
enum SigningStatus {
    Signed(String),
    AdHocOrUnsigned(String),
    Unknown(String),
}

/// Inspect the current executable's code signature via `/usr/bin/codesign -dv`
/// (read-only) to warn on ad-hoc or unsigned binaries (T38).
fn binary_signing_status() -> SigningStatus {
    let Ok(exe) = std::env::current_exe() else {
        return SigningStatus::Unknown("could not locate the secrit binary".into());
    };
    let codesign = Path::new("/usr/bin/codesign");
    if !codesign.is_file() {
        return SigningStatus::Unknown("codesign not available".into());
    }
    let Ok(out) = Command::new(codesign)
        .env_clear()
        .args(["-dv"])
        .arg(&exe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
    else {
        return SigningStatus::Unknown("could not run codesign".into());
    };
    let text = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return SigningStatus::AdHocOrUnsigned("binary is not code-signed".into());
    }
    if text.contains("Signature=adhoc") {
        return SigningStatus::AdHocOrUnsigned("binary is ad-hoc signed".into());
    }
    let id = text
        .lines()
        .find_map(|l| l.strip_prefix("Identifier="))
        .unwrap_or("signed");
    SigningStatus::Signed(escape(id).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_acl_row_matches_plan_text() {
        assert_eq!(
            DOCTOR_ACL_DETAIL,
            "other programs need your approval to read; secrit itself is trusted"
        );
    }

    #[test]
    fn err_codes_map_to_expected_errors() {
        let step = Step::new("read", Location::keychain("secrit.mac", None));
        assert!(matches!(
            step.err(SecError::from_code(ERR_SEC_INTERACTION_NOT_ALLOWED)),
            BackendError::Locked(_)
        ));
        assert!(matches!(
            step.err(SecError::from_code(ERR_SEC_AUTH_FAILED)),
            BackendError::Locked(_)
        ));
        assert!(matches!(
            step.err(SecError::from_code(ERR_SEC_USER_CANCELED)),
            BackendError::Locked(_)
        ));
        assert!(matches!(
            step.err(SecError::from_code(ERR_SEC_NO_SUCH_KEYCHAIN)),
            BackendError::Daemon { daemon: DAEMON, .. }
        ));
    }

    #[test]
    fn lock_path_distinguishes_service_and_keychain() {
        let env = |_: &str| None;
        let a = KeychainBackend::new(
            &KeychainStore {
                service: "secrit.a".into(),
                keychain: None,
            },
            Duration::from_secs(5),
            &env,
        );
        let b = KeychainBackend::new(
            &KeychainStore {
                service: "secrit.b".into(),
                keychain: None,
            },
            Duration::from_secs(5),
            &env,
        );
        let c = KeychainBackend::new(
            &KeychainStore {
                service: "secrit.a".into(),
                keychain: Some(PathBuf::from("/tmp/other.keychain-db")),
            },
            Duration::from_secs(5),
            &env,
        );
        let d = KeychainBackend::new(
            &KeychainStore {
                service: "secrit.a".into(),
                keychain: Some(PathBuf::from("default")),
            },
            Duration::from_secs(5),
            &env,
        );
        let rt = Path::new("/run/test");
        assert_ne!(a.lock_path(rt), b.lock_path(rt));
        assert_ne!(a.lock_path(rt), c.lock_path(rt));
        assert_ne!(a.lock_path(rt), d.lock_path(rt));

        // Symlinked and canonical paths (e.g. /var/... vs /private/var/...)
        // share the same lock when the keychain file exists.
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.keychain-db");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("alias.keychain-db");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let real_b = KeychainBackend::new(
            &KeychainStore {
                service: "secrit.a".into(),
                keychain: Some(target),
            },
            Duration::from_secs(5),
            &env,
        );
        let link_b = KeychainBackend::new(
            &KeychainStore {
                service: "secrit.a".into(),
                keychain: Some(link),
            },
            Duration::from_secs(5),
            &env,
        );
        assert_eq!(real_b.lock_path(rt), link_b.lock_path(rt));
    }
}
