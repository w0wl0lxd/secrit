//! Opt-in structured diagnostic logging via `SECRIT_LOG`.
//!
//! By default (when `SECRIT_LOG` is unset or empty), no subscriber is
//! installed so stderr output is byte-for-byte unchanged and zero formatting
//! work runs. When `SECRIT_LOG` is set to a non-empty filter directive (for
//! example `SECRIT_LOG=secrit=debug`), structured events are written to
//! stderr with ANSI styling disabled.
//!
//! **Security invariant:** no tracing event or span may ever include a secret
//! value, passphrase, age secret key, raw stdin/stdout secret bytes, or
//! unredacted child stderr at any level (including `TRACE`). Every event logs
//! explicit non-secret metadata fields only.

use std::ffi::OsStr;

use tracing_subscriber::EnvFilter;

/// Environment variable that opts into structured diagnostic logs on stderr.
pub const ENV_LOG: &str = "SECRIT_LOG";

/// Initialize the global `tracing` subscriber when `SECRIT_LOG` is set and
/// non-empty. Invalid directives fall back to `secrit=info` without failing
/// the command or echoing the directive value.
pub fn init() {
    let Some(raw) = std::env::var_os(ENV_LOG) else {
        return;
    };
    let Some(filter) = build_filter(&raw) else {
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .with_ansi(false)
        .with_target(true)
        .without_time()
        .try_init();
}

/// Build an [`EnvFilter`] from `raw`, returning `None` when the variable is
/// empty or whitespace-only. Unparseable directives fall back to `secrit=info`.
fn build_filter(raw: &OsStr) -> Option<EnvFilter> {
    let text = raw.to_str()?.trim();
    if text.is_empty() {
        return None;
    }
    Some(EnvFilter::try_new(text).unwrap_or_else(|_| EnvFilter::new("secrit=info")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_whitespace_env_disables_logging() {
        assert!(build_filter(OsStr::new("")).is_none());
        assert!(build_filter(OsStr::new("   \t\n")).is_none());
    }

    #[test]
    fn valid_directive_produces_filter() {
        let filter = build_filter(OsStr::new("secrit=debug"));
        assert!(filter.is_some());
    }

    #[test]
    fn invalid_directive_falls_back_cleanly() {
        let filter = build_filter(OsStr::new("secrit=not_a_real_level["));
        assert!(filter.is_some());
    }
}
