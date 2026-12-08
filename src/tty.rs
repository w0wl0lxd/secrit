//! The controlling terminal (PLAN sections 4.1, 4.2 and 7.1).
//!
//! secrit reads values from `/dev/tty` itself instead of through a prompt
//! crate, so that:
//!
//! - one no-echo session covers a whole multiline read (SEC-7);
//! - tab and other characters reach the content rules unchanged, and a
//!   control character fails instead of being dropped (SEC-5);
//! - every wait polls the deferred-signal flag, so INT, TERM, HUP and QUIT
//!   restore the terminal and exit 130 (SEC-13).
//!
//! The write gate question ([`confirm_typed`], PLAN-v0.2 4.2) and the `rm`
//! question ([`confirm_yes`]) live here too.
//!
//! A [`ModeGuard`] restores the original terminal settings when it drops.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
#[cfg(target_os = "macos")]
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
#[cfg(target_os = "macos")]
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;
use rustix::termios::{
    LocalModes, OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcsetattr,
};

use crate::error::Error;
use crate::signals;

/// How often a blocked wait checks the signal flag.
const POLL_NS: i64 = 100_000_000;

/// The longest line the terminal driver keeps in canonical mode before the
/// trailing newline. It silently drops (or stops accepting) the rest of a
/// longer line, so a line that reaches this length is refused instead of
/// stored cut short.
///
/// - Linux: `N_TTY_BUF_SIZE - 1 = 4095`.
/// - macOS: `PC_MAX_CANON = 1024`, so at most 1023 bytes plus `\n` fit in
///   one canonical line (v0.2 plan 8.2).
#[cfg(target_os = "macos")]
pub const CANON_LINE_MAX: usize = 1023;
#[cfg(not(target_os = "macos"))]
pub const CANON_LINE_MAX: usize = 4095;

/// Whether `e` means this process has no usable controlling terminal (for
/// example `ENXIO`, or `EIO` on macOS when `/dev/tty` opens in a detached or
/// background process group).
fn is_no_tty_error(e: &io::Error) -> bool {
    matches!(
        Errno::from_io_error(e),
        Some(Errno::NXIO | Errno::IO | Errno::NOTTY)
    )
}

/// Map a terminal I/O error during confirmation to either `NO_TTY_REFUSAL`
/// (exit 3) when the terminal is absent/detached or `Error::Failed` (exit 1).
fn confirm_io_err(e: &io::Error) -> Error {
    if is_no_tty_error(e) {
        Error::Refused(crate::agent::NO_TTY_REFUSAL.into())
    } else {
        Error::Failed(format!("could not ask on the terminal: {e}"))
    }
}

/// Open the controlling terminal for reading and writing, verifying with
/// `tcgetattr` that it is usable by this process group (on macOS, opening
/// `/dev/tty` in a detached/background process group can return a descriptor
/// whose subsequent `tcgetattr`/`read` fails with `EIO`).
pub fn open() -> io::Result<File> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    tcgetattr(&tty).map_err(io::Error::from)?;
    Ok(tty)
}

/// Write `text` to the terminal and flush it.
pub fn say(mut tty: &File, text: &str) -> io::Result<()> {
    tty.write_all(text.as_bytes())?;
    tty.flush()
}

/// Changed terminal settings, restored on drop.
#[derive(Debug)]
pub struct ModeGuard<'a> {
    tty: &'a File,
    orig: Termios,
    /// Dropped after the settings are restored.
    _critical: signals::Critical,
}

impl<'a> ModeGuard<'a> {
    /// Line mode with no echo. The newline is still echoed (`ECHONL`), so the
    /// cursor moves on, but no typed character is shown.
    pub fn no_echo(tty: &'a File) -> io::Result<Self> {
        let critical = signals::Critical::enter();
        let orig = tcgetattr(tty)?;
        let mut t = orig.clone();
        t.local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK);
        t.local_modes
            .insert(LocalModes::ICANON | LocalModes::ECHONL);
        tcsetattr(tty, OptionalActions::Now, &t)?;
        Ok(Self {
            tty,
            orig,
            _critical: critical,
        })
    }

    /// Line mode with echo, for an answer that is not secret.
    pub fn line_echo(tty: &'a File) -> io::Result<Self> {
        let critical = signals::Critical::enter();
        let orig = tcgetattr(tty)?;
        let mut t = orig.clone();
        // ISIG: Ctrl-C must raise SIGINT here (exit 130) even when the
        // terminal started with signals off.
        t.local_modes.insert(
            LocalModes::ICANON
                | LocalModes::ECHO
                | LocalModes::ECHOE
                | LocalModes::ECHOK
                | LocalModes::ISIG,
        );
        tcsetattr(tty, OptionalActions::Now, &t)?;
        Ok(Self {
            tty,
            orig,
            _critical: critical,
        })
    }

    /// Raw mode: one byte at a time, no echo, and Ctrl-C is a key press.
    pub fn raw(tty: &'a File) -> io::Result<Self> {
        let critical = signals::Critical::enter();
        let orig = tcgetattr(tty)?;
        let mut t = orig.clone();
        t.make_raw();
        tcsetattr(tty, OptionalActions::Now, &t)?;
        Ok(Self {
            tty,
            orig,
            _critical: critical,
        })
    }
}

impl Drop for ModeGuard<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.tty, OptionalActions::Now, &self.orig);
    }
}

/// Why a terminal or stdin read stopped early.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// A deferred signal arrived.
    #[error("interrupted by a signal")]
    Interrupted,
    /// The input does not fit in the buffer.
    #[error("input exceeded buffer limit")]
    BufferFull,
    /// One line reached [`CANON_LINE_MAX`], so the terminal may have cut it.
    #[error("terminal line exceeded canonical buffer limit")]
    LineTooLong,
    #[error("terminal I/O error: {0}")]
    Io(#[from] io::Error),
}

/// How a line ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnd {
    Newline,
    /// End of input (Ctrl-D on an empty line, or a hang-up).
    Eof,
}

/// Wait until `fd` is readable (or at its end). `Err(Interrupted)` when a
/// deferred signal arrives first.
pub fn wait_readable(fd: impl AsFd) -> Result<(), ReadError> {
    let timeout = Timespec {
        tv_sec: 0,
        tv_nsec: POLL_NS,
    };
    let _critical = signals::Critical::enter();
    loop {
        if signals::pending() {
            return Err(ReadError::Interrupted);
        }
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => {}
            // poll reports a ready fd, not EINTR, when a signal and the
            // input (or its end) arrive together; the handler has run by
            // now, so the top of the loop sees the flag.
            Ok(_) if signals::pending() => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(ReadError::Io(e.into())),
        }
    }
}

/// Temporarily sets `O_NONBLOCK` on our private `/dev/tty` open file
/// description on macOS (where XNU `poll(2)` on `/dev/tty` returns
/// `POLLNVAL` immediately) and restores the original status flags on drop.
#[cfg(target_os = "macos")]
struct NonBlockGuard<'a> {
    tty: &'a File,
    orig: OFlags,
}

#[cfg(target_os = "macos")]
impl<'a> NonBlockGuard<'a> {
    fn enter(tty: &'a File) -> io::Result<Self> {
        let orig = fcntl_getfl(tty)?;
        if !orig.contains(OFlags::NONBLOCK) {
            fcntl_setfl(tty, orig | OFlags::NONBLOCK)?;
        }
        Ok(Self { tty, orig })
    }
}

#[cfg(target_os = "macos")]
impl Drop for NonBlockGuard<'_> {
    fn drop(&mut self) {
        let _ = fcntl_setfl(self.tty, self.orig);
    }
}

/// Read up to `buf.len()` bytes from `/dev/tty` while polling the deferred
/// signal flag. On macOS, XNU `poll(2)` returns `POLLNVAL` on `/dev/tty`, so
/// a blocking `read(2)` would restart under `SA_RESTART` and ignore TERM/INT;
/// setting `O_NONBLOCK` on our private `/dev/tty` descriptor lets the loop
/// check [`signals::pending`] cleanly without `unsafe`.
#[cfg(target_os = "macos")]
fn read_tty_interruptible(tty: &File, buf: &mut [u8]) -> Result<usize, ReadError> {
    let _critical = signals::Critical::enter();
    let _nb = NonBlockGuard::enter(tty)?;
    loop {
        if signals::pending() {
            return Err(ReadError::Interrupted);
        }
        match (&*tty).read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
}

/// Read up to `buf.len()` bytes from `/dev/tty` after `poll(2)` reports it
/// readable (or return `Err(ReadError::Interrupted)` on a deferred signal).
#[cfg(not(target_os = "macos"))]
fn read_tty_interruptible(tty: &File, buf: &mut [u8]) -> Result<usize, ReadError> {
    loop {
        wait_readable(tty)?;
        match (&*tty).read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
}

/// Read one line into `buf[*len..]` and advance `*len`. The newline is not
/// kept. `buf` is never grown, so no partial copy is left in freed memory.
pub fn read_line(tty: &File, buf: &mut [u8], len: &mut usize) -> Result<LineEnd, ReadError> {
    let start = *len;
    loop {
        if *len == buf.len() {
            return Err(ReadError::BufferFull);
        }
        match read_tty_interruptible(tty, &mut buf[*len..])? {
            0 => return Ok(LineEnd::Eof),
            n => {
                *len += n;
                if buf[*len - 1] == b'\n' {
                    *len -= 1;
                    if *len - start >= CANON_LINE_MAX {
                        return Err(ReadError::LineTooLong);
                    }
                    return Ok(LineEnd::Newline);
                }
            }
        }
    }
}

/// Wait for one key in raw mode. The caller holds a [`ModeGuard::raw`].
pub fn wait_key(tty: &File) -> Result<(), ReadError> {
    let mut byte = [0u8; 1];
    let _ = read_tty_interruptible(tty, &mut byte)?;
    Ok(())
}

/// The longest typed name that the write gate reads (PLAN-v0.2 4.2).
pub const TYPED_NAME_MAX: usize = 255;

/// The write gate question (PLAN-v0.2 4.2): discard input typed ahead, ask
/// `question` on `/dev/tty`, and read one line with echo on. `Ok(true)`
/// only when the line equals `expected` byte for byte. A signal restores
/// the terminal and returns [`Error::Interrupted`] (exit 130).
pub fn confirm_typed(question: &str, expected: &str) -> Result<bool, Error> {
    let Ok(tty) = open() else {
        return Err(Error::Refused(crate::agent::NO_TTY_REFUSAL.into()));
    };
    let _mode = ModeGuard::line_echo(&tty).map_err(|e| confirm_io_err(&e))?;
    crate::testhook::hook("gate-flush");
    tcflush(&tty, QueueSelector::IFlush).map_err(|e| confirm_io_err(&e.into()))?;
    say(&tty, question).map_err(|e| confirm_io_err(&e))?;
    let mut buf = [0u8; TYPED_NAME_MAX + 1];
    match read_record(&tty, &mut buf) {
        // One terminal record that ends in the newline.
        Ok(n) if n > 0 && buf[n - 1] == b'\n' => Ok(typed_matches(&buf[..n - 1], expected)),
        // End of input, a record that Ctrl-D ended, or a longer one: not the
        // name. The rest must not reach the next reader.
        Ok(_) | Err(ReadError::BufferFull | ReadError::LineTooLong) => {
            let _ = tcflush(&tty, QueueSelector::IFlush);
            Ok(false)
        }
        Err(ReadError::Interrupted) => Err(Error::Interrupted),
        Err(ReadError::Io(e)) => Err(confirm_io_err(&e)),
    }
}

/// One `read` of a canonical terminal: at most one record, so a second
/// record is never joined to the first. Returns the bytes read; `0` is end
/// of input.
fn read_record(tty: &File, buf: &mut [u8]) -> Result<usize, ReadError> {
    read_tty_interruptible(tty, buf)
}

/// The comparison of [`confirm_typed`]: byte for byte, with no trimming and
/// no case folding. A name is not secret, so it needs no constant time.
#[must_use]
pub fn typed_matches(line: &[u8], expected: &str) -> bool {
    line == expected.as_bytes()
}

/// Ask a `[y/N]` question on `/dev/tty`. With no terminal, refuse with the
/// Q19 text. Input typed ahead is discarded so buffered bytes cannot silently
/// confirm a destructive action. The read polls the signal flag, so INT or
/// TERM restores the terminal and exits 130.
pub fn confirm_yes(question: &str) -> Result<bool, Error> {
    let Ok(tty) = open() else {
        return Err(Error::Refused(crate::agent::NO_TTY_REFUSAL.into()));
    };
    let _mode = ModeGuard::line_echo(&tty).map_err(|e| confirm_io_err(&e))?;
    tcflush(&tty, QueueSelector::IFlush).map_err(|e| confirm_io_err(&e.into()))?;
    say(&tty, question).map_err(|e| confirm_io_err(&e))?;
    let mut buf = [0u8; 64];
    let mut len = 0;
    match read_line(&tty, &mut buf, &mut len) {
        Ok(LineEnd::Newline | LineEnd::Eof) => Ok(is_yes(&buf[..len])),
        // A long answer is not "y" or "yes"; discard the rest so it never
        // reaches the next reader.
        Err(ReadError::BufferFull | ReadError::LineTooLong) => {
            let _ = tcflush(&tty, QueueSelector::IFlush);
            Ok(false)
        }
        Err(ReadError::Interrupted) => Err(Error::Interrupted),
        Err(ReadError::Io(e)) => Err(confirm_io_err(&e)),
    }
}

#[must_use]
pub fn is_yes(answer: &[u8]) -> bool {
    let a = answer.trim_ascii();
    a.eq_ignore_ascii_case(b"y") || a.eq_ignore_ascii_case(b"yes")
}

#[cfg(test)]
mod tests {
    use super::{CANON_LINE_MAX, confirm_io_err, is_yes, typed_matches};
    use crate::error::Error;
    use rustix::io::Errno;

    #[test]
    fn only_y_and_yes_confirm() {
        for a in [&b"y"[..], b"Y", b"yes", b" YES ", b"yes\r"] {
            assert!(is_yes(a), "{a:?}");
        }
        for a in [&b""[..], b"n", b"no", b"yess", b"y y"] {
            assert!(!is_yes(a), "{a:?}");
        }
    }

    /// PLAN-v0.2 4.2 step 5: the line must equal the name byte for byte.
    #[test]
    fn only_the_exact_name_confirms() {
        assert!(typed_matches(b"github-token", "github-token"));
        for line in [
            &b""[..],
            b"y",
            b"yes",
            b"github-token ",
            b" github-token",
            b"GITHUB-TOKEN",
            b"github-token\r",
            b"github",
            b"github-token-2",
        ] {
            assert!(!typed_matches(line, "github-token"), "{line:?}");
        }
    }

    #[test]
    fn detached_tty_errors_map_to_no_tty_refusal() {
        for errno in [Errno::IO, Errno::NXIO, Errno::NOTTY] {
            let err = confirm_io_err(&std::io::Error::from(errno));
            assert!(
                matches!(err, Error::Refused(ref msg) if msg == crate::agent::NO_TTY_REFUSAL),
                "{errno:?}: {err:?}"
            );
        }
        let other = confirm_io_err(&std::io::Error::from(Errno::PERM));
        assert!(matches!(other, Error::Failed(_)), "{other:?}");
        #[cfg(target_os = "macos")]
        assert_eq!(CANON_LINE_MAX, 1023);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(CANON_LINE_MAX, 4095);
    }
}
