//! Shared incremental output for `dhxtool reservation list` and
//! `dhxtool lease list`.
//!
//! Online listings can be interrupted with SIGINT/SIGTERM. The signal only
//! flips an atomic flag: the active stream polls it, cancels pending io_uring
//! operations and closes the control socket. stdout is temporarily nonblocking
//! so a consumer that stops reading cannot prevent cancellation.

use std::io::{self, Write};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use dhxpro::error::{Error, Result};

static LIST_CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn cancel_listing(_: libc::c_int) {
    LIST_CANCELLED.store(true, Ordering::Relaxed);
}

pub(crate) fn install_signal_handlers() -> Result<()> {
    // This CLI executes one command and exits. Only the online listings need
    // to handle these signals and unwind the active stream before exiting.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = cancel_listing as *const () as usize;
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == -1 {
            return Err(io::Error::last_os_error().into());
        }
    }
    Ok(())
}

pub(crate) fn cancelled_flag() -> &'static AtomicBool {
    &LIST_CANCELLED
}

/// Fetch records incrementally and print one header followed by their rendered
/// rows. Rows are flushed as records arrive so Ctrl+C can stop a large listing
/// without first buffering all output.
pub(crate) fn render<T>(
    cancelled: Option<&AtomicBool>,
    empty_message: &str,
    header: &str,
    fetch: impl FnOnce(&mut dyn FnMut(T) -> Result<()>) -> Result<()>,
    mut rows: impl FnMut(&T) -> Vec<String>,
) -> Result<()> {
    let mut stdout = io::stdout().lock();
    let nonblocking = cancelled
        .map(|_| NonblockingOutput::new(libc::STDOUT_FILENO))
        .transpose()?;
    let mut row_written = false;
    let mut write_line = |line: &str| -> Result<()> {
        if let (Some(output), Some(cancelled)) = (&nonblocking, cancelled) {
            output.write_all(format!("{line}\n").as_bytes(), cancelled)
        } else {
            writeln!(stdout, "{line}")?;
            stdout.flush()?;
            Ok(())
        }
    };

    fetch(&mut |record| {
        for line in rows(&record) {
            if !row_written {
                write_line(header)?;
                row_written = true;
            }
            write_line(&line)?;
        }
        Ok(())
    })?;
    if !row_written {
        write_line(empty_message)?;
    }
    Ok(())
}

struct NonblockingOutput {
    fd: RawFd,
    flags: libc::c_int,
}

impl NonblockingOutput {
    fn new(fd: RawFd) -> io::Result<Self> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, flags })
    }

    fn write_all(&self, mut bytes: &[u8], cancelled: &AtomicBool) -> Result<()> {
        while !bytes.is_empty() {
            if cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            let written = unsafe { libc::write(self.fd, bytes.as_ptr().cast(), bytes.len()) };
            if written > 0 {
                bytes = &bytes[written as usize..];
            } else if written == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero).into());
            } else {
                let error = io::Error::last_os_error();
                match error.kind() {
                    io::ErrorKind::Interrupted => {}
                    io::ErrorKind::WouldBlock => {
                        let mut fd = libc::pollfd {
                            fd: self.fd,
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        // Bound the wait even if a signal lands just before poll.
                        if unsafe { libc::poll(&mut fd, 1, 100) } == -1 {
                            let error = io::Error::last_os_error();
                            if error.kind() != io::ErrorKind::Interrupted {
                                return Err(error.into());
                            }
                        }
                    }
                    _ => return Err(error.into()),
                }
            }
        }
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}

impl Drop for NonblockingOutput {
    fn drop(&mut self) {
        while unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.flags) } == -1 {
            if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use super::*;

    #[test]
    fn blocked_listing_output_observes_cancellation() {
        let (_reader, writer) = UnixStream::pair().unwrap();
        let output = NonblockingOutput::new(writer.as_raw_fd()).unwrap();
        let block = [0u8; 4096];
        loop {
            let n = unsafe { libc::write(writer.as_raw_fd(), block.as_ptr().cast(), block.len()) };
            if n == -1 {
                assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                break;
            }
            assert!(n > 0);
        }
        let cancelled = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(25));
                cancelled.store(true, Ordering::Relaxed);
            });
            assert!(matches!(
                output.write_all(b"row\n", &cancelled),
                Err(Error::Cancelled)
            ));
        });
    }
}
