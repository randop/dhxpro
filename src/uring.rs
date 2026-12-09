//! Cancellable `io_uring` I/O for the reservation stream on the local control socket.
//!
//! The control listener and the small request/response RPCs remain on their
//! existing blocking path. Reservation payloads use `IORING_OP_SEND` and
//! `IORING_OP_RECV` on both peers. A short ring timeout lets each side observe
//! shutdown/cancellation without leaving an uncancellable socket operation in
//! flight.

use std::collections::VecDeque;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use io_uring::types::{Fd, Timespec};
use io_uring::{opcode, IoUring, Probe};

use crate::error::{Error, Result};

const USER_DATA_IO: u64 = 1;
const USER_DATA_TIMEOUT: u64 = 2;
const USER_DATA_CANCEL_BASE: u64 = 1 << 63;
const RING_ENTRIES: u32 = 8;
const CANCEL_POLL: Duration = Duration::from_millis(100);

pub(crate) struct Inactivity {
    limit: Duration,
    deadline: Instant,
}

impl Inactivity {
    pub(crate) fn new(limit: Duration) -> Self {
        Self {
            limit,
            deadline: Instant::now() + limit,
        }
    }

    fn progress(&mut self) {
        self.deadline = Instant::now() + self.limit;
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

fn timed_out() -> Error {
    io::Error::new(io::ErrorKind::TimedOut, "reservation stream inactive").into()
}

/// One `io_uring` instance attached to a connected Unix stream.
///
/// Every operation is completed or explicitly cancelled before its buffer is
/// released. This is important because `io_uring` retains the user buffer
/// pointer until the corresponding completion is reaped.
pub(crate) struct ControlSocketUring {
    fd: RawFd,
    ring: IoUring,
    timeout: Option<Box<Timespec>>,
    timeout_pending: bool,
    buffer: Option<Vec<u8>>,
    io_pending: bool,
    completions: VecDeque<(u64, i32)>,
    next_cancel_id: u64,
}

impl ControlSocketUring {
    pub(crate) fn new(fd: RawFd) -> Result<Self> {
        let ring = IoUring::new(RING_ENTRIES).map_err(|error| {
            Error::control(format!(
                "failed to create reservation-stream io_uring instance: {error}"
            ))
        })?;
        let mut probe = Probe::new();
        ring.submitter()
            .register_probe(&mut probe)
            .map_err(|error| {
                Error::control(format!(
                    "failed to inspect reservation-stream io_uring capabilities: {error}"
                ))
            })?;
        for (name, code) in [
            ("IORING_OP_RECV", opcode::Recv::CODE),
            ("IORING_OP_SEND", opcode::Send::CODE),
            ("IORING_OP_TIMEOUT", opcode::Timeout::CODE),
            ("IORING_OP_ASYNC_CANCEL", opcode::AsyncCancel::CODE),
        ] {
            if !probe.is_supported(code) {
                return Err(Error::control(format!(
                    "kernel io_uring implementation lacks {name}, required for reservation streaming"
                )));
            }
        }

        Ok(Self {
            fd,
            ring,
            timeout: Some(Box::new(Timespec::new())),
            timeout_pending: false,
            buffer: None,
            io_pending: false,
            completions: VecDeque::new(),
            next_cancel_id: USER_DATA_CANCEL_BASE,
        })
    }

    /// Send all bytes, returning `false` when the peer disconnects or daemon
    /// shutdown is requested.
    pub(crate) fn send_all(
        &mut self,
        mut bytes: Vec<u8>,
        stop: &AtomicBool,
        limit: Duration,
    ) -> Result<bool> {
        let mut inactivity = Inactivity::new(limit);
        let mut sent = 0;
        while sent < bytes.len() {
            if stop.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let len = u32::try_from(bytes.len() - sent)
                .map_err(|_| Error::control("reservation stream write is too large"))?;
            let entry = opcode::Send::new(Fd(self.fd), bytes.as_ptr().wrapping_add(sent), len)
                .flags(libc::MSG_NOSIGNAL)
                .build()
                .user_data(USER_DATA_IO);
            let (returned, result) = match self.run_buffered_io(&entry, bytes, stop, &inactivity) {
                Ok(completion) => completion,
                Err(Error::Cancelled) => return Ok(false),
                Err(Error::Io(error)) if peer_disconnected(&error) => return Ok(false),
                Err(error) => return Err(error),
            };
            bytes = returned;
            if result == 0 {
                return Ok(false);
            }
            if result < 0 {
                let error = io::Error::from_raw_os_error(-result);
                if peer_disconnected(&error) {
                    return Ok(false);
                }
                if matches!(error.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                    continue;
                }
                return Err(Error::Io(error));
            }
            sent += kernel_count(result)?;
            inactivity.progress();
        }
        Ok(true)
    }

    /// Receive exactly `len` bytes. `None` means EOF before the
    /// first byte; EOF in the middle of a frame is a protocol error.
    pub(crate) fn recv_exact(
        &mut self,
        len: usize,
        stop: &AtomicBool,
        inactivity: &mut Inactivity,
    ) -> Result<Option<Vec<u8>>> {
        let mut buffer = vec![0; len];
        let mut received = 0;
        while received < buffer.len() {
            let len = u32::try_from(buffer.len() - received)
                .map_err(|_| Error::control_protocol("reservation stream read is too large"))?;
            let entry =
                opcode::Recv::new(Fd(self.fd), buffer.as_mut_ptr().wrapping_add(received), len)
                    .build()
                    .user_data(USER_DATA_IO);
            let (returned, result) = self.run_buffered_io(&entry, buffer, stop, inactivity)?;
            buffer = returned;
            if result == 0 {
                if received == 0 {
                    return Ok(None);
                }
                return Err(Error::control_protocol(
                    "control connection closed in the middle of a frame",
                ));
            }
            if result < 0 {
                let error = io::Error::from_raw_os_error(-result);
                if matches!(error.raw_os_error(), Some(libc::EINTR | libc::EAGAIN)) {
                    continue;
                }
                return Err(Error::Io(error));
            }
            received += kernel_count(result)?;
            inactivity.progress();
        }
        Ok(Some(buffer))
    }

    // Own the allocation before publishing its pointer to the kernel.
    fn run_buffered_io(
        &mut self,
        entry: &io_uring::squeue::Entry,
        buffer: Vec<u8>,
        stop: &AtomicBool,
        inactivity: &Inactivity,
    ) -> Result<(Vec<u8>, i32)> {
        if self.io_pending || self.timeout_pending {
            return Err(Error::control(
                "internal error: reservation stream state machine is already busy",
            ));
        }
        self.buffer = Some(buffer);
        let result = self.run_io(entry, stop, inactivity)?;
        let buffer = self.buffer.take().ok_or_else(|| {
            Error::control("internal error: reservation stream buffer vanished during I/O")
        })?;
        Ok((buffer, result))
    }

    fn run_io(
        &mut self,
        entry: &io_uring::squeue::Entry,
        stop: &AtomicBool,
        inactivity: &Inactivity,
    ) -> Result<i32> {
        if stop.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        if inactivity.remaining().is_zero() {
            return Err(timed_out());
        }
        // SAFETY: pushing a submission entry is the io-uring crate's unsafe
        // boundary. The entry borrows `self.buffer`, which stays owned (and
        // alive) in `self` until the completion is reaped or cancelled.
        unsafe {
            self.ring.submission().push(entry).map_err(|_| {
                Error::control("reservation stream io_uring submission queue is full")
            })?;
        }
        self.io_pending = true;
        self.ring.submit().map_err(|error| {
            Error::control(format!("failed to submit reservation stream I/O: {error}"))
        })?;

        loop {
            let cancelled = stop.load(Ordering::Relaxed);
            // The previous timer and I/O can complete in the same CQ batch.
            // Honor that I/O before deciding that no progress was made.
            if !cancelled && !self.io_pending {
                let (user_data, result) = self.next_completion()?;
                debug_assert_eq!(
                    user_data, USER_DATA_IO,
                    "unexpected completion kind while waiting for I/O"
                );
                return Ok(result);
            }
            let remaining = inactivity.remaining();
            if cancelled || remaining.is_zero() {
                self.cancel_and_reap(USER_DATA_IO)?;
                return Err(if cancelled {
                    Error::Cancelled
                } else {
                    timed_out()
                });
            }

            let timespec = self.timeout.as_mut().ok_or_else(|| {
                Error::control("internal error: reservation stream timer was released")
            })?;
            // Bounded by CANCEL_POLL (100 ms), so the value always fits u32;
            // the fallback only guards against a future limit change.
            **timespec = Timespec::new()
                .nsec(u32::try_from(remaining.min(CANCEL_POLL).as_nanos()).unwrap_or(u32::MAX));
            let timeout = opcode::Timeout::new(std::ptr::from_ref(timespec.as_ref()))
                .build()
                .user_data(USER_DATA_TIMEOUT);
            // SAFETY: the timer entry borrows `self.timeout`, which stays
            // owned (and alive) in `self` until its completion is reaped or
            // cancelled.
            unsafe {
                self.ring.submission().push(&timeout).map_err(|_| {
                    Error::control("reservation stream io_uring submission queue is full")
                })?;
            }
            self.timeout_pending = true;

            let (user_data, result) = self.next_completion()?;
            match user_data {
                USER_DATA_IO => {
                    // The timer CQE may already be buffered by next_completion,
                    // so cancel_and_reap must still consume it before reuse.
                    self.cancel_and_reap(USER_DATA_TIMEOUT)?;
                    return Ok(result);
                }
                USER_DATA_TIMEOUT if result == -libc::ETIME => {}
                USER_DATA_TIMEOUT => {
                    return Err(Error::control(format!(
                        "reservation stream io_uring timer failed: {result}"
                    )))
                }
                _ => unreachable!("unexpected reservation stream completion"),
            }
        }
    }

    /// Cancel one submitted request and wait until its own CQE is reaped. Any
    /// unrelated completions are retained for the operation that owns them.
    fn cancel_and_reap(&mut self, target: u64) -> Result<()> {
        let cancel_id = self.next_cancel_id;
        self.next_cancel_id = self.next_cancel_id.wrapping_add(1);
        let cancel = opcode::AsyncCancel::new(target)
            .build()
            .user_data(cancel_id);
        // SAFETY: the cancellation entry references only `target`'s user-data
        // value; it keeps no pointers into this struct alive.
        unsafe {
            self.ring.submission().push(&cancel).map_err(|_| {
                Error::control("reservation stream could not queue io_uring cancellation")
            })?;
        }

        let mut target_done = false;
        let mut cancel_done = false;
        let mut deferred = VecDeque::new();
        while !target_done || !cancel_done {
            let (user_data, result) = self.next_completion()?;
            if user_data == target {
                target_done = true;
            } else if user_data == cancel_id {
                cancel_done = true;
                // ENOENT/EALREADY can race with the target completing. Its
                // own CQE is still required before its storage can be freed.
                if result != 0 && result != -libc::ENOENT && result != -libc::EALREADY {
                    return Err(io::Error::from_raw_os_error(-result).into());
                }
            } else {
                deferred.push_back((user_data, result));
            }
        }
        while let Some(completion) = deferred.pop_back() {
            self.completions.push_front(completion);
        }
        Ok(())
    }

    fn next_completion(&mut self) -> Result<(u64, i32)> {
        if let Some(completion) = self.completions.pop_front() {
            return Ok(completion);
        }
        loop {
            match self.ring.submit_and_wait(1) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(Error::control(format!(
                        "reservation stream io_uring wait failed: {error}"
                    )))
                }
            }
            self.drain_completions();
            if let Some(completion) = self.completions.pop_front() {
                return Ok(completion);
            }
        }
    }
    fn drain_completions(&mut self) {
        let mut completion = self.ring.completion();
        completion.sync();
        for cqe in &mut completion {
            match cqe.user_data() {
                USER_DATA_IO => self.io_pending = false,
                USER_DATA_TIMEOUT => self.timeout_pending = false,
                _ => {}
            }
            self.completions.push_back((cqe.user_data(), cqe.result()));
        }
    }
}

impl Drop for ControlSocketUring {
    fn drop(&mut self) {
        self.drain_completions();
        // A failed submit, wait or cancellation does not prove that the
        // kernel released its pointers. Retain any unconfirmed allocation
        // permanently on this fatal path rather than risk use-after-free.
        if self.io_pending {
            std::mem::forget(self.buffer.take());
        }
        if self.timeout_pending {
            std::mem::forget(self.timeout.take());
        }
    }
}

/// Converts a non-negative kernel byte count into `usize` without a silent
/// cast. The caller has already rejected negative values.
fn kernel_count(result: i32) -> Result<usize> {
    usize::try_from(result).map_err(|_| Error::net("kernel reported an impossible byte count"))
}

fn peer_disconnected(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EPIPE | libc::ECONNRESET | libc::ENOTCONN | libc::ESHUTDOWN | libc::ECANCELED)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn stalled_send_times_out_and_reaps_the_request() {
        let (socket, _peer) = UnixStream::pair().unwrap();
        let mut ring = ControlSocketUring::new(socket.as_raw_fd()).unwrap();
        let error = ring
            .send_all(
                vec![0; 1024 * 1024],
                &AtomicBool::new(false),
                Duration::from_millis(50),
            )
            .unwrap_err();
        assert!(
            matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::TimedOut),
            "{error}"
        );
        assert!(!ring.io_pending && !ring.timeout_pending);
    }

    #[test]
    fn stalled_recv_times_out_and_reaps_the_request() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mut ring = ControlSocketUring::new(socket.as_raw_fd()).unwrap();
        let mut inactivity = Inactivity::new(Duration::from_millis(50));
        peer.write_all(b"a").unwrap();
        let error = ring
            .recv_exact(2, &AtomicBool::new(false), &mut inactivity)
            .unwrap_err();
        assert!(
            matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::TimedOut),
            "{error}"
        );
        assert!(!ring.io_pending && !ring.timeout_pending);
        // A later receive can still consume fresh data on this ring.
        peer.write_all(b"bc").unwrap();
        let mut inactivity = Inactivity::new(Duration::from_secs(1));
        assert_eq!(
            ring.recv_exact(2, &AtomicBool::new(false), &mut inactivity)
                .unwrap()
                .unwrap(),
            b"bc"
        );
    }
}
