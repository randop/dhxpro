//! Cancellable io_uring I/O for the reservation stream on the local control socket.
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

use io_uring::types::{Fd, Timespec};
use io_uring::{opcode, IoUring, Probe};

use crate::error::{Error, Result};

const USER_DATA_IO: u64 = 1;
const USER_DATA_TIMEOUT: u64 = 2;
const USER_DATA_CANCEL_BASE: u64 = 1 << 63;
const RING_ENTRIES: u32 = 8;
const CANCEL_POLL_NANOS: u32 = 100_000_000;

/// One io_uring instance attached to a connected Unix stream.
///
/// Every operation is completed or explicitly cancelled before its buffer is
/// released. This is important because io_uring retains the user buffer
/// pointer until the corresponding completion is reaped.
pub(crate) struct ControlSocketUring {
    fd: RawFd,
    ring: IoUring,
    timeout: Box<Timespec>,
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
            timeout: Box::new(Timespec::new()),
            completions: VecDeque::new(),
            next_cancel_id: USER_DATA_CANCEL_BASE,
        })
    }

    /// Send all bytes, returning `false` when the peer disconnects or daemon
    /// shutdown is requested.
    pub(crate) fn send_all(&mut self, bytes: &[u8], stop: &AtomicBool) -> Result<bool> {
        let mut sent = 0;
        while sent < bytes.len() {
            if stop.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let remaining = &bytes[sent..];
            let len = u32::try_from(remaining.len())
                .map_err(|_| Error::control("reservation stream write is too large"))?;
            let entry = opcode::Send::new(Fd(self.fd), remaining.as_ptr(), len)
                .flags(libc::MSG_NOSIGNAL)
                .build()
                .user_data(USER_DATA_IO);
            let result = match self.run_io(entry, stop) {
                Ok(result) => result,
                Err(Error::Cancelled) => return Ok(false),
                Err(Error::Io(error)) if peer_disconnected(&error) => return Ok(false),
                Err(error) => return Err(error),
            };
            if result == 0 {
                return Ok(false);
            }
            if result < 0 {
                let error = io::Error::from_raw_os_error(-result);
                if peer_disconnected(&error) {
                    return Ok(false);
                }
                if matches!(error.raw_os_error(), Some(libc::EINTR) | Some(libc::EAGAIN)) {
                    continue;
                }
                return Err(Error::Io(error));
            }
            sent += result as usize;
        }
        Ok(true)
    }

    /// Receive exactly `buffer.len()` bytes. `false` means EOF before the
    /// first byte; EOF in the middle of a frame is a protocol error.
    pub(crate) fn recv_exact(&mut self, buffer: &mut [u8], stop: &AtomicBool) -> Result<bool> {
        let mut received = 0;
        while received < buffer.len() {
            let remaining = &mut buffer[received..];
            let len = u32::try_from(remaining.len())
                .map_err(|_| Error::control_protocol("reservation stream read is too large"))?;
            let entry = opcode::Recv::new(Fd(self.fd), remaining.as_mut_ptr(), len)
                .build()
                .user_data(USER_DATA_IO);
            let result = self.run_io(entry, stop)?;
            if result == 0 {
                if received == 0 {
                    return Ok(false);
                }
                return Err(Error::control_protocol(
                    "control connection closed in the middle of a frame",
                ));
            }
            if result < 0 {
                let error = io::Error::from_raw_os_error(-result);
                if matches!(error.raw_os_error(), Some(libc::EINTR) | Some(libc::EAGAIN)) {
                    continue;
                }
                return Err(Error::Io(error));
            }
            received += result as usize;
        }
        Ok(true)
    }

    /// Submit one socket operation with a periodic timeout. The timeout is
    /// used only to observe the cancellation flag; it never truncates a live
    /// stream. On cancellation, the socket operation is cancelled and reaped
    /// before this method returns.
    fn run_io(&mut self, entry: io_uring::squeue::Entry, stop: &AtomicBool) -> Result<i32> {
        unsafe {
            self.ring.submission().push(&entry).map_err(|_| {
                Error::control("reservation stream io_uring submission queue is full")
            })?;
        }
        self.ring.submit().map_err(|error| {
            Error::control(format!("failed to submit reservation stream I/O: {error}"))
        })?;

        let mut timeout_armed = false;
        loop {
            if stop.load(Ordering::Relaxed) {
                self.cancel_and_reap(USER_DATA_IO)?;
                if timeout_armed {
                    self.cancel_and_reap(USER_DATA_TIMEOUT)?;
                }
                return Err(Error::Cancelled);
            }

            if !timeout_armed {
                *self.timeout = Timespec::new().nsec(CANCEL_POLL_NANOS);
                let timeout = opcode::Timeout::new(self.timeout.as_ref() as *const Timespec)
                    .build()
                    .user_data(USER_DATA_TIMEOUT);
                unsafe {
                    self.ring.submission().push(&timeout).map_err(|_| {
                        Error::control("reservation stream io_uring submission queue is full")
                    })?;
                }
                timeout_armed = true;
            }

            let (user_data, result) = self.next_completion()?;
            match user_data {
                USER_DATA_IO => {
                    if timeout_armed {
                        self.cancel_and_reap(USER_DATA_TIMEOUT)?;
                    }
                    return Ok(result);
                }
                USER_DATA_TIMEOUT => timeout_armed = false,
                // A cancellation completion from a previous operation is
                // harmless; each cancellation has a unique user_data value.
                _ => {}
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
                // -ENOENT means the target had already completed; its CQE is
                // still required and is reaped above/below before returning.
                let _ = result;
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
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(Error::control(format!(
                        "reservation stream io_uring wait failed: {error}"
                    )))
                }
            }
            {
                let mut completion = self.ring.completion();
                completion.sync();
                for cqe in &mut completion {
                    self.completions.push_back((cqe.user_data(), cqe.result()));
                }
            }
            if let Some(completion) = self.completions.pop_front() {
                return Ok(completion);
            }
        }
    }
}

fn peer_disconnected(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EPIPE)
            | Some(libc::ECONNRESET)
            | Some(libc::ENOTCONN)
            | Some(libc::ESHUTDOWN)
            | Some(libc::ECANCELED)
    )
}
