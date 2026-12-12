//! `io_uring` DHCP transport.
//!
//! All DHCP receive and send operations go through `io_uring`
//! (`IORING_OP_RECVMSG` / `IORING_OP_SENDMSG`). There is no
//! `std::net::UdpSocket`, blocking `recvfrom`/`sendto` loop or epoll backend.
//!
//! The socket is bound to `0.0.0.0:67`; subnet selection uses the
//! `IP_PKTINFO` ancillary data captured by `recvmsg`. Replies carry an
//! `IP_PKTINFO` control message so the kernel uses the intended source address
//! and outgoing interface.

use std::collections::HashMap;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use io_uring::types::{Fd, Timespec};
use io_uring::{opcode, IoUring, Probe};

use crate::error::{Error, Result};
use crate::server::{DhcpServer, Ingress, Outbound, DHCP_CLIENT_PORT, DHCP_SERVER_PORT};

const USER_DATA_RECV: u64 = 1;
const USER_DATA_TIMER: u64 = 2;
const USER_DATA_SIGNAL: u64 = 3;
const USER_DATA_TIMER_REMOVE: u64 = 4;
const USER_DATA_TX_BASE: u64 = 16;
const USER_DATA_CANCEL_BASE: u64 = 1 << 63;
const TX_INFLIGHT_LIMIT: usize = 32;
const RX_BUFFER_LEN: usize = 4096;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Block SIGINT/SIGTERM in the calling thread (and every thread spawned from
/// it afterwards). They are consumed through a `signalfd` read on the ring, so
/// the event loop wakes on shutdown without any periodic timer. Call this
/// before spawning any thread.
///
/// # Errors
///
/// Returns an error when the signal mask cannot be changed.
pub fn block_shutdown_signals() -> Result<()> {
    let set = shutdown_sigset();
    // SAFETY: `set` is fully initialized and only read during the call.
    let rc = unsafe {
        libc::pthread_sigmask(
            libc::SIG_BLOCK,
            std::ptr::from_ref(&set),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(Error::Io(io::Error::from_raw_os_error(rc)));
    }
    Ok(())
}

fn shutdown_sigset() -> libc::sigset_t {
    // SAFETY: the all-zero pattern is a valid `sigset_t` on Linux and
    // `sigemptyset`/`sigaddset` only write through the pointer they are given.
    unsafe {
        let mut set: libc::sigset_t = zeroed();
        libc::sigemptyset(std::ptr::from_mut(&mut set));
        libc::sigaddset(std::ptr::from_mut(&mut set), libc::SIGINT);
        libc::sigaddset(std::ptr::from_mut(&mut set), libc::SIGTERM);
        set
    }
}

fn create_signalfd() -> Result<RawFd> {
    let set = shutdown_sigset();
    // SAFETY: `set` is initialized and only read; -1 requests a new descriptor.
    let fd = unsafe { libc::signalfd(-1, std::ptr::from_ref(&set), libc::SFD_CLOEXEC) };
    if fd < 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }
    Ok(fd)
}

/// `size_of::<T>()` narrowed to a `socklen_t` without a silent cast. Sizes of
/// kernel structures always fit `u32`; the fallback only guards against
/// hypothetical future layouts.
fn socklen<T>() -> libc::socklen_t {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// True once a SIGINT or SIGTERM has been delivered.
pub fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::Relaxed)
}

/// Serialize DHCP state access with the control-channel thread. A poisoned
/// lock means a previous holder panicked, so continuing to serve from the
/// state would be unsafe.
fn lock_server(server: &Mutex<DhcpServer>) -> Result<MutexGuard<'_, DhcpServer>> {
    server
        .lock()
        .map_err(|_| Error::state("server state lock is poisoned"))
}

/// Map `io_uring` setup/submit errors to an actionable startup diagnostic.
fn ring_startup_error(context: &str, error: &io::Error) -> Error {
    let hint = match error.raw_os_error() {
        Some(libc::ENOSYS) => " (the kernel does not implement io_uring; enable CONFIG_IO_URING)",
        Some(libc::EPERM | libc::EACCES) => {
            " (io_uring is blocked by seccomp/permissions; check the container or firmware policy)"
        }
        Some(libc::ENOMEM) => " (not enough memory for the io_uring rings)",
        Some(libc::EMFILE | libc::ENFILE) => " (file descriptor limit reached)",
        _ => "",
    };
    Error::IoUringUnavailable(format!("{context}: {error}{hint}"))
}

/// Verify that the kernel supports the opcodes dhxpro needs.
fn probe_required_operations(ring: &IoUring) -> Result<()> {
    let mut probe = Probe::new();
    ring.submitter()
        .register_probe(&mut probe)
        .map_err(|error| ring_startup_error("IORING_REGISTER_PROBE failed", &error))?;
    for (name, code) in [
        ("IORING_OP_RECVMSG", opcode::RecvMsg::CODE),
        ("IORING_OP_SENDMSG", opcode::SendMsg::CODE),
        ("IORING_OP_RECV", opcode::Recv::CODE),
        ("IORING_OP_SEND", opcode::Send::CODE),
        ("IORING_OP_TIMEOUT", opcode::Timeout::CODE),
        ("IORING_OP_ASYNC_CANCEL", opcode::AsyncCancel::CODE),
        ("IORING_OP_TIMEOUT_REMOVE", opcode::TimeoutRemove::CODE),
        ("IORING_OP_READ", opcode::Read::CODE),
    ] {
        if !probe.is_supported(code) {
            return Err(Error::IoUringUnavailable(format!(
                "kernel io_uring implementation lacks {name}"
            )));
        }
    }
    Ok(())
}

fn create_udp_socket(bind_port: u16) -> Result<RawFd> {
    // SAFETY: plain libc call; arguments are constants and the returned fd
    // is checked immediately.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(Error::Io(io::Error::last_os_error()));
    }

    let setup = (|| -> io::Result<()> {
        // Deliberately do not set SO_REUSEADDR: a second DHCP listener on the
        // same port must fail the bind instead of splitting client traffic.
        set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, 1)?;
        set_sockopt_int(fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
        set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 256 * 1024)?;
        bind_udp(fd, Ipv4Addr::UNSPECIFIED, bind_port)
    })();

    if let Err(error) = setup {
        // SAFETY: `fd` is the open descriptor created above; closing it once
        // here is the only release path on failure.
        unsafe { libc::close(fd) };
        return Err(Error::net(format!(
            "failed to configure UDP socket port {bind_port}: {error}"
        )));
    }
    Ok(fd)
}

fn set_sockopt_int(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // SAFETY: setsockopt reads `value` through the pointer only during the
    // call; the pointer is derived from a live local.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::from_ref(&value).cast::<libc::c_void>(),
            socklen::<libc::c_int>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bind_udp(fd: RawFd, address: Ipv4Addr, port: u16) -> io::Result<()> {
    let addr = sockaddr_in(address, port);
    // SAFETY: bind reads `addr` only during the call; the pointer is derived
    // from a live local and the length matches its type.
    let rc = unsafe {
        libc::bind(
            fd,
            std::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
            socklen::<libc::sockaddr_in>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn sockaddr_in(address: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap_or(0),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(address).to_be(),
        },
        sin_zero: [0; 8],
    }
}

fn socket_port(fd: RawFd) -> io::Result<u16> {
    // SAFETY: the all-zero byte pattern is a valid `sockaddr_in` on Linux.
    let mut addr: libc::sockaddr_in = unsafe { zeroed() };
    let mut len = socklen::<libc::sockaddr_in>();
    // SAFETY: getsockname writes only within `addr`/`len`, which point at
    // locals, and only during the call.
    let rc = unsafe {
        libc::getsockname(
            fd,
            std::ptr::from_mut(&mut addr).cast::<libc::sockaddr>(),
            std::ptr::from_mut(&mut len),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u16::from_be(addr.sin_port))
}

fn interface_name(ifindex: u32) -> Option<String> {
    thread_local! {
        static CACHE: std::cell::RefCell<Vec<(u32, String)>> = const { std::cell::RefCell::new(Vec::new()) };
    }
    if ifindex == 0 {
        return None;
    }
    if let Some(hit) = CACHE.with(|c| {
        c.borrow()
            .iter()
            .find(|(i, _)| *i == ifindex)
            .map(|(_, n)| n.clone())
    }) {
        return Some(hit);
    }
    let resolved = interface_name_uncached(ifindex);
    if let Some(name) = &resolved {
        CACHE.with(|c| c.borrow_mut().push((ifindex, name.clone())));
    }
    resolved
}

fn interface_name_uncached(ifindex: u32) -> Option<String> {
    let mut buffer = [0u8; libc::IF_NAMESIZE + 1];
    // SAFETY: `if_indextoname` writes at most IF_NAMESIZE bytes into
    // `buffer`, which holds IF_NAMESIZE + 1 bytes; it reads only `ifindex`.
    let rc = unsafe { libc::if_indextoname(ifindex, buffer.as_mut_ptr().cast::<libc::c_char>()) };
    if rc.is_null() {
        return None;
    }
    let end = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    std::str::from_utf8(&buffer[..end]).ok().map(str::to_string)
}

/// Stable receive buffers. Their addresses are handed to the kernel, so they
/// are boxed and never moved while an operation is in flight.
struct ReceiveBuffers {
    data: Box<[u8; RX_BUFFER_LEN]>,
    /// Word-aligned storage for `cmsghdr`/`in_pktinfo`; a byte array would
    /// only guarantee alignment 1 even though the allocator is usually more
    /// generous.
    control: Box<[u64; 32]>,
    name: Box<libc::sockaddr_storage>,
    iov: Box<libc::iovec>,
    msghdr: Box<libc::msghdr>,
}

impl ReceiveBuffers {
    fn new() -> Self {
        Self {
            data: Box::new([0u8; RX_BUFFER_LEN]),
            control: Box::new([0u64; 32]),
            // SAFETY: the all-zero byte pattern is a valid `sockaddr_storage`.
            name: Box::new(unsafe { zeroed() }),
            iov: Box::new(libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }),
            // SAFETY: the all-zero byte pattern is a valid `msghdr`.
            msghdr: Box::new(unsafe { zeroed() }),
        }
    }

    fn prepare(&mut self) {
        self.control.fill(0);
        // SAFETY: the all-zero byte pattern is a valid `sockaddr_storage`.
        *self.name = unsafe { zeroed() };
        self.iov.iov_base = self.data.as_mut_ptr().cast::<libc::c_void>();
        self.iov.iov_len = RX_BUFFER_LEN;
        let msghdr = &mut *self.msghdr;
        msghdr.msg_name = std::ptr::from_mut(&mut *self.name).cast::<libc::c_void>();
        msghdr.msg_namelen = socklen::<libc::sockaddr_storage>();
        msghdr.msg_iov = std::ptr::from_mut(&mut *self.iov);
        msghdr.msg_iovlen = 1;
        msghdr.msg_control = self.control.as_mut_ptr().cast::<libc::c_void>();
        let control_len = std::mem::size_of_val(&*self.control);
        // These libc ABIs use socklen_t for msg_controllen instead of size_t.
        #[cfg(any(
            target_env = "musl",
            target_env = "ohos",
            all(target_env = "uclibc", target_arch = "arm")
        ))]
        let control_len = control_len
            .try_into()
            .expect("receive control buffer length fits msg_controllen");
        msghdr.msg_controllen = control_len;
        msghdr.msg_flags = 0;
    }
}

/// One send operation whose buffers must outlive the submission. The buffer
/// fields are not read after construction; they own the memory referenced by
/// the msghdr until the completion arrives.
#[expect(
    dead_code,
    reason = "fields only own memory referenced by C pointers in msghdr; never read in Rust"
)]
struct SendOp {
    payload: Box<[u8]>,
    name: Box<libc::sockaddr_in>,
    iov: Box<libc::iovec>,
    control: Box<[usize]>,
    msghdr: Box<libc::msghdr>,
}

impl SendOp {
    fn new(outbound: &Outbound) -> Self {
        let (destination, port, ifindex, source, payload) = match outbound {
            Outbound::Direct {
                destination,
                ifindex,
                source,
                payload,
            } => (
                *destination,
                DHCP_CLIENT_PORT,
                *ifindex,
                Some(*source),
                payload,
            ),
            Outbound::Relay {
                destination,
                payload,
            } => (*destination, DHCP_SERVER_PORT, 0, None, payload),
        };

        let payload: Box<[u8]> = payload.clone().into_boxed_slice();
        let name = Box::new(sockaddr_in(destination, port));
        let mut iov = Box::new(libc::iovec {
            iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: payload.len(),
        });

        let pktinfo_len = u32::try_from(size_of::<libc::in_pktinfo>()).unwrap_or(u32::MAX);
        // SAFETY: `CMSG_SPACE` is a pure size computation from the libc crate.
        let control_len =
            usize::try_from(unsafe { libc::CMSG_SPACE(pktinfo_len) }).unwrap_or(usize::MAX);
        let control_words = control_len.div_ceil(size_of::<usize>());
        let mut control: Box<[usize]> = vec![0usize; control_words].into_boxed_slice();
        let mut msg_control = std::ptr::null_mut();
        let mut msg_controllen = 0;

        if let Some(source) = source {
            // SAFETY: `CMSG_LEN` is a pure size computation from the libc crate.
            let cmsg_len =
                usize::try_from(unsafe { libc::CMSG_LEN(pktinfo_len) }).unwrap_or(usize::MAX);
            // These libc ABIs use socklen_t for cmsg_len instead of size_t.
            #[cfg(any(
                target_env = "musl",
                target_env = "ohos",
                all(target_env = "uclibc", target_arch = "arm")
            ))]
            let cmsg_len = cmsg_len
                .try_into()
                .expect("control message length fits cmsg_len");
            #[expect(
                clippy::multiple_unsafe_ops_per_block,
                reason = "writing the cmsghdr and in_pktinfo is one logical control-message setup"
            )]
            // SAFETY: `control` holds at least CMSG_SPACE(in_pktinfo) bytes
            // (rounded up to whole words), so the header and in_pktinfo writes
            // stay inside the allocation. The allocation is owned by this
            // SendOp and stays alive until the completion is reaped.
            unsafe {
                let cmsg = control.as_mut_ptr().cast::<libc::cmsghdr>();
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                (*cmsg).cmsg_len = cmsg_len;
                let info = libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>();
                (*info).ipi_ifindex = libc::c_int::try_from(ifindex).unwrap_or(0);
                (*info).ipi_spec_dst = libc::in_addr {
                    s_addr: u32::from(source).to_be(),
                };
                (*info).ipi_addr = libc::in_addr { s_addr: 0 };
            }
            msg_control = control.as_mut_ptr().cast::<libc::c_void>();
            // These libc ABIs use socklen_t for msg_controllen instead of size_t.
            #[cfg(any(
                target_env = "musl",
                target_env = "ohos",
                all(target_env = "uclibc", target_arch = "arm")
            ))]
            let control_len = control_len
                .try_into()
                .expect("send control buffer length fits msg_controllen");
            msg_controllen = control_len;
        }
        let msghdr = Box::new(libc::msghdr {
            msg_name: std::ptr::from_ref(name.as_ref())
                .cast::<libc::c_void>()
                .cast_mut(),
            msg_namelen: socklen::<libc::sockaddr_in>(),
            msg_iov: std::ptr::from_mut(&mut *iov),
            msg_iovlen: 1,
            msg_control,
            msg_controllen,
            msg_flags: 0,
        });

        Self {
            payload,
            name,
            iov,
            control,
            msghdr,
        }
    }

    fn len(&self) -> usize {
        self.payload.len()
    }
}

/// The DHCP server transport: one UDP socket plus one `io_uring` instance.
///
/// Receive buffers are stable boxed allocations whose addresses are handed
/// to the kernel; they are never moved or released while an operation is in
/// flight.
pub struct UdpDhcpSocket {
    fd: RawFd,
    ring: IoUring,
    rx: ReceiveBuffers,
    tx: HashMap<u64, SendOp>,
    next_tx_id: u64,
    timer: Box<Timespec>,
    sigfd: RawFd,
    sig_buf: Box<[u64; 16]>,
    recv_armed: bool,
    timer_armed: bool,
    timer_cancelling: bool,
    sig_armed: bool,
    timer_fire_at: std::time::Instant,
}

impl UdpDhcpSocket {
    /// Bind the DHCP server socket and prepare the `io_uring` instance. Fails
    /// with a clear diagnostic when `io_uring` or a required opcode is
    /// unavailable; there is no fallback backend.
    /// # Errors
    ///
    /// Returns an error when the `io_uring` instance cannot be created, a
    /// required opcode is missing, or the UDP socket cannot be bound.
    pub fn bind_dhcp() -> Result<Self> {
        Self::bind(DHCP_SERVER_PORT)
    }

    fn bind(port: u16) -> Result<Self> {
        let ring = IoUring::new(64)
            .map_err(|error| ring_startup_error("failed to create io_uring instance", &error))?;
        probe_required_operations(&ring)?;
        let fd = create_udp_socket(port)?;
        let sigfd = match create_signalfd() {
            Ok(sigfd) => sigfd,
            Err(error) => {
                // SAFETY: `fd` was just created and is closed exactly once.
                unsafe { libc::close(fd) };
                return Err(error);
            }
        };
        Ok(Self {
            fd,
            ring,
            rx: ReceiveBuffers::new(),
            tx: HashMap::new(),
            next_tx_id: USER_DATA_TX_BASE,
            timer: Box::new(Timespec::new()),
            sigfd,
            sig_buf: Box::new([0; 16]),
            recv_armed: false,
            timer_armed: false,
            timer_cancelling: false,
            sig_armed: false,
            timer_fire_at: std::time::Instant::now(),
        })
    }

    /// The local UDP port the socket is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error when `getsockname` fails.
    pub fn local_port(&self) -> Result<u16> {
        socket_port(self.fd).map_err(Error::Io)
    }

    /// Completion-driven event loop. All receives, sends, timers and
    /// cancellations are `io_uring` operations.
    ///
    /// The server state is shared with the control-channel thread, so it is
    /// locked only while completions are processed. The loop never holds the
    /// lock while waiting in the ring, which keeps `dhxtool` responsive.
    /// # Errors
    ///
    /// Returns an error when a ring wait or a receive completion fails
    /// unrecoverably.
    pub fn run(&mut self, server: &Mutex<DhcpServer>) -> Result<()> {
        let result = self.run_loop(server);
        self.cancel_and_drain();
        result
    }

    #[expect(
        clippy::print_stderr,
        reason = "stderr is the operator-facing diagnostic channel; this static musl build has no logging framework"
    )]
    fn run_loop(&mut self, server: &Mutex<DhcpServer>) -> Result<()> {
        eprintln!(
            "dhxpro: serving DHCP on UDP port {} via io_uring",
            self.local_port()?
        );
        let delay = lock_server(server)?.next_timer_delay();
        self.arm_timer(delay)?;
        self.arm_signal()?;
        self.arm_receive()?;

        loop {
            if shutdown_requested() {
                eprintln!("dhxpro: shutdown signal received, draining io_uring operations");
                break;
            }

            match self.ring.submit_and_wait(1) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(Error::net(format!(
                        "io_uring submit_and_wait failed: {error}"
                    )))
                }
            }

            let mut completions = Vec::new();
            {
                let mut completion = self.ring.completion();
                completion.sync();
                for cqe in &mut completion {
                    completions.push((cqe.user_data(), cqe.result(), cqe.flags()));
                }
            }

            let mut state_changed = false;
            for (user_data, result, _flags) in completions {
                match user_data {
                    USER_DATA_RECV => {
                        self.recv_armed = false;
                        state_changed = true;
                        let mut server = lock_server(server)?;
                        self.handle_receive(result, &mut server)?;
                    }
                    USER_DATA_SIGNAL => {
                        self.sig_armed = false;
                        if result > 0 {
                            SHUTDOWN.store(true, Ordering::SeqCst);
                        } else if result != -libc::ECANCELED {
                            return Err(Error::net(format!(
                                "signalfd read failed: {}",
                                io::Error::from_raw_os_error(-result)
                            )));
                        }
                    }
                    USER_DATA_TIMER_REMOVE => {}
                    USER_DATA_TIMER => {
                        self.timer_armed = false;
                        self.timer_cancelling = false;
                        if result == -libc::ETIME || result == 0 {
                            let mut server = lock_server(server)?;
                            if let Err(error) = server.tick() {
                                eprintln!("dhxpro: periodic maintenance failed: {error}");
                            }
                        } else if result == -libc::ECANCELED {
                            // Shutdown in progress.
                        }
                    }
                    user_data => self.handle_send_completion(user_data, result),
                }
            }

            if !self.recv_armed && !shutdown_requested() && self.tx.len() < TX_INFLIGHT_LIMIT {
                self.arm_receive()?;
            }
            if !self.timer_armed && !shutdown_requested() {
                let delay = lock_server(server)?.next_timer_delay();
                self.arm_timer(delay)?;
            } else if state_changed && self.timer_armed && !self.timer_cancelling {
                // A new offer/lease may expire before the armed deadline.
                let delay = lock_server(server)?.next_timer_delay();
                let wanted = std::time::Instant::now() + std::time::Duration::from_secs(delay);
                if wanted + std::time::Duration::from_secs(1) < self.timer_fire_at {
                    self.cancel_timer()?;
                }
            }
        }

        Ok(())
    }

    fn arm_receive(&mut self) -> Result<()> {
        self.rx.prepare();
        let entry = opcode::RecvMsg::new(Fd(self.fd), std::ptr::from_mut(&mut *self.rx.msghdr))
            .build()
            .user_data(USER_DATA_RECV);
        // SAFETY: the entry borrows `self.rx`, which stays owned (and alive)
        // until the completion is reaped or cancelled.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|error| Error::net(format!("io_uring submission queue full: {error}")))?;
        }
        self.recv_armed = true;
        Ok(())
    }

    fn arm_timer(&mut self, delay_seconds: u64) -> Result<()> {
        *self.timer = Timespec::new().sec(delay_seconds.max(1));
        let entry = opcode::Timeout::new(std::ptr::from_ref(&*self.timer))
            .build()
            .user_data(USER_DATA_TIMER);
        // SAFETY: the timer entry borrows `self.timer`, which stays owned (and
        // alive) until its completion is reaped or cancelled.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|error| Error::net(format!("io_uring submission queue full: {error}")))?;
        }
        self.timer_armed = true;
        self.timer_fire_at =
            std::time::Instant::now() + std::time::Duration::from_secs(delay_seconds.max(1));
        Ok(())
    }

    fn cancel_timer(&mut self) -> Result<()> {
        let entry = opcode::TimeoutRemove::new(USER_DATA_TIMER)
            .build()
            .user_data(USER_DATA_TIMER_REMOVE);
        // SAFETY: the entry references only the target's user-data value.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|error| Error::net(format!("io_uring submission queue full: {error}")))?;
        }
        self.timer_cancelling = true;
        Ok(())
    }

    fn arm_signal(&mut self) -> Result<()> {
        let buf = self.sig_buf.as_mut_ptr().cast::<u8>();
        let len = u32::try_from(size_of::<[u64; 16]>()).unwrap_or(128);
        let entry = opcode::Read::new(Fd(self.sigfd), buf, len)
            .build()
            .user_data(USER_DATA_SIGNAL);
        // SAFETY: `sig_buf` is a stable boxed buffer owned by `self` that
        // outlives the operation (cancel_and_drain waits for completion).
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|error| Error::net(format!("io_uring submission queue full: {error}")))?;
        }
        self.sig_armed = true;
        Ok(())
    }

    #[expect(
        clippy::print_stderr,
        reason = "stderr is the operator-facing diagnostic channel; this static musl build has no logging framework"
    )]
    fn handle_receive(&mut self, result: i32, server: &mut DhcpServer) -> Result<()> {
        if result < 0 {
            let error = io::Error::from_raw_os_error(-result);
            return match -result {
                libc::EAGAIN | libc::EINTR | libc::ENOBUFS | libc::ENOMEM => {
                    eprintln!("dhxpro: transient receive error: {error}");
                    Ok(())
                }
                libc::ECANCELED => Ok(()),
                _ => Err(Error::net(format!("DHCP receive failed: {error}"))),
            };
        }
        if result == 0 {
            return Ok(());
        }

        let length = usize::try_from(result)
            .map_err(|_| Error::net("kernel reported an impossible datagram length"))?;
        if length > RX_BUFFER_LEN {
            eprintln!("dhxpro: dropping oversized DHCP datagram ({length} bytes)");
            return Ok(());
        }
        if self.rx.msghdr.msg_flags & libc::MSG_TRUNC != 0 {
            eprintln!("dhxpro: dropping truncated DHCP datagram");
            return Ok(());
        }
        if self.rx.msghdr.msg_flags & libc::MSG_CTRUNC != 0 {
            eprintln!("dhxpro: dropping datagram with truncated ancillary data");
            return Ok(());
        }

        let Some((ingress, payload)) =
            parse_ingress(&self.rx.msghdr, &self.rx.data[..length], &self.rx.name)
        else {
            eprintln!("dhxpro: dropping datagram without usable IP_PKTINFO metadata");
            return Ok(());
        };

        let outbounds = server.handle_datagram(&payload, &ingress);
        for outbound in outbounds {
            self.submit_send(&outbound)?;
        }
        Ok(())
    }

    #[expect(
        clippy::print_stderr,
        reason = "stderr is the operator-facing diagnostic channel; this static musl build has no logging framework"
    )]
    fn submit_send(&mut self, outbound: &Outbound) -> Result<()> {
        if self.tx.len() >= TX_INFLIGHT_LIMIT {
            eprintln!(
                "dhxpro: send queue full; dropping reply to {}",
                match outbound {
                    Outbound::Direct { destination, .. } | Outbound::Relay { destination, .. } => {
                        destination
                    }
                }
            );
            return Ok(());
        }
        let id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.wrapping_add(1);
        let op = SendOp::new(outbound);
        let entry = opcode::SendMsg::new(Fd(self.fd), std::ptr::from_ref(&*op.msghdr))
            .build()
            .user_data(id);
        // SAFETY: the entry borrows `op`, which is stored in `self.tx` and
        // stays alive until its completion is reaped.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|error| Error::net(format!("io_uring submission queue full: {error}")))?;
        }
        self.tx.insert(id, op);
        Ok(())
    }

    #[expect(
        clippy::print_stderr,
        reason = "stderr is the operator-facing diagnostic channel; this static musl build has no logging framework"
    )]
    fn handle_send_completion(&mut self, user_data: u64, result: i32) {
        let Some(op) = self.tx.remove(&user_data) else {
            return;
        };
        if result < 0 {
            eprintln!(
                "dhxpro: DHCP send failed: {}",
                io::Error::from_raw_os_error(-result)
            );
        } else if usize::try_from(result).unwrap_or(0) != op.len() {
            eprintln!("dhxpro: short DHCP send: {} of {} bytes", result, op.len());
        }
    }

    /// Cancel and wait for every pending ring operation before returning, so
    /// the kernel cannot write into receive buffers or read send buffers after
    /// they are released. A short bounded wait prevents a wedged ring from
    /// hanging process shutdown forever.
    fn cancel_and_drain(&mut self) {
        let mut pending = Vec::with_capacity(self.tx.len() + 2);
        if self.recv_armed {
            pending.push(USER_DATA_RECV);
        }
        if self.timer_armed {
            pending.push(USER_DATA_TIMER);
        }
        if self.sig_armed {
            pending.push(USER_DATA_SIGNAL);
        }
        pending.extend(self.tx.keys().copied());
        if pending.is_empty() {
            return;
        }

        for (index, target) in pending.iter().copied().enumerate() {
            let entry = opcode::AsyncCancel::new(target)
                .build()
                .user_data(USER_DATA_CANCEL_BASE | u64::try_from(index).unwrap_or(0));
            // SAFETY: the cancellation entry references only `target`'s
            // user-data value; it keeps no pointers into this struct alive.
            unsafe {
                if self.ring.submission().push(&entry).is_err() {
                    break;
                }
            }
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut outstanding: Vec<u64> = pending;
        while !outstanding.is_empty() && std::time::Instant::now() < deadline {
            match self.ring.submit_and_wait(1) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            let mut completion = self.ring.completion();
            completion.sync();
            for cqe in &mut completion {
                let user_data = cqe.user_data();
                if let Some(position) = outstanding.iter().position(|id| *id == user_data) {
                    outstanding.swap_remove(position);
                }
                self.tx.remove(&user_data);
            }
        }

        self.tx.clear();
        self.recv_armed = false;
        self.timer_armed = false;
        self.sig_armed = false;
    }
}

impl std::fmt::Debug for ReceiveBuffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveBuffers")
            .field("data_len", &self.data.len())
            .field("control_words", &self.control.len())
            .field("prepared_iov_len", &self.iov.iov_len)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for UdpDhcpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpDhcpSocket")
            .field("fd", &self.fd)
            .field("local_port", &socket_port(self.fd).ok())
            .field("recv_armed", &self.recv_armed)
            .field("timer_armed", &self.timer_armed)
            .field("pending_sends", &self.tx.len())
            .finish_non_exhaustive()
    }
}

impl Drop for UdpDhcpSocket {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is the descriptor owned by this socket and is
        // closed exactly once here; `cancel_and_drain` has already released
        // every pending operation.
        unsafe {
            libc::close(self.fd);
            libc::close(self.sigfd);
        }
    }
}

fn parse_ingress(
    msghdr: &libc::msghdr,
    data: &[u8],
    name: &libc::sockaddr_storage,
) -> Option<(Ingress, Vec<u8>)> {
    let source = sockaddr_to_socket_addr(name)?;

    let mut ifindex = 0u32;
    let mut destination = Ipv4Addr::UNSPECIFIED;
    let mut local_address = Ipv4Addr::UNSPECIFIED;
    let mut found = false;

    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "walking the ancillary-data list is one logical parsing unit"
    )]
    // SAFETY: the loop only reads within the control buffer described by
    // `msghdr`, and every cmsg pointer comes from CMSG_FIRSTHDR/CMSG_NXTHDR
    // for that buffer. The buffer is owned by the caller's receive buffers
    // and outlives this function.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msghdr);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                let info = std::ptr::read_unaligned(
                    libc::CMSG_DATA(cmsg)
                        .cast::<libc::in_pktinfo>()
                        .cast_const(),
                );
                ifindex = u32::try_from(info.ipi_ifindex).unwrap_or(0);
                destination = Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr));
                local_address = Ipv4Addr::from(u32::from_be(info.ipi_spec_dst.s_addr));
                found = true;
            }
            cmsg = libc::CMSG_NXTHDR(msghdr, cmsg);
        }
    }

    if !found {
        return None;
    }
    let interface = interface_name(ifindex)?;
    Some((
        Ingress {
            ifindex,
            interface,
            destination,
            local_address,
            source,
        },
        data.to_vec(),
    ))
}

fn sockaddr_to_socket_addr(storage: &libc::sockaddr_storage) -> Option<SocketAddrV4> {
    let inet_family = libc::sa_family_t::try_from(libc::AF_INET).unwrap_or(0);
    if storage.ss_family != inet_family {
        return None;
    }
    // SAFETY: the family was just checked to be AF_INET, so the storage
    // holds a sockaddr_in; the borrow lives only for the reads below.
    let addr = unsafe { &*std::ptr::from_ref(storage).cast::<libc::sockaddr_in>() };
    Some(SocketAddrV4::new(
        Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr)),
        u16::from_be(addr.sin_port),
    ))
}

/// Probe `io_uring` UDP receive/send plus `IP_PKTINFO` on the running kernel.
///
/// This is used by `dhxtool smoke-test` on the target. It performs one loopback
/// exchange entirely through `io_uring`.
///
/// # Errors
///
/// Returns an error when `io_uring` or a required opcode is unavailable, or
/// when the loopback exchange fails.
pub fn io_uring_smoke_test() -> Result<()> {
    let mut ring = IoUring::new(8)
        .map_err(|error| ring_startup_error("failed to create io_uring instance", &error))?;
    probe_required_operations(&ring)?;

    let receiver = create_udp_socket(0)?;
    let sender = create_udp_socket(0)?;
    let result = smoke_exchange(&mut ring, receiver, sender);

    // SAFETY: `receiver` is an open descriptor closed exactly once here.
    unsafe { libc::close(receiver) };
    // SAFETY: `sender` is an open descriptor closed exactly once here.
    unsafe { libc::close(sender) };
    result
}

/// One loopback exchange through `io_uring`: submit RECVMSG on the receiver
/// and SENDMSG on the sender, then wait for both completions and verify the
/// received payload and `IP_PKTINFO` metadata.
///
/// # Errors
///
/// Returns an error when a submission, wait or completion fails, or when the
/// received payload or ancillary data does not match expectations.
fn smoke_exchange(ring: &mut IoUring, receiver: RawFd, sender: RawFd) -> Result<()> {
    let port = socket_port(receiver).map_err(Error::Io)?;
    let payload = b"dhxpro io_uring smoke test";
    let destination = sockaddr_in(Ipv4Addr::LOCALHOST, port);

    let mut rx = ReceiveBuffers::new();
    rx.prepare();
    let recv_entry = opcode::RecvMsg::new(Fd(receiver), std::ptr::from_mut(&mut *rx.msghdr))
        .build()
        .user_data(USER_DATA_RECV);
    // SAFETY: the entry borrows `rx`, which stays alive until the
    // completion is reaped below.
    unsafe {
        ring.submission()
            .push(&recv_entry)
            .map_err(|error| Error::net(format!("submission queue full: {error}")))?;
    }

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: payload.len(),
    };
    let msghdr = libc::msghdr {
        msg_name: std::ptr::from_ref(&destination)
            .cast::<libc::c_void>()
            .cast_mut(),
        msg_namelen: socklen::<libc::sockaddr_in>(),
        msg_iov: std::ptr::from_mut(&mut iov),
        msg_iovlen: 1,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    let send_entry = opcode::SendMsg::new(Fd(sender), std::ptr::from_ref(&msghdr))
        .build()
        .user_data(USER_DATA_TX_BASE);
    // SAFETY: the entry borrows `msghdr`/`iov`/`destination`, which are
    // locals that stay alive until the completion is reaped below.
    unsafe {
        ring.submission()
            .push(&send_entry)
            .map_err(|error| Error::net(format!("submission queue full: {error}")))?;
    }

    let mut bytes_received = 0;
    let mut bytes_sent = 0;
    while bytes_received == 0 || bytes_sent == 0 {
        ring.submit_and_wait(1)
            .map_err(|error| Error::net(format!("submit_and_wait failed: {error}")))?;
        let mut completion = ring.completion();
        completion.sync();
        for cqe in &mut completion {
            let user_data = cqe.user_data();
            let result = cqe.result();
            if result < 0 {
                return Err(Error::net(format!(
                    "io_uring smoke operation failed: {}",
                    io::Error::from_raw_os_error(-result)
                )));
            }
            if user_data == USER_DATA_RECV {
                bytes_received = usize::try_from(result)
                    .map_err(|_| Error::net("kernel reported an impossible receive length"))?;
                if bytes_received != payload.len() {
                    return Err(Error::net(format!(
                        "io_uring receive returned {bytes_received} bytes, expected {}",
                        payload.len()
                    )));
                }
                if &rx.data[..bytes_received] != payload {
                    return Err(Error::net("io_uring loopback payload mismatch".to_string()));
                }
                verify_pktinfo(&rx)?;
            } else if user_data == USER_DATA_TX_BASE {
                bytes_sent = usize::try_from(result)
                    .map_err(|_| Error::net("kernel reported an impossible send length"))?;
                if bytes_sent != payload.len() {
                    return Err(Error::net(format!(
                        "io_uring send returned {bytes_sent} bytes, expected {}",
                        payload.len()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Verify the `IP_PKTINFO` ancillary data of the completed RECVMSG.
///
/// # Errors
///
/// Returns an error when the control message list carries no usable
/// `IP_PKTINFO` entry.
fn verify_pktinfo(rx: &ReceiveBuffers) -> Result<u32> {
    let mut ifindex = 0u32;
    let mut found = false;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "walking the ancillary-data list is one logical parsing unit"
    )]
    // SAFETY: the loop only reads within the control buffer of `rx.msghdr`;
    // every cmsg pointer comes from CMSG_FIRSTHDR/CMSG_NXTHDR for that buffer.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(std::ptr::from_ref(&*rx.msghdr));
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IP && (*cmsg).cmsg_type == libc::IP_PKTINFO {
                let info = std::ptr::read_unaligned(
                    libc::CMSG_DATA(cmsg)
                        .cast::<libc::in_pktinfo>()
                        .cast_const(),
                );
                ifindex = u32::try_from(info.ipi_ifindex).unwrap_or(0);
                found = true;
            }
            cmsg = libc::CMSG_NXTHDR(std::ptr::from_ref(&*rx.msghdr), cmsg);
        }
    }
    if !found || ifindex == 0 {
        return Err(Error::net(
            "io_uring RECVMSG did not deliver IP_PKTINFO metadata".to_string(),
        ));
    }
    Ok(ifindex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_control_message_carries_source_and_interface() {
        let outbound = Outbound::Direct {
            destination: Ipv4Addr::BROADCAST,
            ifindex: 7,
            source: Ipv4Addr::new(192, 168, 1, 1),
            payload: vec![1, 2, 3, 4],
        };
        let op = SendOp::new(&outbound);
        assert_eq!(op.len(), 4);
        assert!(op.msghdr.msg_controllen <= op.control.len() * size_of::<usize>());
        assert!(op.msghdr.msg_controllen > 0);
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "verifying the one control message is a single logical unit"
        )]
        // SAFETY: the reads stay inside the control buffer allocated by
        // SendOp::new; cmsg comes from CMSG_FIRSTHDR for that buffer.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(std::ptr::from_ref(&*op.msghdr));
            assert!(!cmsg.is_null(), "expected a control message");
            assert_eq!((*cmsg).cmsg_level, libc::IPPROTO_IP, "cmsg level");
            assert_eq!((*cmsg).cmsg_type, libc::IP_PKTINFO, "cmsg type");
            let info = std::ptr::read_unaligned(
                libc::CMSG_DATA(cmsg)
                    .cast::<libc::in_pktinfo>()
                    .cast_const(),
            );
            assert_eq!(info.ipi_ifindex, 7);
            assert_eq!(
                Ipv4Addr::from(u32::from_be(info.ipi_spec_dst.s_addr)),
                Ipv4Addr::new(192, 168, 1, 1)
            );
        }
    }

    #[test]
    fn relay_send_has_no_forced_source() {
        let outbound = Outbound::Relay {
            destination: Ipv4Addr::new(10, 20, 0, 1),
            payload: vec![9, 9],
        };
        let op = SendOp::new(&outbound);
        assert_eq!(op.msghdr.msg_controllen, 0);
        // SAFETY: SendOp::new always stores a sockaddr_in in msg_name.
        let addr = unsafe { &*op.msghdr.msg_name.cast::<libc::sockaddr_in>().cast_const() };
        assert_eq!(u16::from_be(addr.sin_port), DHCP_SERVER_PORT);
    }

    #[test]
    fn socket_binds_an_unprivileged_port() {
        let socket = UdpDhcpSocket::bind(0).expect("io_uring socket bind");
        assert_ne!(socket.local_port().unwrap(), 0);
    }

    #[test]
    fn second_listener_cannot_bind_the_same_port() {
        let first = UdpDhcpSocket::bind(0).expect("io_uring socket bind");
        let port = first.local_port().unwrap();
        let Err(error) = UdpDhcpSocket::bind(port) else {
            panic!("second listener bound the same port")
        };
        assert!(matches!(error, Error::Net(_)), "{error}");
    }

    #[test]
    fn receive_errors_are_classified() {
        let mut socket = UdpDhcpSocket::bind(0).expect("io_uring socket bind");
        let config = crate::config::Config::parse_str(crate::config::example_config()).unwrap();
        let mut coordinator = crate::storage::StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&config, 1000).unwrap();
        let mut server =
            DhcpServer::with_store(config, coordinator, crate::storage::Clock::manual(1000))
                .unwrap();

        assert!(socket.handle_receive(-libc::EAGAIN, &mut server).is_ok());
        assert!(socket.handle_receive(-libc::ECANCELED, &mut server).is_ok());
        let error = socket
            .handle_receive(-libc::EIO, &mut server)
            .expect_err("fatal receive errors must terminate the loop");
        assert!(matches!(error, Error::Net(_)), "{error}");
    }

    #[test]
    fn shutdown_cancels_and_drains_pending_operations() {
        let mut socket = UdpDhcpSocket::bind(0).expect("io_uring socket bind");
        socket.arm_timer(1).expect("arm timer");
        socket.arm_receive().expect("arm receive");
        socket.ring.submit().expect("submit pending operations");
        socket.cancel_and_drain();
        assert!(!socket.recv_armed);
        assert!(!socket.timer_armed);
        assert!(socket.tx.is_empty());
    }

    #[test]
    fn io_uring_loopback_smoke_test() {
        match io_uring_smoke_test() {
            Ok(()) => {}
            Err(Error::IoUringUnavailable(message)) => {
                eprintln!("skipping io_uring smoke test: {message}");
            }
            Err(error) => panic!("io_uring smoke test failed: {error}"),
        }
    }
}
