//! Local control RPC between the `dhxpro` service and `dhxtool`.
//!
//! `dhxpro` is the single writer for the `FeOxDB` store. Reservation management
//! therefore goes through the running service instead of opening the store
//! from a second process. The transport is a Unix domain socket owned by the
//! daemon; the wire format is a 4-byte big-endian payload length followed by a
//! postcard-encoded [`Request`] or [`Response`].
//!
//! The socket path defaults to `/run/dhxpro.sock` and can be overridden
//! with the top-level `control_socket` configuration key. The socket is
//! created with mode `0600`: only the service account (normally root) may
//! administer the server.
//!
//! Requests are handled by a dedicated thread that locks the same
//! [`DhcpServer`] the `io_uring` loop uses. Reservation and lease listing send
//! their data frames with `io_uring`, while the client receives and decodes
//! them through its own ring. A reservation mutation and a DHCP packet therefore
//! never observe partially applied state; the service's durable redo journal
//! still provides crash recovery.

use std::fs;
use std::io::{self, Read, Write};
use std::mem::{size_of, MaybeUninit};
use std::net::{Ipv4Addr, Shutdown};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::admin;
use crate::error::{Error, Result};
use crate::mac::MacAddr;
use crate::model::{LeaseRecord, ReservationRecord};
use crate::server::DhcpServer;
use crate::storage::{LeaseScan, LEASE_SCAN_PAGE};
use crate::uring::{ControlSocketUring, Inactivity};

/// Version of the request/response vocabulary. `dhxtool` refuses to operate
/// against a daemon that speaks a different version.
///
/// Project rule: this stays at `1` unless the user explicitly commands a
/// protocol version change. Adding or changing requests and responses is not,
/// by itself, a reason to bump it.
pub const PROTOCOL_VERSION: u16 = 1;

/// Upper bound for one encoded request or response frame.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;
// Postcard encodes a chunk's variant, boolean and byte length in at most
// 1 + 1 + 3 bytes at this frame size.
const MAX_RECORD_CHUNK_LEN: usize = MAX_FRAME_LEN - 5;

/// How long the listener sleeps between non-blocking `accept` calls. Bounds
/// both idle wakeups and shutdown latency for the control thread.
const ACCEPT_POLL: Duration = Duration::from_millis(100);
/// Read timeout on an accepted connection. Partial frames are retained and the
/// read resumes, so this only controls how quickly shutdown is noticed.
const CONNECTION_READ_TIMEOUT: Duration = Duration::from_millis(250);
/// Maximum wait for a complete request, including a partial frame.
const REQUEST_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Admin mutations flush the journal, which can be slow on embedded flash.
/// The timeout is a liveness bound, not a performance expectation.
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// One management operation. Payload values are already validated by
/// `dhxtool` where possible and revalidated by the daemon's domain layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Request {
    /// Protocol handshake, always the first frame on a connection.
    Hello {
        /// Protocol version the client speaks.
        protocol: u16,
    },
    /// Runtime health and state summary.
    Status,
    /// Stream all stored reservation records, sorted by MAC.
    ListReservations,
    /// Create or replace a fixed reservation.
    AddReservation {
        /// Client hardware address.
        mac: MacAddr,
        /// Subnet scope.
        subnet: String,
        /// Reserved address.
        ip: Ipv4Addr,
        /// Optional hostname.
        hostname: Option<String>,
    },
    /// `hostname` is `None` to keep the current value, `Some(None)` to clear
    /// it and `Some(Some(value))` to replace it.
    UpdateReservation {
        /// Client hardware address.
        mac: MacAddr,
        /// Subnet scope.
        subnet: String,
        /// Reserved address.
        ip: Ipv4Addr,
        /// Optional hostname.
        hostname: Option<Option<String>>,
    },
    /// Re-enable a disabled reservation.
    EnableReservation {
        /// Client hardware address.
        mac: MacAddr,
        /// Subnet scope.
        subnet: String,
    },
    /// Disable a reservation without deleting it.
    DisableReservation {
        /// Client hardware address.
        mac: MacAddr,
        /// Subnet scope.
        subnet: String,
    },
    /// Delete a reservation.
    RemoveReservation {
        /// Client hardware address.
        mac: MacAddr,
        /// Subnet scope.
        subnet: String,
    },
    /// Stream all stored lease records in store key order.
    ListLeases,
}

/// Runtime summary returned by [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// Daemon process id.
    pub pid: u32,
    /// Daemon version string.
    pub version: String,
    /// Control protocol version.
    pub protocol: u16,
    /// Absolute store path.
    pub store_path: String,
    /// True when the store accepts mutations.
    pub store_healthy: bool,
    /// Failure message when unhealthy.
    pub store_health: Option<String>,
    /// Number of stored reservations.
    pub reservations: u64,
    /// Number of stored leases.
    pub leases: u64,
    /// Number of IP-owner entries.
    pub ip_owners: u64,
    /// Number of configured subnets.
    pub subnets: u64,
}

/// One reply. [`Response::Error`] carries an operator-facing message from the
/// daemon; the client turns it into [`Error::Remote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Response {
    /// Handshake reply.
    Hello {
        /// Protocol version the daemon speaks.
        protocol: u16,
        /// Daemon version string.
        version: String,
        /// Daemon process id.
        pid: u32,
    },
    /// Runtime summary.
    Status(StatusReport),
    /// A fragment of one postcard-encoded reservation record.
    ReservationChunk {
        /// True when this fragment completes the record.
        end_of_record: bool,
        /// Encoded record fragment.
        bytes: Vec<u8>,
    },
    /// Plain acknowledgement.
    Ok,
    /// Operator-facing failure message.
    Error {
        /// The message.
        message: String,
    },
    /// Terminal marker of a reservation listing.
    ReservationsEnd,
    /// A fragment of one postcard-encoded lease record.
    ///
    /// New response variants are appended so the postcard discriminants of
    /// existing responses stay stable.
    LeaseChunk {
        /// True when this fragment completes the record.
        end_of_record: bool,
        /// Encoded record fragment.
        bytes: Vec<u8>,
    },
    /// Terminal marker of a lease listing.
    LeasesEnd,
}

/// Which streamed record collection a request or response belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListingKind {
    Reservations,
    Leases,
}

impl ListingKind {
    fn name(self) -> &'static str {
        match self {
            ListingKind::Reservations => "reservation",
            ListingKind::Leases => "lease",
        }
    }

    fn request(self) -> Request {
        match self {
            ListingKind::Reservations => Request::ListReservations,
            ListingKind::Leases => Request::ListLeases,
        }
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "the wire flag is genuinely binary; an enum would add a third name for the same bit"
    )]
    fn chunk(self, end_of_record: bool, bytes: Vec<u8>) -> Response {
        match self {
            ListingKind::Reservations => Response::ReservationChunk {
                end_of_record,
                bytes,
            },
            ListingKind::Leases => Response::LeaseChunk {
                end_of_record,
                bytes,
            },
        }
    }

    fn end(self) -> Response {
        match self {
            ListingKind::Reservations => Response::ReservationsEnd,
            ListingKind::Leases => Response::LeasesEnd,
        }
    }
}

// The control thread shares the server with the io_uring loop behind a mutex.
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<DhcpServer>();
};

/// The daemon-side control listener.
///
/// Dropping it signals the background thread and removes the socket file.
#[derive(Debug)]
pub struct ControlServer {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    listener_fd: std::os::fd::RawFd,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
    /// Bind the control socket and start serving requests.
    ///
    /// Any existing socket is probed first: a live listener is an error, while
    /// a stale socket left by a crashed process is replaced. Paths that are
    /// not Unix sockets are never removed.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket cannot be prepared, bound or
    /// configured, or the serving thread cannot start.
    pub fn start(server: Arc<Mutex<DhcpServer>>) -> Result<Self> {
        let socket_path = {
            let guard = server
                .lock()
                .map_err(|_| Error::control("server state lock is poisoned"))?;
            guard.config().control_socket_path()
        };

        prepare_socket_path(&socket_path)?;
        let listener = UnixListener::bind(&socket_path).map_err(|error| {
            Error::control(format!(
                "failed to bind control socket {}: {error}; the parent directory must exist \
                 and Unix socket paths are limited to about 108 bytes (set control_socket to \
                 a shorter path if needed)",
                socket_path.display()
            ))
        })?;
        if let Err(error) = configure_listener(&listener, &socket_path) {
            let _ = fs::remove_file(&socket_path);
            return Err(error);
        }

        let listener_fd = std::os::fd::AsRawFd::as_raw_fd(&listener);
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let thread = match thread::Builder::new()
            .name("dhxpro-control".to_string())
            .spawn(move || serve(&listener, &server, &thread_shutdown))
        {
            Ok(thread) => thread,
            Err(error) => {
                let _ = fs::remove_file(&socket_path);
                return Err(Error::control(format!(
                    "failed to start control thread: {error}"
                )));
            }
        };

        Ok(Self {
            socket_path,
            shutdown,
            listener_fd,
            thread: Some(thread),
        })
    }

    /// Path of the control socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for ControlServer {
    #[expect(
        clippy::print_stderr,
        reason = "stderr is the intended operator-facing diagnostic channel; this static musl build has no logging framework"
    )]
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        // SAFETY: the listener fd stays open until the control thread is joined below.
        unsafe { libc::shutdown(self.listener_fd, libc::SHUT_RDWR) };
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        match fs::remove_file(&self.socket_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => eprintln!(
                "dhxpro: failed to remove control socket {}: {error}",
                self.socket_path.display()
            ),
        }
    }
}

fn configure_listener(listener: &UnixListener, path: &Path) -> Result<()> {
    listener.set_nonblocking(false).map_err(|error| {
        Error::control(format!(
            "failed to configure control socket {}: {error}",
            path.display()
        ))
    })?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|error| {
        Error::control(format!(
            "failed to restrict control socket {}: {error}",
            path.display()
        ))
    })
}

/// Refuse a live socket, replace a stale one and never delete a foreign file.
fn prepare_socket_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(Error::control(format!(
                    "control socket path {} exists and is not a Unix socket",
                    path.display()
                )));
            }
            match UnixStream::connect(path) {
                Ok(_) => Err(Error::control(format!(
                    "control socket {} is already served by a running process",
                    path.display()
                ))),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    match fs::remove_file(path) {
                        Ok(()) => Ok(()),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(error) => Err(Error::control(format!(
                            "failed to remove stale control socket {}: {error}",
                            path.display()
                        ))),
                    }
                }
                Err(error) => Err(Error::control(format!(
                    "cannot inspect existing control socket {}: {error}",
                    path.display()
                ))),
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::control(format!(
            "cannot inspect control socket path {}: {error}",
            path.display()
        ))),
    }
}

#[expect(
    clippy::print_stderr,
    reason = "stderr is the intended operator-facing diagnostic channel; this static musl build has no logging framework"
)]
fn serve(listener: &UnixListener, server: &Mutex<DhcpServer>, shutdown: &AtomicBool) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                if let Err(error) = serve_connection(stream, server, shutdown) {
                    eprintln!("dhxpro: control connection error: {error}");
                }
            }
            Err(_) if shutdown.load(Ordering::Relaxed) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                eprintln!("dhxpro: control channel accept failed: {error}");
                break;
            }
        }
    }
}

fn serve_connection(
    mut stream: UnixStream,
    server: &Mutex<DhcpServer>,
    shutdown: &AtomicBool,
) -> Result<()> {
    // SAFETY: `geteuid` has no preconditions and reads no process memory.
    authenticate_peer(&stream, unsafe { libc::geteuid() })?;
    stream
        .set_read_timeout(Some(CONNECTION_READ_TIMEOUT))
        .map_err(|error| Error::control(format!("failed to set control read timeout: {error}")))?;
    stream
        .set_write_timeout(Some(CONNECTION_WRITE_TIMEOUT))
        .map_err(|error| Error::control(format!("failed to set control write timeout: {error}")))?;

    let mut reader = FrameReader::default();
    let mut handshaken = false;
    while let Some(request) = reader.next::<Request>(&mut stream, shutdown)? {
        if !handshaken {
            if !matches!(request, Request::Hello { .. }) {
                write_frame(
                    &mut stream,
                    &Response::Error {
                        message: "control protocol error: the first request must be Hello"
                            .to_string(),
                    },
                )?;
                break;
            }
            handshaken = true;
        } else if matches!(request, Request::Hello { .. }) {
            write_frame(
                &mut stream,
                &Response::Error {
                    message: "control protocol error: Hello was already completed".to_string(),
                },
            )?;
            break;
        }

        if request == Request::ListReservations {
            if !serve_listing(
                &mut stream,
                server,
                shutdown,
                ListingKind::Reservations,
                |server| admin::list_reservations(server.coordinator()),
            )? {
                break;
            }
            continue;
        }
        if request == Request::ListLeases {
            if !serve_lease_listing(&mut stream, server, shutdown)? {
                break;
            }
            continue;
        }
        let response = handle_request(server, request);
        let failed = matches!(response, Response::Error { .. });
        write_frame(&mut stream, &response)?;
        if failed {
            // A failed handshake or request ends the session; the client must
            // reconnect before issuing another command.
            break;
        }
    }
    Ok(())
}

fn authenticate_peer(stream: &UnixStream, service_uid: libc::uid_t) -> Result<()> {
    let mut credentials = MaybeUninit::<libc::ucred>::uninit();
    let mut len = libc::socklen_t::try_from(size_of::<libc::ucred>())
        .expect("`libc::ucred` always fits in a `socklen_t`");
    // SAFETY: Linux supplies the credentials captured when the peer
    // connected. `credentials` is uninitialized; getsockopt fully initializes
    // it before the `assume_init` below, and writes only within `len`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            std::ptr::from_mut(&mut len),
        )
    };
    if rc != 0 {
        return Err(Error::control(format!(
            "failed to read control peer credentials: {}",
            io::Error::last_os_error()
        )));
    }
    if len != libc::socklen_t::try_from(size_of::<libc::ucred>()).unwrap_or(0) {
        return Err(Error::control("invalid control peer credentials"));
    }
    // SAFETY: the getsockopt above returned success and wrote a full ucred.
    if unsafe { credentials.assume_init() }.uid != service_uid {
        return Err(Error::control(
            "control peer UID does not match the service UID",
        ));
    }
    Ok(())
}

fn serve_listing<T: Serialize>(
    stream: &mut UnixStream,
    server: &Mutex<DhcpServer>,
    shutdown: &AtomicBool,
    kind: ListingKind,
    snapshot: impl FnOnce(&DhcpServer) -> Result<Vec<T>>,
) -> Result<bool> {
    let records = server
        .lock()
        .map_err(|_| Error::control("server state lock is poisoned"))
        .and_then(|guard| snapshot(&guard));
    let records = match records {
        Ok(records) => records,
        Err(error) => {
            write_frame(
                stream,
                &Response::Error {
                    message: error.to_string(),
                },
            )?;
            return Ok(false);
        }
    };

    // The snapshot is consistent and the server lock is released before any
    // socket I/O. Listing frames themselves are sent with io_uring.
    let mut transport = ControlSocketUring::new(stream.as_raw_fd())?;
    for record in records {
        if !write_record_frames(&mut transport, kind, &record, shutdown)? {
            return Ok(false);
        }
    }
    write_frame_uring(
        &mut transport,
        &kind.end(),
        shutdown,
        CONNECTION_WRITE_TIMEOUT,
    )
}

/// Stream leases in store key order without collecting or sorting the full
/// listing. Each page is fetched under the server state lock, then sent after
/// releasing it, so DHCP packet handling stays responsive and peak memory is
/// bounded by one page.
fn serve_lease_listing(
    stream: &mut UnixStream,
    server: &Mutex<DhcpServer>,
    shutdown: &AtomicBool,
) -> Result<bool> {
    let mut scan = LeaseScan::new();
    let mut transport = ControlSocketUring::new(stream.as_raw_fd())?;
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let (page, done) = {
            let guard = server
                .lock()
                .map_err(|_| Error::control("server state lock is poisoned"))?;
            let page = guard.coordinator().lease_page(&mut scan, LEASE_SCAN_PAGE);
            (page, scan.is_done())
        };
        let page = match page {
            Ok(page) => page,
            Err(error) => {
                write_frame(
                    stream,
                    &Response::Error {
                        message: error.to_string(),
                    },
                )?;
                return Ok(false);
            }
        };
        if page.is_empty() {
            break;
        }
        for record in page {
            if !write_record_frames(&mut transport, ListingKind::Leases, &record, shutdown)? {
                return Ok(false);
            }
        }
        if done {
            break;
        }
    }
    write_frame_uring(
        &mut transport,
        &Response::LeasesEnd,
        shutdown,
        CONNECTION_WRITE_TIMEOUT,
    )
}

fn write_record_frames<T: Serialize>(
    transport: &mut ControlSocketUring,
    kind: ListingKind,
    record: &T,
    shutdown: &AtomicBool,
) -> Result<bool> {
    let encoded = postcard::to_allocvec(record).map_err(|error| {
        Error::control(format!("failed to encode {} record: {error}", kind.name()))
    })?;
    let mut chunks = encoded.chunks(MAX_RECORD_CHUNK_LEN).peekable();
    while let Some(bytes) = chunks.next() {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let response = kind.chunk(chunks.peek().is_none(), bytes.to_vec());
        if !write_frame_uring(transport, &response, shutdown, CONNECTION_WRITE_TIMEOUT)? {
            // A closed client or daemon shutdown cancels the transfer.
            return Ok(false);
        }
    }
    Ok(true)
}

fn handle_request(server: &Mutex<DhcpServer>, request: Request) -> Response {
    if let Request::Hello { protocol } = request {
        if protocol != PROTOCOL_VERSION {
            return Response::Error {
                message: format!(
                    "control protocol mismatch: dhxtool speaks {protocol}, dhxpro speaks \
                     {PROTOCOL_VERSION}; install matching dhxpro and dhxtool binaries"
                ),
            };
        }
        return Response::Hello {
            protocol: PROTOCOL_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
        };
    }

    let Ok(mut guard) = server.lock() else {
        return Response::Error {
            message: "server state lock is poisoned".to_string(),
        };
    };
    let server = &mut *guard;
    match request {
        Request::Status => status_response(server),
        other => admin_response(server, other),
    }
}

fn status_response(server: &mut DhcpServer) -> Response {
    let config = server.config();
    let coordinator = server.coordinator();
    let result = (|| -> Result<StatusReport> {
        // Resolve relative paths in the daemon's working directory, not the client's.
        let store_path = std::path::absolute(&config.storage.path)?;
        let store_path = store_path
            .to_str()
            .ok_or_else(|| Error::control("absolute store path is not valid UTF-8"))?;
        Ok(StatusReport {
            pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            protocol: PROTOCOL_VERSION,
            store_path: store_path.to_owned(),
            store_healthy: coordinator.is_healthy(),
            store_health: coordinator.health().message().map(str::to_string),
            reservations: u64::try_from(coordinator.reservations()?.len()).unwrap_or(u64::MAX),
            leases: u64::try_from(coordinator.leases()?.len()).unwrap_or(u64::MAX),
            ip_owners: u64::try_from(coordinator.owners()?.len()).unwrap_or(u64::MAX),
            subnets: u64::try_from(config.subnets.len()).unwrap_or(u64::MAX),
        })
    })();
    match result {
        Ok(status) => Response::Status(status),
        Err(error) => Response::Error {
            message: error.to_string(),
        },
    }
}

fn admin_response(server: &mut DhcpServer, request: Request) -> Response {
    let (coordinator, config, now) = server.admin_parts();
    let result = match request {
        Request::AddReservation {
            mac,
            subnet,
            ip,
            hostname,
        } => admin::add(
            coordinator,
            config,
            mac,
            &subnet,
            ip,
            hostname.as_deref(),
            now,
        )
        .map(|_| Response::Ok),
        Request::UpdateReservation {
            mac,
            subnet,
            ip,
            hostname,
        } => admin::update(coordinator, config, mac, &subnet, ip, hostname, now)
            .map(|_| Response::Ok),
        Request::EnableReservation { mac, subnet } => {
            admin::enable(coordinator, config, mac, &subnet, now).map(|_| Response::Ok)
        }
        Request::DisableReservation { mac, subnet } => {
            admin::disable(coordinator, mac, &subnet, now).map(|_| Response::Ok)
        }
        Request::RemoveReservation { mac, subnet } => {
            admin::remove(coordinator, mac, &subnet, now).map(|_| Response::Ok)
        }
        Request::Hello { .. }
        | Request::Status
        | Request::ListReservations
        | Request::ListLeases => Err(Error::control_protocol(
            "request was handled on the wrong path".to_string(),
        )),
    };
    match result {
        Ok(response) => response,
        Err(error) => Response::Error {
            message: error.to_string(),
        },
    }
}

/// `dhxtool`-side connection to the daemon.
#[derive(Debug)]
pub struct ControlClient {
    stream: UnixStream,
    server_version: String,
}

// An unfinished stream leaves the connection out of sync, even if the
// visitor exits by unwinding. Shutdown notifies the peer immediately.
struct StreamSession<'a> {
    stream: &'a UnixStream,
    complete: bool,
}

impl Drop for StreamSession<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }
}

impl ControlClient {
    /// Connect and perform the protocol handshake.
    ///
    /// # Errors
    ///
    /// Returns an error when the socket cannot be connected to or the
    /// handshake fails.
    pub fn connect(socket_path: &Path) -> Result<Self> {
        let stream = UnixStream::connect(socket_path).map_err(|error| {
            Error::control(format!(
                "failed to connect to control socket {}: {error}",
                socket_path.display()
            ))
        })?;
        Self::from_stream(stream)
    }

    /// Connect only if a daemon is listening. A missing or stale socket is
    /// reported as `None`; any other failure is an error so `dhxtool` never
    /// silently falls back to opening a store that a live daemon owns.
    ///
    /// # Errors
    ///
    /// Returns an error when the path exists but is not a Unix socket, or the
    /// handshake fails.
    pub fn connect_if_running(socket_path: &Path) -> Result<Option<Self>> {
        match fs::symlink_metadata(socket_path) {
            Ok(metadata) if !metadata.file_type().is_socket() => {
                return Err(Error::control(format!(
                    "control socket path {} exists and is not a Unix socket",
                    socket_path.display()
                )))
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(Error::control(format!(
                    "cannot inspect control socket path {}: {error}",
                    socket_path.display()
                )))
            }
        }

        match UnixStream::connect(socket_path) {
            Ok(stream) => Self::from_stream(stream).map(Some),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(Error::control(format!(
                "control socket {} exists but cannot be opened: {error}",
                socket_path.display()
            ))),
        }
    }

    fn from_stream(stream: UnixStream) -> Result<Self> {
        stream
            .set_read_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(|error| {
                Error::control(format!("failed to set control read timeout: {error}"))
            })?;
        stream
            .set_write_timeout(Some(CLIENT_IO_TIMEOUT))
            .map_err(|error| {
                Error::control(format!("failed to set control write timeout: {error}"))
            })?;

        let mut client = Self {
            stream,
            server_version: String::new(),
        };
        match client.call(&Request::Hello {
            protocol: PROTOCOL_VERSION,
        })? {
            Response::Hello {
                protocol, version, ..
            } => {
                if protocol != PROTOCOL_VERSION {
                    return Err(Error::control_protocol(format!(
                        "dhxpro speaks control protocol {protocol}, dhxtool speaks \
                         {PROTOCOL_VERSION}; install matching binaries"
                    )));
                }
                client.server_version = version;
                Ok(client)
            }
            Response::Error { message } => Err(Error::Remote(message)),
            other => Err(Error::control_protocol(format!(
                "unexpected handshake response: {other:?}"
            ))),
        }
    }

    /// Version string reported by the daemon during the handshake.
    pub fn server_version(&self) -> &str {
        &self.server_version
    }

    /// Exchange one frame without interpreting a [`Response::Error`].
    /// Use [`Self::list_reservations`] or [`Self::list_leases`] for streamed
    /// listings.
    ///
    /// # Errors
    ///
    /// Returns an error when the exchange fails.
    pub fn call(&mut self, request: &Request) -> Result<Response> {
        if matches!(request, Request::ListReservations | Request::ListLeases) {
            return Err(Error::control_protocol(
                "use stream_reservations or stream_leases to consume streamed replies incrementally",
            ));
        }
        write_frame(&mut self.stream, request)?;
        self.read_response()
    }

    fn read_response(&mut self) -> Result<Response> {
        read_frame(&mut self.stream)?.ok_or_else(|| {
            Error::control_protocol("dhxpro closed the control connection without a response")
        })
    }

    /// Send one request and turn a remote error into [`Error::Remote`].
    ///
    /// # Errors
    ///
    /// Returns an error when the exchange fails or the daemon reports one.
    pub fn request(&mut self, request: &Request) -> Result<Response> {
        match self.call(request)? {
            Response::Error { message } => Err(Error::Remote(message)),
            response => Ok(response),
        }
    }

    /// Read the complete, sorted reservation snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream fails.
    pub fn list_reservations(&mut self) -> Result<Vec<ReservationRecord>> {
        let mut records = Vec::new();
        self.stream_reservations(|record| {
            records.push(record);
            Ok(())
        })?;
        Ok(records)
    }

    /// Receive reservation records incrementally. The callback runs once per
    /// complete record, so callers do not need to buffer the complete listing.
    /// Returning an error closes the socket, which tells dhxpro to stop sending.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream fails.
    pub fn stream_reservations(
        &mut self,
        on_record: impl FnMut(ReservationRecord) -> Result<()>,
    ) -> Result<()> {
        self.stream_reservations_cancellable(&AtomicBool::new(false), on_record)
    }

    /// Like [`Self::stream_reservations`], with a flag the caller can set to
    /// interrupt socket I/O. The callback can also check the flag if it blocks.
    /// This method does not install process signal handlers.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream fails.
    pub fn stream_reservations_cancellable(
        &mut self,
        cancelled: &AtomicBool,
        on_record: impl FnMut(ReservationRecord) -> Result<()>,
    ) -> Result<()> {
        self.stream_records(ListingKind::Reservations, cancelled, on_record)
    }

    /// Read the complete lease listing in store key order.
    ///
    /// This convenience buffers every record. Use [`Self::stream_leases`] to
    /// render incrementally without collecting the listing.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream fails.
    pub fn list_leases(&mut self) -> Result<Vec<LeaseRecord>> {
        let mut records = Vec::new();
        self.stream_leases(|record| {
            records.push(record);
            Ok(())
        })?;
        Ok(records)
    }

    /// Receive lease records incrementally in store key order. The callback
    /// runs once per complete record, so callers do not need to buffer the
    /// complete listing. Returning an error closes the socket, which tells
    /// dhxpro to stop sending.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream fails.
    pub fn stream_leases(
        &mut self,
        on_record: impl FnMut(LeaseRecord) -> Result<()>,
    ) -> Result<()> {
        self.stream_leases_cancellable(&AtomicBool::new(false), on_record)
    }

    /// Like [`Self::stream_leases`], with a flag the caller can set to interrupt
    /// socket I/O. The callback can also check the flag if it blocks. This
    /// method does not install process signal handlers.
    ///
    /// # Errors
    ///
    /// Returns an error when the stream fails.
    pub fn stream_leases_cancellable(
        &mut self,
        cancelled: &AtomicBool,
        on_record: impl FnMut(LeaseRecord) -> Result<()>,
    ) -> Result<()> {
        self.stream_records(ListingKind::Leases, cancelled, on_record)
    }

    fn stream_records<T: DeserializeOwned>(
        &mut self,
        kind: ListingKind,
        cancelled: &AtomicBool,
        mut on_record: impl FnMut(T) -> Result<()>,
    ) -> Result<()> {
        let mut session = StreamSession {
            stream: &self.stream,
            complete: false,
        };
        if cancelled.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        let mut transport = ControlSocketUring::new(session.stream.as_raw_fd())?;
        if !write_frame_uring(
            &mut transport,
            &kind.request(),
            cancelled,
            CLIENT_IO_TIMEOUT,
        )? {
            if cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            return Err(Error::control_protocol(format!(
                "control connection closed while requesting {} streaming",
                kind.name()
            )));
        }
        let mut pending = Vec::new();
        loop {
            let response = read_frame_uring(&mut transport, cancelled)?.ok_or_else(|| {
                Error::control_protocol(format!(
                    "dhxpro closed the control connection during {} streaming",
                    kind.name()
                ))
            })?;
            match response {
                Response::ReservationChunk {
                    end_of_record,
                    bytes,
                } if kind == ListingKind::Reservations && !bytes.is_empty() => {
                    pending.extend_from_slice(&bytes);
                    if end_of_record {
                        let record = decode_frame(&pending)?;
                        pending.clear();
                        on_record(record)?;
                    }
                }
                Response::LeaseChunk {
                    end_of_record,
                    bytes,
                } if kind == ListingKind::Leases && !bytes.is_empty() => {
                    pending.extend_from_slice(&bytes);
                    if end_of_record {
                        let record = decode_frame(&pending)?;
                        pending.clear();
                        on_record(record)?;
                    }
                }
                Response::ReservationsEnd
                    if kind == ListingKind::Reservations && pending.is_empty() =>
                {
                    session.complete = true;
                    return Ok(());
                }
                Response::LeasesEnd if kind == ListingKind::Leases && pending.is_empty() => {
                    session.complete = true;
                    return Ok(());
                }
                Response::Error { message } => return Err(Error::Remote(message)),
                _ => {
                    return Err(Error::control_protocol(format!(
                        "invalid {} stream response",
                        kind.name()
                    )))
                }
            }
        }
    }
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let payload = postcard::to_allocvec(value)
        .map_err(|error| Error::control(format!("failed to encode control message: {error}")))?;
    if payload.is_empty() || payload.len() > MAX_FRAME_LEN {
        return Err(Error::control(format!(
            "control frame is {} bytes (allowed 1..={MAX_FRAME_LEN})",
            payload.len()
        )));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| Error::control("control frame length does not fit in u32".to_string()))?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    writer.write_all(&encode_frame(value)?)?;
    writer.flush()?;
    Ok(())
}

fn write_frame_uring<T: Serialize>(
    writer: &mut ControlSocketUring,
    value: &T,
    shutdown: &AtomicBool,
    limit: Duration,
) -> Result<bool> {
    writer.send_all(encode_frame(value)?, shutdown, limit)
}

fn read_frame_uring<T: DeserializeOwned>(
    reader: &mut ControlSocketUring,
    cancelled: &AtomicBool,
) -> Result<Option<T>> {
    let mut inactivity = Inactivity::new(CLIENT_IO_TIMEOUT);
    let Some(length_bytes) = reader.recv_exact(4, cancelled, &mut inactivity)? else {
        return Ok(None);
    };
    let length_prefix: [u8; 4] = length_bytes.try_into().map_err(|_| {
        Error::control_protocol("control frame length prefix must be four bytes".to_string())
    })?;
    let length = usize::try_from(u32::from_be_bytes(length_prefix)).unwrap_or(usize::MAX);
    if length == 0 || length > MAX_FRAME_LEN {
        return Err(Error::control_protocol(format!(
            "control frame length {length} is outside 1..={MAX_FRAME_LEN}"
        )));
    }
    let payload = reader
        .recv_exact(length, cancelled, &mut inactivity)?
        .ok_or_else(|| {
            Error::control_protocol("control connection closed in the middle of a frame")
        })?;
    decode_frame(&payload).map(Some)
}

fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>> {
    let mut length_bytes = [0u8; 4];
    if !read_exact_or_eof(reader, &mut length_bytes)? {
        return Ok(None);
    }
    let length = usize::try_from(u32::from_be_bytes(length_bytes)).unwrap_or(usize::MAX);
    if length == 0 || length > MAX_FRAME_LEN {
        return Err(Error::control_protocol(format!(
            "control frame length {length} is outside 1..={MAX_FRAME_LEN}"
        )));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload)?;
    decode_frame(&payload).map(Some)
}

fn decode_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    let (value, rest) = postcard::take_from_bytes::<T>(payload)
        .map_err(|error| Error::control_protocol(format!("malformed control message: {error}")))?;
    if !rest.is_empty() {
        return Err(Error::control_protocol(format!(
            "malformed control message: {} trailing byte(s)",
            rest.len()
        )));
    }
    Ok(value)
}

/// Read exactly `buffer.len()` bytes, returning `false` only when the stream
/// ended before the first byte.
fn read_exact_or_eof<R: Read>(reader: &mut R, buffer: &mut [u8]) -> Result<bool> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(false),
            Ok(0) => {
                return Err(Error::control_protocol(
                    "control connection closed in the middle of a frame".to_string(),
                ))
            }
            Ok(count) => filled += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Io(error)),
        }
    }
    Ok(true)
}

/// Buffered frame reader that survives short read timeouts while retaining
/// partial data and notices daemon shutdown between reads.
#[derive(Default)]
struct FrameReader {
    buffer: Vec<u8>,
}

impl FrameReader {
    fn next<T: DeserializeOwned>(
        &mut self,
        stream: &mut UnixStream,
        shutdown: &AtomicBool,
    ) -> Result<Option<T>> {
        let deadline = Instant::now() + REQUEST_FRAME_TIMEOUT;
        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(None);
            }
            if Instant::now() >= deadline {
                return Err(Error::control(
                    "timed out waiting for a complete control request",
                ));
            }

            if self.buffer.len() >= 4 {
                let length = u32::from_be_bytes([
                    self.buffer[0],
                    self.buffer[1],
                    self.buffer[2],
                    self.buffer[3],
                ]);
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                if length == 0 || length > MAX_FRAME_LEN {
                    return Err(Error::control_protocol(format!(
                        "control frame length {length} is outside 1..={MAX_FRAME_LEN}"
                    )));
                }
                if self.buffer.len() >= 4 + length {
                    let payload = self.buffer[4..4 + length].to_vec();
                    self.buffer.drain(..4 + length);
                    return decode_frame(&payload).map(Some);
                }
            }

            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => return Ok(None),
                Ok(count) => self.buffer.extend_from_slice(&chunk[..count]),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => {
                    return Err(Error::control(format!(
                        "failed to read control request: {error}"
                    )))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::keys;
    use crate::model::{encode_record, JournalOp, LeaseEntry, LeaseState};
    use crate::storage::{Clock, StateCoordinator};
    use std::sync::Mutex;

    fn test_server() -> (tempfile::TempDir, PathBuf, Arc<Mutex<DhcpServer>>) {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("state.feox");
        let socket = dir.path().join("control.sock");
        let yaml = crate::config::example_config()
            .replacen(
                "storage:\n",
                &format!("control_socket: {socket:?}\nstorage:\n"),
                1,
            )
            .replacen("/var/lib/dhxpro/state.feox", store.to_str().unwrap(), 1);
        let config = Config::parse_str(&yaml).unwrap();
        let socket = config.control_socket_path();
        let coordinator = StateCoordinator::open_memory().unwrap();
        let server = DhcpServer::with_store(config, coordinator, Clock::manual(1000)).unwrap();
        (dir, socket, Arc::new(Mutex::new(server)))
    }

    fn call(client: &mut ControlClient, request: &Request) -> Response {
        client.call(request).unwrap()
    }

    fn reservations(client: &mut ControlClient) -> Vec<ReservationRecord> {
        client.list_reservations().unwrap()
    }

    fn leases(client: &mut ControlClient) -> Vec<LeaseRecord> {
        client.list_leases().unwrap()
    }

    fn lease_entry(subnet: &str, ip: Ipv4Addr, hostname: Option<String>) -> LeaseEntry {
        LeaseEntry {
            subnet_id: subnet.to_string(),
            ip,
            client_id: None,
            hostname,
            state: LeaseState::Active,
            lease_started_at: 1000,
            lease_expires_at: 4600,
            offer_expires_at: 0,
            declined_until: 0,
            generation: 1,
            updated_at: 1000,
        }
    }

    #[test]
    fn frames_round_trip_over_a_unix_stream() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let request = Request::AddReservation {
            mac: MacAddr::parse("aabbccddeeff").unwrap(),
            subnet: "lan".to_string(),
            ip: Ipv4Addr::new(192, 168, 1, 111),
            hostname: Some("printer".to_string()),
        };
        write_frame(&mut writer, &request).unwrap();
        let decoded: Request = read_frame(&mut reader).unwrap().unwrap();
        assert_eq!(decoded, request);
    }

    #[test]
    fn oversized_and_zero_length_frames_are_rejected() {
        for length in [0u32, u32::try_from(MAX_FRAME_LEN).unwrap_or(u32::MAX) + 1] {
            let (mut writer, mut reader) = UnixStream::pair().unwrap();
            writer.write_all(&length.to_be_bytes()).unwrap();
            let error = read_frame::<_, Request>(&mut reader).unwrap_err();
            assert!(matches!(error, Error::ControlProtocol(_)), "{error}");
        }
    }

    #[test]
    fn frames_with_trailing_bytes_are_rejected() {
        let mut payload = postcard::to_allocvec(&Request::Status).unwrap();
        payload.push(0);
        let error = decode_frame::<Request>(&payload).unwrap_err();
        assert!(matches!(error, Error::ControlProtocol(_)), "{error}");
    }

    #[test]
    fn peer_credentials_require_the_service_uid() {
        let (stream, _peer) = UnixStream::pair().unwrap();
        // SAFETY: `geteuid` has no preconditions and reads no process memory.
        let uid = unsafe { libc::geteuid() };
        authenticate_peer(&stream, uid).unwrap();
        assert!(authenticate_peer(&stream, uid ^ 1).is_err());
    }

    #[test]
    fn incomplete_request_does_not_block_the_next_client() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(server).unwrap();
        let mut idle = ControlClient::connect(&socket).unwrap();
        idle.stream.write_all(&[0]).unwrap();

        let mut next = UnixStream::connect(&socket).unwrap();
        next.set_read_timeout(Some(REQUEST_FRAME_TIMEOUT + Duration::from_secs(2)))
            .unwrap();
        write_frame(
            &mut next,
            &Request::Hello {
                protocol: PROTOCOL_VERSION,
            },
        )
        .unwrap();
        assert!(matches!(
            read_frame::<_, Response>(&mut next).unwrap(),
            Some(Response::Hello { .. })
        ));
    }

    #[test]
    fn lists_multi_frame_snapshots_in_mac_order() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(server).unwrap();
        let mut client = ControlClient::connect(&socket).unwrap();
        let first = MacAddr::parse("aabbccddee01").unwrap();
        let second = MacAddr::parse("aabbccddee02").unwrap();
        // The two entries for `first` fill one journal value, leaving less
        // space than the wire chunk header needs.
        let hostname = "x".repeat(crate::model::MAX_JOURNAL_VALUE_LEN / 2 - 28);
        for (mac, subnet, ip) in [
            (second, "lan", Ipv4Addr::new(192, 168, 1, 112)),
            (first, "lan", Ipv4Addr::new(192, 168, 1, 111)),
            (first, "guest", Ipv4Addr::new(10, 20, 0, 111)),
        ] {
            assert_eq!(
                call(
                    &mut client,
                    &Request::AddReservation {
                        mac,
                        subnet: subnet.to_string(),
                        ip,
                        hostname: Some(hostname.clone()),
                    }
                ),
                Response::Ok
            );
        }

        let records = reservations(&mut client);
        assert!(postcard::to_allocvec(&records[0]).unwrap().len() > MAX_RECORD_CHUNK_LEN);
        assert_eq!(
            records.iter().map(|record| record.mac).collect::<Vec<_>>(),
            [first, second]
        );
        assert_eq!(records[0].entries_by_subnet.len(), 2);
        assert_eq!(records[1].entries_by_subnet.len(), 1);
        for entry in records
            .iter()
            .flat_map(|record| record.entries_by_subnet.values())
        {
            assert_eq!(entry.hostname.as_deref(), Some(hostname.as_str()));
        }
        assert!(matches!(
            call(&mut client, &Request::Status),
            Response::Status(_)
        ));
    }

    #[test]
    fn streams_multi_frame_lease_records_in_store_order() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(Arc::clone(&server)).unwrap();
        let first = MacAddr::parse("aabbccddee01").unwrap();
        let second = MacAddr::parse("aabbccddee02").unwrap();
        // The two entries for `first` fill one journal value, leaving less
        // space than the wire chunk header needs.
        let hostname = "x".repeat(crate::model::MAX_JOURNAL_VALUE_LEN / 2 - 34);
        {
            let mut guard = server.lock().unwrap();
            let (coordinator, _, now) = guard.admin_parts();
            for (mac, entries) in [
                (second, vec![("lan", Ipv4Addr::new(192, 168, 1, 112))]),
                (
                    first,
                    vec![
                        ("lan", Ipv4Addr::new(192, 168, 1, 111)),
                        ("guest", Ipv4Addr::new(10, 20, 0, 111)),
                    ],
                ),
            ] {
                let mut record = LeaseRecord {
                    mac,
                    ..Default::default()
                };
                for (subnet, ip) in entries {
                    record.entries_by_subnet.insert(
                        subnet.to_string(),
                        lease_entry(subnet, ip, Some(hostname.clone())),
                    );
                }
                coordinator
                    .apply(
                        vec![JournalOp::put(
                            keys::lease_key(mac),
                            encode_record(&record).unwrap(),
                        )],
                        now,
                    )
                    .unwrap();
            }
        }

        let mut client = ControlClient::connect(&socket).unwrap();
        let records = leases(&mut client);
        assert!(postcard::to_allocvec(&records[0]).unwrap().len() > MAX_RECORD_CHUNK_LEN);
        assert_eq!(
            records.iter().map(|record| record.mac).collect::<Vec<_>>(),
            [first, second]
        );
        assert_eq!(records[0].entries_by_subnet.len(), 2);
        assert_eq!(records[1].entries_by_subnet.len(), 1);
        for entry in records
            .iter()
            .flat_map(|record| record.entries_by_subnet.values())
        {
            assert_eq!(entry.hostname.as_deref(), Some(hostname.as_str()));
        }
        assert!(matches!(
            call(&mut client, &Request::Status),
            Response::Status(_)
        ));
    }

    #[test]
    fn streams_all_lease_pages_in_store_order() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(Arc::clone(&server)).unwrap();
        let total = LEASE_SCAN_PAGE + 3;
        let mut expected = Vec::with_capacity(total);
        {
            let mut guard = server.lock().unwrap();
            let (coordinator, _, now) = guard.admin_parts();
            for index in 0..total {
                let index = u8::try_from(index).unwrap();
                let mac = MacAddr::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, index]);
                let ip = Ipv4Addr::new(192, 168, 1, 100 + index);
                let mut record = LeaseRecord {
                    mac,
                    ..Default::default()
                };
                record
                    .entries_by_subnet
                    .insert("lan".to_string(), lease_entry("lan", ip, None));
                coordinator
                    .apply(
                        vec![JournalOp::put(
                            keys::lease_key(mac),
                            encode_record(&record).unwrap(),
                        )],
                        now,
                    )
                    .unwrap();
                expected.push(mac);
            }
        }

        let mut client = ControlClient::connect(&socket).unwrap();
        let mut streamed = Vec::with_capacity(total);
        client
            .stream_leases(|record| {
                streamed.push(record.mac);
                Ok(())
            })
            .unwrap();
        assert_eq!(streamed, expected);
        assert!(streamed.len() > LEASE_SCAN_PAGE);
        assert!(matches!(
            call(&mut client, &Request::Status),
            Response::Status(_)
        ));
    }

    #[test]
    fn cancelling_a_reservation_stream_closes_the_socket_and_keeps_server_available() {
        assert_abandoned_listing_closes_socket(ListingKind::Reservations, false);
    }

    #[test]
    fn unwinding_a_reservation_visitor_closes_the_socket() {
        assert_abandoned_listing_closes_socket(ListingKind::Reservations, true);
    }

    #[test]
    fn cancelling_a_lease_stream_closes_the_socket_and_keeps_server_available() {
        assert_abandoned_listing_closes_socket(ListingKind::Leases, false);
    }

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "test helper switch; two wrappers would hide that only one flag varies"
    )]
    fn assert_abandoned_listing_closes_socket(kind: ListingKind, panic_in_visitor: bool) {
        let (_dir, socket, server) = test_server();
        let listener = UnixListener::bind(&socket).unwrap();
        let (eof_tx, eof_rx) = std::sync::mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                let (mut peer, _) = listener.accept().unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let hello = read_frame::<_, Request>(&mut peer).unwrap().unwrap();
                assert!(matches!(hello, Request::Hello { .. }));
                write_frame(&mut peer, &handle_request(&server, hello)).unwrap();
                assert_eq!(
                    read_frame::<_, Request>(&mut peer).unwrap(),
                    Some(kind.request())
                );
                let bytes = match kind {
                    ListingKind::Reservations => {
                        postcard::to_allocvec(&ReservationRecord::default()).unwrap()
                    }
                    ListingKind::Leases => postcard::to_allocvec(&LeaseRecord::default()).unwrap(),
                };
                write_frame(&mut peer, &kind.chunk(true, bytes)).unwrap();

                let eof = peer.read(&mut [0]);
                let saw_eof = matches!(eof, Ok(0));
                eof_tx.send(saw_eof).unwrap();
                assert!(saw_eof, "expected EOF, got {eof:?}");
                let (next, _) = listener.accept().unwrap();
                serve_connection(next, &server, &AtomicBool::new(false)).unwrap();
            });

            let mut client = ControlClient::connect(&socket).unwrap();
            if panic_in_visitor {
                let result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match kind {
                        ListingKind::Reservations => {
                            client
                                .stream_reservations(|_| panic!("visitor unwound"))
                                .unwrap();
                        }
                        ListingKind::Leases => {
                            client.stream_leases(|_| panic!("visitor unwound")).unwrap();
                        }
                    }));
                assert!(result.is_err());
            } else {
                let error = match kind {
                    ListingKind::Reservations => client
                        .stream_reservations(|_| Err(Error::Cancelled))
                        .unwrap_err(),
                    ListingKind::Leases => {
                        client.stream_leases(|_| Err(Error::Cancelled)).unwrap_err()
                    }
                };
                assert!(matches!(error, Error::Cancelled), "{error}");
            }
            assert!(eof_rx.recv_timeout(Duration::from_secs(3)).unwrap());

            let mut next = ControlClient::connect(&socket).unwrap();
            assert!(matches!(
                next.request(&Request::Status).unwrap(),
                Response::Status(_)
            ));
            drop(client);
        });
    }

    #[test]
    fn control_server_performs_reservation_management() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(Arc::clone(&server)).unwrap();
        let mut client = ControlClient::connect(&socket).unwrap();
        assert_eq!(client.server_version(), env!("CARGO_PKG_VERSION"));
        assert_eq!(reservations(&mut client), []);
        assert_eq!(leases(&mut client), []);

        let mac = MacAddr::parse("aabbccddee01").unwrap();
        assert_eq!(
            call(
                &mut client,
                &Request::AddReservation {
                    mac,
                    subnet: "lan".to_string(),
                    ip: Ipv4Addr::new(192, 168, 1, 111),
                    hostname: Some("printer".to_string()),
                }
            ),
            Response::Ok
        );
        let records = reservations(&mut client);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].entries_by_subnet["lan"].ip,
            Ipv4Addr::new(192, 168, 1, 111)
        );
        assert!(server
            .lock()
            .unwrap()
            .coordinator()
            .reservation(mac)
            .unwrap()
            .is_some());

        assert_eq!(
            call(
                &mut client,
                &Request::DisableReservation {
                    mac,
                    subnet: "lan".to_string(),
                }
            ),
            Response::Ok
        );
        assert!(!reservations(&mut client)[0].entries_by_subnet["lan"].enabled);
        assert_eq!(
            call(
                &mut client,
                &Request::RemoveReservation {
                    mac,
                    subnet: "lan".to_string(),
                }
            ),
            Response::Ok
        );
        assert_eq!(reservations(&mut client), []);
    }

    #[test]
    fn remote_validation_errors_keep_their_message() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(server).unwrap();
        let mut client = ControlClient::connect(&socket).unwrap();
        let error = client
            .request(&Request::AddReservation {
                mac: MacAddr::parse("aabbccddee01").unwrap(),
                subnet: "lan".to_string(),
                ip: Ipv4Addr::new(10, 0, 0, 5),
                hostname: None,
            })
            .unwrap_err();
        assert!(matches!(error, Error::Remote(_)), "{error}");
        assert!(error
            .to_string()
            .contains("not a valid reservation address"));
    }

    #[test]
    fn status_reports_health_and_counts() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(server).unwrap();
        let mut client = ControlClient::connect(&socket).unwrap();
        match call(&mut client, &Request::Status) {
            Response::Status(status) => {
                assert_eq!(status.pid, std::process::id());
                assert_eq!(status.protocol, PROTOCOL_VERSION);
                assert!(status.store_healthy);
                assert_eq!(status.reservations, 0);
                assert_eq!(status.leases, 0);
                assert_eq!(status.subnets, 2);
            }
            other => panic!("expected status, got {other:?}"),
        }
    }

    #[test]
    fn wrong_protocol_version_is_rejected() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(server).unwrap();
        let mut stream = UnixStream::connect(&socket).unwrap();
        write_frame(
            &mut stream,
            &Request::Hello {
                protocol: PROTOCOL_VERSION - 1,
            },
        )
        .unwrap();
        match read_frame::<_, Response>(&mut stream).unwrap().unwrap() {
            Response::Error { message } => assert!(message.contains("protocol mismatch")),
            other => panic!("expected protocol error, got {other:?}"),
        }
    }

    #[test]
    fn stale_socket_is_replaced_and_live_socket_is_refused() {
        let (_dir, socket, server) = test_server();
        // A socket file without a listener stands in for a crashed daemon.
        let stale = UnixListener::bind(&socket).unwrap();
        drop(stale);
        assert!(socket.exists());

        let control = ControlServer::start(Arc::clone(&server)).unwrap();
        assert_eq!(control.socket_path(), socket);
        match ControlServer::start(server) {
            Ok(_) => panic!("a second control server claimed a live socket"),
            Err(error) => assert!(matches!(error, Error::Control(_)), "{error}"),
        }
    }

    #[test]
    fn control_socket_is_private_to_the_service_account() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(server).unwrap();
        let mode = fs::metadata(&socket).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn dropping_the_server_removes_the_socket() {
        let (_dir, socket, server) = test_server();
        let control = ControlServer::start(server).unwrap();
        assert!(socket.exists());
        drop(control);
        assert!(!socket.exists());
        assert!(ControlClient::connect_if_running(&socket)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_regular_file_is_not_treated_as_a_running_service() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        fs::write(&path, b"not a socket").unwrap();
        let Err(error) = ControlClient::connect_if_running(&path) else {
            panic!("a regular file was treated as a running service")
        };
        assert!(matches!(error, Error::Control(_)), "{error}");
    }

    #[test]
    fn a_regular_file_is_never_removed() {
        let (_dir, socket, server) = test_server();
        fs::write(&socket, b"do not delete me").unwrap();
        let Err(error) = ControlServer::start(server) else {
            panic!("control server replaced a regular file")
        };
        assert!(error.to_string().contains("not a Unix socket"), "{error}");
        assert_eq!(fs::read(&socket).unwrap(), b"do not delete me");
    }
}
