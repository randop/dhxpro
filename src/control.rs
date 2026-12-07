//! Local control RPC between the `dhxpro` service and `dhxtool`.
//!
//! `dhxpro` is the single writer for the FeOxDB store. Reservation management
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
//! [`DhcpServer`] the io_uring loop uses. Reservation listing sends its data
//! frames with io_uring, while the client receives and decodes them through its
//! own ring. A reservation mutation and a DHCP packet therefore never observe
//! partially applied state; the service's durable redo journal still provides
//! crash recovery.

use std::fs;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed, MaybeUninit};
use std::net::{Ipv4Addr, Shutdown};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::admin;
use crate::control_uring::ControlSocketUring;
use crate::error::{Error, Result};
use crate::mac::MacAddr;
use crate::model::ReservationRecord;
use crate::server::DhcpServer;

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
const MAX_RESERVATION_CHUNK_LEN: usize = MAX_FRAME_LEN - 5;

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

/// Set by dhxtool's SIGINT/SIGTERM handler while a reservation stream is active.
static CLIENT_STREAM_CANCELLED: AtomicBool = AtomicBool::new(false);
static CLIENT_STREAM_SIGNAL_LOCK: Mutex<()> = Mutex::new(());

extern "C" fn on_client_stream_signal(_signal: libc::c_int) {
    CLIENT_STREAM_CANCELLED.store(true, Ordering::SeqCst);
}

/// Temporarily install interrupt handlers for the online reservation stream.
/// Restoring the previous handlers keeps the library API safe for callers
/// that embed `ControlClient` in a longer-lived process.
struct ClientStreamSignalGuard {
    _lock: MutexGuard<'static, ()>,
    previous_int: libc::sigaction,
    previous_term: libc::sigaction,
}

impl ClientStreamSignalGuard {
    fn install() -> Result<Self> {
        // Signal dispositions are process-wide. Serialize active streams so
        // concurrent library callers cannot restore each other's handlers.
        let lock = CLIENT_STREAM_SIGNAL_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        CLIENT_STREAM_CANCELLED.store(false, Ordering::SeqCst);
        unsafe {
            let mut action: libc::sigaction = zeroed();
            action.sa_sigaction = on_client_stream_signal as *const () as usize;
            action.sa_flags = 0;
            libc::sigemptyset(&mut action.sa_mask);

            let mut previous_int: libc::sigaction = zeroed();
            if libc::sigaction(libc::SIGINT, &action, &mut previous_int) != 0 {
                return Err(Error::control(format!(
                    "failed to install reservation stream SIGINT handler: {}",
                    io::Error::last_os_error()
                )));
            }

            let mut previous_term: libc::sigaction = zeroed();
            if libc::sigaction(libc::SIGTERM, &action, &mut previous_term) != 0 {
                let error = io::Error::last_os_error();
                let _ = libc::sigaction(libc::SIGINT, &previous_int, std::ptr::null_mut());
                return Err(Error::control(format!(
                    "failed to install reservation stream SIGTERM handler: {error}"
                )));
            }

            Ok(Self {
                _lock: lock,
                previous_int,
                previous_term,
            })
        }
    }
}

impl Drop for ClientStreamSignalGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::sigaction(libc::SIGINT, &self.previous_int, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &self.previous_term, std::ptr::null_mut());
        }
    }
}

/// One management operation. Payload values are already validated by
/// `dhxtool` where possible and revalidated by the daemon's domain layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// Protocol handshake, always the first frame on a connection.
    Hello {
        protocol: u16,
    },
    /// Runtime health and state summary.
    Status,
    /// Stream all stored reservation records, sorted by MAC.
    ListReservations,
    AddReservation {
        mac: MacAddr,
        subnet: String,
        ip: Ipv4Addr,
        hostname: Option<String>,
    },
    /// `hostname` is `None` to keep the current value, `Some(None)` to clear
    /// it and `Some(Some(value))` to replace it.
    UpdateReservation {
        mac: MacAddr,
        subnet: String,
        ip: Ipv4Addr,
        hostname: Option<Option<String>>,
    },
    EnableReservation {
        mac: MacAddr,
        subnet: String,
    },
    DisableReservation {
        mac: MacAddr,
        subnet: String,
    },
    RemoveReservation {
        mac: MacAddr,
        subnet: String,
    },
}

/// Runtime summary returned by [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub pid: u32,
    pub version: String,
    pub protocol: u16,
    pub store_path: String,
    pub store_healthy: bool,
    pub store_health: Option<String>,
    pub reservations: u64,
    pub leases: u64,
    pub ip_owners: u64,
    pub subnets: u64,
}

/// One reply. [`Response::Error`] carries an operator-facing message from the
/// daemon; the client turns it into [`Error::Remote`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    Hello {
        protocol: u16,
        version: String,
        pid: u32,
    },
    Status(StatusReport),
    /// A fragment of one postcard-encoded reservation record.
    ReservationChunk {
        end_of_record: bool,
        bytes: Vec<u8>,
    },
    Ok,
    Error {
        message: String,
    },
    ReservationsEnd,
}

// The control thread shares the server with the io_uring loop behind a mutex.
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<DhcpServer>();
};

/// The daemon-side control listener.
///
/// Dropping it signals the background thread and removes the socket file.
pub struct ControlServer {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ControlServer {
    /// Bind the control socket and start serving requests.
    ///
    /// Any existing socket is probed first: a live listener is an error, while
    /// a stale socket left by a crashed process is replaced. Paths that are
    /// not Unix sockets are never removed.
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
            thread: Some(thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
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
    listener.set_nonblocking(true).map_err(|error| {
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
            if !serve_reservations(&mut stream, server, shutdown)? {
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
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // Linux supplies the credentials captured when the peer connected.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(Error::control(format!(
            "failed to read control peer credentials: {}",
            io::Error::last_os_error()
        )));
    }
    if len as usize != size_of::<libc::ucred>() {
        return Err(Error::control("invalid control peer credentials"));
    }
    if unsafe { credentials.assume_init() }.uid != service_uid {
        return Err(Error::control(
            "control peer UID does not match the service UID",
        ));
    }
    Ok(())
}

fn serve_reservations(
    stream: &mut UnixStream,
    server: &Mutex<DhcpServer>,
    shutdown: &AtomicBool,
) -> Result<bool> {
    let snapshot = server
        .lock()
        .map_err(|_| Error::control("server state lock is poisoned"))
        .and_then(|guard| admin::list(guard.coordinator()));
    let records = match snapshot {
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
    // socket I/O. Reservation frames themselves are sent with io_uring.
    let mut transport = ControlSocketUring::new(stream.as_raw_fd())?;
    for record in records {
        let encoded = postcard::to_allocvec(&record)
            .map_err(|error| Error::control(format!("failed to encode reservation: {error}")))?;
        let mut chunks = encoded.chunks(MAX_RESERVATION_CHUNK_LEN).peekable();
        while let Some(bytes) = chunks.next() {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let response = Response::ReservationChunk {
                end_of_record: chunks.peek().is_none(),
                bytes: bytes.to_vec(),
            };
            if !write_frame_uring(&mut transport, &response, shutdown)? {
                // A closed client or daemon shutdown cancels the transfer.
                return Ok(false);
            }
        }
    }
    write_frame_uring(&mut transport, &Response::ReservationsEnd, shutdown)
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

    let mut guard = match server.lock() {
        Ok(guard) => guard,
        Err(_) => {
            return Response::Error {
                message: "server state lock is poisoned".to_string(),
            }
        }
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
        Request::Hello { .. } | Request::Status | Request::ListReservations => Err(
            Error::control_protocol("request was handled on the wrong path".to_string()),
        ),
    };
    match result {
        Ok(response) => response,
        Err(error) => Response::Error {
            message: error.to_string(),
        },
    }
}

/// `dhxtool`-side connection to the daemon.
pub struct ControlClient {
    stream: UnixStream,
    server_version: String,
}

impl ControlClient {
    /// Connect and perform the protocol handshake.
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
    /// Use [`Self::list_reservations`] for the streamed listing.
    pub fn call(&mut self, request: &Request) -> Result<Response> {
        if *request == Request::ListReservations {
            return Err(Error::control_protocol(
                "use stream_reservations to consume streamed replies incrementally",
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
    pub fn request(&mut self, request: &Request) -> Result<Response> {
        match self.call(request)? {
            Response::Error { message } => Err(Error::Remote(message)),
            response => Ok(response),
        }
    }

    /// Read the complete, sorted reservation snapshot.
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
    pub fn stream_reservations(
        &mut self,
        mut on_record: impl FnMut(ReservationRecord) -> Result<()>,
    ) -> Result<()> {
        let _signal_guard = ClientStreamSignalGuard::install()?;
        let result = (|| {
            let mut transport = ControlSocketUring::new(self.stream.as_raw_fd())?;
            if !write_frame_uring(
                &mut transport,
                &Request::ListReservations,
                &CLIENT_STREAM_CANCELLED,
            )? {
                if CLIENT_STREAM_CANCELLED.load(Ordering::Relaxed) {
                    return Err(Error::Cancelled);
                }
                return Err(Error::control_protocol(
                    "control connection closed while requesting reservation streaming",
                ));
            }
            let mut pending = Vec::new();
            loop {
                let response = read_frame_uring(&mut transport, &CLIENT_STREAM_CANCELLED)?
                    .ok_or_else(|| {
                        Error::control_protocol(
                            "dhxpro closed the control connection during reservation streaming",
                        )
                    })?;
                match response {
                    Response::ReservationChunk {
                        end_of_record,
                        bytes,
                    } if !bytes.is_empty() => {
                        pending.extend_from_slice(&bytes);
                        if end_of_record {
                            let record = decode_frame(&pending)?;
                            pending.clear();
                            on_record(record)?;
                        }
                    }
                    Response::ReservationsEnd if pending.is_empty() => return Ok(()),
                    Response::Error { message } => return Err(Error::Remote(message)),
                    _ => {
                        return Err(Error::control_protocol(
                            "invalid reservation stream response",
                        ))
                    }
                }
            }
        })();

        if result.is_err() {
            // This is the cancellation signal seen by dhxpro: closing the
            // client endpoint makes its pending SEND complete with EPIPE or
            // ECONNRESET, so it stops producing reservation frames.
            let _ = self.stream.shutdown(Shutdown::Both);
        }
        result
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
) -> Result<bool> {
    writer.send_all(&encode_frame(value)?, shutdown)
}

fn read_frame_uring<T: DeserializeOwned>(
    reader: &mut ControlSocketUring,
    cancelled: &AtomicBool,
) -> Result<Option<T>> {
    let mut length_bytes = [0u8; 4];
    if !reader.recv_exact(&mut length_bytes, cancelled)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_FRAME_LEN {
        return Err(Error::control_protocol(format!(
            "control frame length {length} is outside 1..={MAX_FRAME_LEN}"
        )));
    }
    let mut payload = vec![0u8; length];
    if !reader.recv_exact(&mut payload, cancelled)? {
        return Err(Error::control_protocol(
            "control connection closed in the middle of a frame",
        ));
    }
    decode_frame(&payload).map(Some)
}

fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<Option<T>> {
    let mut length_bytes = [0u8; 4];
    if !read_exact_or_eof(reader, &mut length_bytes)? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(length_bytes) as usize;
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
                ]) as usize;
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
    use crate::storage::{Clock, StateCoordinator};
    use std::sync::Mutex;

    fn test_server() -> (tempfile::TempDir, PathBuf, Arc<Mutex<DhcpServer>>) {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("state.feox");
        let socket = dir.path().join("control.sock");
        let yaml = crate::config::example_config()
            .replacen(
                "storage:\n",
                &format!("control_socket: {:?}\nstorage:\n", socket),
                1,
            )
            .replacen("/var/lib/dhxpro/state.feox", store.to_str().unwrap(), 1);
        let config = Config::parse_str(&yaml).unwrap();
        let socket = config.control_socket_path();
        let coordinator = StateCoordinator::open_memory().unwrap();
        let server = DhcpServer::with_store(config, coordinator, Clock::manual(1000)).unwrap();
        (dir, socket, Arc::new(Mutex::new(server)))
    }

    fn call(client: &mut ControlClient, request: Request) -> Response {
        client.call(&request).unwrap()
    }

    fn reservations(client: &mut ControlClient) -> Vec<ReservationRecord> {
        client.list_reservations().unwrap()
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
        for length in [0u32, (MAX_FRAME_LEN as u32) + 1] {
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
                    Request::AddReservation {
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
        assert!(postcard::to_allocvec(&records[0]).unwrap().len() > MAX_RESERVATION_CHUNK_LEN);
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
            call(&mut client, Request::Status),
            Response::Status(_)
        ));
    }

    #[test]
    fn cancelling_a_reservation_stream_closes_the_socket_and_keeps_server_available() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(Arc::clone(&server)).unwrap();
        let mut client = ControlClient::connect(&socket).unwrap();
        for suffix in 1..=3 {
            let mac = MacAddr::parse(&format!("aabbccddee{suffix:02x}")).unwrap();
            assert_eq!(
                call(
                    &mut client,
                    Request::AddReservation {
                        mac,
                        subnet: "lan".to_string(),
                        ip: Ipv4Addr::new(192, 168, 1, 110 + suffix),
                        hostname: Some(format!("printer-{suffix}")),
                    }
                ),
                Response::Ok
            );
        }

        let error = client
            .stream_reservations(|_record| Err(Error::Cancelled))
            .unwrap_err();
        assert!(matches!(error, Error::Cancelled), "{error}");
        drop(client);

        // Closing an interrupted stream must release the sequential control
        // worker so another client can use the service normally.
        let mut next = ControlClient::connect(&socket).unwrap();
        assert!(matches!(
            next.request(&Request::Status).unwrap(),
            Response::Status(_)
        ));
    }

    #[test]
    fn control_server_performs_reservation_management() {
        let (_dir, socket, server) = test_server();
        let _control = ControlServer::start(Arc::clone(&server)).unwrap();
        let mut client = ControlClient::connect(&socket).unwrap();
        assert_eq!(client.server_version(), env!("CARGO_PKG_VERSION"));
        assert!(reservations(&mut client).is_empty());

        let mac = MacAddr::parse("aabbccddee01").unwrap();
        assert_eq!(
            call(
                &mut client,
                Request::AddReservation {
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
                Request::DisableReservation {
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
                Request::RemoveReservation {
                    mac,
                    subnet: "lan".to_string(),
                }
            ),
            Response::Ok
        );
        assert!(reservations(&mut client).is_empty());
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
        match call(&mut client, Request::Status) {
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
        let error = match ControlClient::connect_if_running(&path) {
            Ok(_) => panic!("a regular file was treated as a running service"),
            Err(error) => error,
        };
        assert!(matches!(error, Error::Control(_)), "{error}");
    }

    #[test]
    fn a_regular_file_is_never_removed() {
        let (_dir, socket, server) = test_server();
        fs::write(&socket, b"do not delete me").unwrap();
        let error = match ControlServer::start(server) {
            Ok(_) => panic!("control server replaced a regular file"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("not a Unix socket"), "{error}");
        assert_eq!(fs::read(&socket).unwrap(), b"do not delete me");
    }
}
