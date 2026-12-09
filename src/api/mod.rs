//! Small HTTP/1.1 management API backed exclusively by the daemon control socket.
//!
//! The API never opens FeOxDB or mutates DHCP state directly. Every operation
//! is translated to the versioned Unix-domain control protocol; record
//! listings therefore retain the control client's cancellable io_uring path.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use crate::control::{ControlClient, Request, Response};
use crate::error::{Error, Result};
use crate::mac::MacAddr;

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 8;
const READ_DEADLINE: Duration = Duration::from_secs(5);
const CONNECTION_DEADLINE: Duration = Duration::from_secs(60);
const ACCEPT_POLL: Duration = Duration::from_millis(50);

/// HTTP API listener. Dropping it closes HTTP connections and cancels listings.
pub struct ApiServer {
    address: SocketAddr,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ApiServer {
    /// Start the API when `DHXPRO_API_TOKEN` is configured.
    /// `DHXPRO_API_BIND` overrides the loopback-only default.
    pub fn start(control_socket: &Path) -> Result<Option<Self>> {
        let token = match std::env::var("DHXPRO_API_TOKEN") {
            Ok(token) if token.len() >= 32 => token,
            Ok(_) => {
                return Err(Error::control(
                    "DHXPRO_API_TOKEN must contain at least 32 bytes",
                ))
            }
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(error) => {
                return Err(Error::control(format!(
                    "cannot read DHXPRO_API_TOKEN: {error}"
                )))
            }
        };
        let bind =
            std::env::var("DHXPRO_API_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
        let address: SocketAddr = bind.parse().map_err(|error| {
            Error::control(format!("invalid DHXPRO_API_BIND {bind:?}: {error}"))
        })?;
        let listener = TcpListener::bind(address).map_err(|error| {
            Error::control(format!("failed to bind HTTP API at {address}: {error}"))
        })?;
        listener.set_nonblocking(true).map_err(Error::Io)?;
        let address = listener.local_addr().map_err(Error::Io)?;
        let control_socket = control_socket.to_path_buf();
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_shutdown = Arc::clone(&shutdown);
        let worker = thread::Builder::new()
            .name("dhxpro-http-api".to_string())
            .spawn(move || accept_loop(listener, control_socket, token, thread_shutdown))
            .map_err(|error| Error::control(format!("failed to start HTTP API thread: {error}")))?;
        Ok(Some(Self {
            address,
            shutdown,
            thread: Some(worker),
        }))
    }

    /// Bound HTTP address.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for ApiServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}

struct Connection {
    worker: JoinHandle<()>,
    stream: TcpStream,
    cancelled: Arc<AtomicBool>,
    deadline: Instant,
}

impl Connection {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

fn accept_loop(listener: TcpListener, socket: PathBuf, token: String, shutdown: Arc<AtomicBool>) {
    let mut active: Vec<Connection> = Vec::with_capacity(MAX_CONNECTIONS);
    while !shutdown.load(Ordering::Relaxed) {
        active.retain(|connection| {
            if connection.worker.is_finished() {
                return false;
            }
            if Instant::now() >= connection.deadline
                && !connection.cancelled.load(Ordering::Relaxed)
            {
                connection.cancel();
            }
            true
        });
        if active.len() == MAX_CONNECTIONS {
            thread::sleep(ACCEPT_POLL);
            continue;
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                let started = Instant::now();
                let Ok(watch_stream) = stream.try_clone() else {
                    continue;
                };
                let socket = socket.clone();
                let cancelled = Arc::new(AtomicBool::new(false));
                let stop = Arc::clone(&cancelled);
                let token = token.clone();
                if let Ok(worker) = thread::Builder::new()
                    .name("dhxpro-http-request".into())
                    .spawn(move || {
                        let _ = handle_connection(&mut stream, &socket, &token, &stop, started);
                        let _ = stream.shutdown(Shutdown::Write);
                    })
                {
                    active.push(Connection {
                        worker,
                        stream: watch_stream,
                        cancelled,
                        deadline: started + CONNECTION_DEADLINE,
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                eprintln!("dhxpro: HTTP API accept failed: {error}");
                break;
            }
        }
    }
    for connection in active {
        connection.cancel();
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    body: Vec<u8>,
}

fn handle_connection(
    stream: &mut TcpStream,
    socket: &Path,
    token: &str,
    cancelled: &AtomicBool,
    started: Instant,
) -> Result<()> {
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(Error::Io)?;
    let request = match read_request(stream, started + READ_DEADLINE) {
        Ok(request) => request,
        Err(error) => {
            let status = if matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                408
            } else {
                400
            };
            write_response(stream, status, &json!({"error": error.to_string()}))?;
            return Ok(());
        }
    };
    if cancelled.load(Ordering::Relaxed) {
        return Ok(());
    }
    let authorized = request
        .authorization
        .as_deref()
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|provided| constant_time_eq(provided.as_bytes(), token.as_bytes()));
    if !authorized {
        write_response(stream, 401, &json!({"error":"unauthorized"}))?;
        return Ok(());
    }
    let mut client = match ControlClient::connect(socket) {
        Ok(client) => client,
        Err(error) => return Ok(write_error(stream, 502, &error)?),
    };
    if cancelled.load(Ordering::Relaxed) {
        return Ok(());
    }
    if request.method == "GET" {
        let mut listing = ListingResponse::new(stream);
        let result = match request.path.as_str() {
            "/v1/reservations" => client.stream_reservations_cancellable(cancelled, |record| {
                listing.record(&record.mac, &record.entries_by_subnet)
            }),
            "/v1/leases" => client.stream_leases_cancellable(cancelled, |record| {
                listing.record(&record.mac, &record.entries_by_subnet)
            }),
            _ => {
                let (status, body) = dispatch(request, &mut client);
                return Ok(write_response(stream, status, &body)?);
            }
        };
        return listing.finish(result);
    }
    let (status, body) = dispatch(request, &mut client);
    Ok(write_response(stream, status, &body)?)
}

fn read_before(stream: &mut TcpStream, deadline: Instant, chunk: &mut [u8]) -> io::Result<usize> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request deadline exceeded",
        ));
    }
    stream.set_read_timeout(Some(remaining))?;
    let count = stream.read(chunk)?;
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "HTTP request deadline exceeded",
        ));
    }
    Ok(count)
}

fn read_request(stream: &mut TcpStream, deadline: Instant) -> io::Result<HttpRequest> {
    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 2048];
    let header_end;
    loop {
        let count = read_before(stream, deadline, &mut chunk)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP request",
            ));
        }
        bytes.extend_from_slice(&chunk[..count]);
        if bytes.len() > MAX_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request exceeds 64 KiB",
            ));
        }
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = index + 4;
            break;
        }
    }
    let headers = std::str::from_utf8(&bytes[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP headers are not UTF-8"))?;
    let mut lines = headers.split("\r\n");
    let mut request_line = lines.next().unwrap_or_default().split_whitespace();
    let method = request_line.next().unwrap_or_default().to_string();
    let path = request_line.next().unwrap_or_default().to_string();
    if method.is_empty() || path.is_empty() || request_line.next() != Some("HTTP/1.1") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP request line",
        ));
    }
    let mut content_length = 0_usize;
    let mut content_length_seen = false;
    let mut authorization = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("authorization") {
                if authorization.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Authorization header",
                    ));
                }
                authorization = Some(value.trim().to_string());
            }
            if name.eq_ignore_ascii_case("content-length") {
                if content_length_seen {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "duplicate Content-Length header",
                    ));
                }
                content_length_seen = true;
                content_length = value.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                })?;
            }
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunked transfer encoding is unsupported",
                ));
            }
        }
    }
    let request_end = header_end
        .checked_add(content_length)
        .filter(|end| *end <= MAX_REQUEST_BYTES)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "request exceeds 64 KiB"))?;
    while bytes.len() < request_end {
        let count = read_before(stream, deadline, &mut chunk)?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete HTTP body",
            ));
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    Ok(HttpRequest {
        method,
        path: path.split('?').next().unwrap_or(&path).to_string(),
        authorization,
        body: bytes[header_end..request_end].to_vec(),
    })
}

#[derive(Deserialize)]
struct ReservationInput {
    mac: String,
    subnet: String,
    ip: std::net::Ipv4Addr,
    #[serde(default)]
    hostname: Option<String>,
}
#[derive(Deserialize)]
struct ReservationUpdate {
    subnet: String,
    ip: std::net::Ipv4Addr,
    #[serde(default, deserialize_with = "deserialize_optional_hostname")]
    hostname: Option<Option<String>>,
}

fn deserialize_optional_hostname<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

fn dispatch(request: HttpRequest, client: &mut ControlClient) -> (u16, Value) {
    if request.method == "GET" && request.path == "/v1/status" {
        return match client.request(&Request::Status) {
            Ok(Response::Status(status)) => match serde_json::to_value(status) {
                Ok(body) => (200, body),
                Err(error) => (500, json!({"error": error.to_string()})),
            },
            Ok(other) => (
                502,
                json!({"error": unexpected_response(other).to_string()}),
            ),
            Err(error) => (502, json!({"error": error.to_string()})),
        };
    }
    let result = (|| -> Result<(u16, Value)> {
        let suffix = request.path.strip_prefix("/v1/reservations/");
        match (request.method.as_str(), request.path.as_str(), suffix) {
            ("GET", "/health", _) => Ok((200, json!({"status":"ok"}))),
            ("POST", "/v1/reservations", _) => {
                let input: ReservationInput = parse_body(&request.body)?;
                let mac = MacAddr::parse(&input.mac)?;
                expect_ok(client.request(&Request::AddReservation {
                    mac,
                    subnet: input.subnet,
                    ip: input.ip,
                    hostname: input.hostname,
                })?)?;
                Ok((201, json!({"result":"created"})))
            }
            ("PUT", _, Some(mac)) => {
                let mac = MacAddr::parse(&decode_segment(mac)?)?;
                let input: ReservationUpdate = parse_body(&request.body)?;
                expect_ok(client.request(&Request::UpdateReservation {
                    mac,
                    subnet: input.subnet,
                    ip: input.ip,
                    hostname: input.hostname,
                })?)?;
                Ok((200, json!({"result":"updated"})))
            }
            ("POST", _, Some(suffix)) => {
                let (mac, action) = suffix.split_once('/').ok_or_else(|| {
                    Error::control("expected /v1/reservations/{mac}/{enable|disable}")
                })?;
                let mac = MacAddr::parse(&decode_segment(mac)?)?;
                #[derive(Deserialize)]
                struct SubnetInput {
                    subnet: String,
                }
                let input: SubnetInput = parse_body(&request.body)?;
                let action = decode_segment(action)?;
                let command = match action.as_str() {
                    "enable" => Request::EnableReservation {
                        mac,
                        subnet: input.subnet,
                    },
                    "disable" => Request::DisableReservation {
                        mac,
                        subnet: input.subnet,
                    },
                    _ => return Ok((404, json!({"error":"route not found"}))),
                };
                expect_ok(client.request(&command)?)?;
                Ok((200, json!({"result": action})))
            }
            ("DELETE", _, Some(suffix)) => {
                let (mac, subnet) = suffix
                    .split_once('/')
                    .ok_or_else(|| Error::control("expected /v1/reservations/{mac}/{subnet}"))?;
                let mac = MacAddr::parse(&decode_segment(mac)?)?;
                expect_ok(client.request(&Request::RemoveReservation {
                    mac,
                    subnet: decode_segment(subnet)?,
                })?)?;
                Ok((200, json!({"result":"removed"})))
            }
            _ => Ok((404, json!({"error":"route not found"}))),
        }
    })();
    match result {
        Ok(response) => response,
        Err(error) => (400, json!({"error": error.to_string()})),
    }
}

fn decode_segment(segment: &str) -> Result<String> {
    if segment.is_empty() || segment.contains('/') {
        return Err(Error::control("invalid route parameter"));
    }
    let invalid_escape = || Error::control("invalid percent escape in route parameter");
    let mut decoded = Vec::with_capacity(segment.len());
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let mut hex = || bytes.next().and_then(|byte| char::from(byte).to_digit(16));
            let high = hex().ok_or_else(invalid_escape)?;
            let low = hex().ok_or_else(invalid_escape)?;
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).map_err(|_| Error::control("route parameter is not UTF-8"))
}

struct ListingResponse<'a, W> {
    stream: &'a mut W,
    started: bool,
}

impl<'a, W: Write> ListingResponse<'a, W> {
    fn new(stream: &'a mut W) -> Self {
        Self {
            stream,
            started: false,
        }
    }

    fn start(&mut self) -> io::Result<()> {
        // A failed header write may already have committed part of the response.
        self.started = true;
        self.stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nCache-Control: no-store\r\nWWW-Authenticate: Bearer realm=\"dhxpro\"\r\n\r\n")
    }

    fn record(&mut self, mac: &MacAddr, entries: &impl serde::Serialize) -> Result<()> {
        #[derive(serde::Serialize)]
        struct Record<'a, T> {
            mac: String,
            entries_by_subnet: &'a T,
        }

        let payload = serde_json::to_vec(&Record {
            mac: mac.to_string(),
            entries_by_subnet: entries,
        })
        .map_err(json_error)?;
        let separator = if self.started {
            b","
        } else {
            self.start()?;
            b"["
        };
        write!(self.stream, "{:X}\r\n", payload.len() + separator.len())?;
        self.stream.write_all(separator)?;
        self.stream.write_all(&payload)?;
        self.stream.write_all(b"\r\n")?;
        Ok(())
    }

    fn finish(mut self, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => {
                if self.started {
                    self.stream.write_all(b"1\r\n]\r\n")?;
                } else {
                    self.start()?;
                    self.stream.write_all(b"2\r\n[]\r\n")?;
                }
                self.stream.write_all(b"0\r\n\r\n")?;
                self.stream.flush()?;
                Ok(())
            }
            Err(error) if !self.started && !matches!(error, Error::Cancelled) => {
                Ok(write_error(self.stream, 502, &error)?)
            }
            // Leaving out the final chunk makes an interrupted response detectable.
            Err(error) => Err(error),
        }
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn parse_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T> {
    serde_json::from_slice(body).map_err(json_error)
}
fn json_error(error: serde_json::Error) -> Error {
    Error::control(format!("invalid JSON: {error}"))
}
fn unexpected_response(response: Response) -> Error {
    Error::control(format!("unexpected control response: {response:?}"))
}
fn expect_ok(response: Response) -> Result<()> {
    match response {
        Response::Ok => Ok(()),
        other => Err(unexpected_response(other)),
    }
}

fn write_error(stream: &mut impl Write, status: u16, error: &Error) -> io::Result<()> {
    write_response(stream, status, &json!({"error": error.to_string()}))
}

fn write_response(stream: &mut impl Write, status: u16, body: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        502 => "Bad Gateway",
        _ => "Internal Server Error",
    };
    write!(stream, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nWWW-Authenticate: Bearer realm=\"dhxpro\"\r\n\r\n", payload.len())?;
    stream.write_all(&payload)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_reservation_body() {
        let input: ReservationInput =
            parse_body(br#"{"mac":"aa:bb:cc:dd:ee:ff","subnet":"lan","ip":"192.0.2.2"}"#).unwrap();
        assert_eq!(input.subnet, "lan");
        assert!(input.hostname.is_none());
    }

    #[test]
    fn reads_bearer_header_and_json_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let writer = thread::spawn(move || {
            let mut client = TcpStream::connect(address).unwrap();
            client.write_all(
                b"POST /v1/reservations HTTP/1.1\r\nAuthorization: Bearer test-token\r\nContent-Length: 2\r\n\r\n{}",
            ).unwrap();
        });
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_request(&mut stream, Instant::now() + READ_DEADLINE).unwrap();
        writer.join().unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/v1/reservations");
        assert_eq!(request.authorization.as_deref(), Some("Bearer test-token"));
        assert_eq!(request.body, b"{}");
    }

    #[test]
    fn request_deadline_also_applies_to_the_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .write_all(b"POST /v1/reservations HTTP/1.1\r\nContent-Length: 2\r\n\r\n{")
            .unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let error =
            read_request(&mut stream, Instant::now() + Duration::from_millis(50)).unwrap_err();
        assert!(matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn route_parameters_decode_once_without_treating_plus_as_space() {
        assert_eq!(decode_segment("%61a%3Abb").unwrap(), "aa:bb");
        assert_eq!(decode_segment("l%61n%2D1").unwrap(), "lan-1");
        assert_eq!(decode_segment("x%252F+y").unwrap(), "x%2F+y");
        for invalid in ["lan/extra", "%", "%xx", "%ff"] {
            assert!(decode_segment(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn malformed_status_request_and_unavailable_control_have_distinct_statuses() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("missing.sock");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let token = "test-token";
        for (version, expected) in [
            ("HTTP/1.0", "400 Bad Request"),
            ("HTTP/1.1", "502 Bad Gateway"),
        ] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            write!(
                client,
                "GET /v1/status {version}\r\nAuthorization: Bearer {token}\r\n\r\n"
            )
            .unwrap();
            let (mut stream, _) = listener.accept().unwrap();
            handle_connection(
                &mut stream,
                &socket,
                token,
                &AtomicBool::new(false),
                Instant::now(),
            )
            .unwrap();
            drop(stream);
            let mut response = String::new();
            client.read_to_string(&mut response).unwrap();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}\r\n")),
                "{response}"
            );
        }
    }

    #[test]
    fn listing_terminates_only_on_success() {
        let mac = MacAddr::parse("aa:bb:cc:dd:ee:ff").unwrap();
        let entries = json!({"lan": {}});
        let mut complete = Vec::new();
        let mut listing = ListingResponse::new(&mut complete);
        listing.record(&mac, &entries).unwrap();
        listing.record(&mac, &entries).unwrap();
        listing.finish(Ok(())).unwrap();
        let complete = String::from_utf8(complete).unwrap();
        let (headers, chunks) = complete.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains("Transfer-Encoding: chunked"));
        let mut chunks = chunks.split("\r\n");
        let mut payload = String::new();
        loop {
            let len = usize::from_str_radix(chunks.next().unwrap(), 16).unwrap();
            if len == 0 {
                break;
            }
            let data = chunks.next().unwrap();
            assert_eq!(data.len(), len);
            payload.push_str(data);
        }
        let record = json!({"mac": mac.to_string(), "entries_by_subnet": entries});
        assert_eq!(
            serde_json::from_str::<Value>(&payload).unwrap(),
            json!([record, record])
        );

        let mut interrupted = Vec::new();
        let mut listing = ListingResponse::new(&mut interrupted);
        listing.record(&mac, &entries).unwrap();
        assert!(listing.finish(Err(Error::Cancelled)).is_err());
        assert!(!interrupted.ends_with(b"0\r\n\r\n"));
    }

    #[test]
    fn bearer_comparison_checks_the_entire_secret() {
        assert!(constant_time_eq(
            b"0123456789abcdef0123456789abcdef",
            b"0123456789abcdef0123456789abcdef"
        ));
        assert!(!constant_time_eq(
            b"0123456789abcdef0123456789abcdef",
            b"0123456789abcdef0123456789abcdeg"
        ));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn update_hostname_distinguishes_omitted_and_null() {
        let omitted: ReservationUpdate =
            parse_body(br#"{"subnet":"lan","ip":"192.0.2.2"}"#).unwrap();
        let cleared: ReservationUpdate =
            parse_body(br#"{"subnet":"lan","ip":"192.0.2.2","hostname":null}"#).unwrap();
        let replaced: ReservationUpdate =
            parse_body(br#"{"subnet":"lan","ip":"192.0.2.2","hostname":"printer"}"#).unwrap();
        assert_eq!(omitted.hostname, None);
        assert_eq!(cleared.hostname, Some(None));
        assert_eq!(replaced.hostname, Some(Some("printer".to_string())));
    }
}
