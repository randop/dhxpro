//! Small HTTP/1.1 management API backed exclusively by the daemon control socket.
//!
//! The API never opens FeOxDB or mutates DHCP state directly. Every operation
//! is translated to the versioned Unix-domain control protocol; record
//! listings therefore retain the control client's cancellable io_uring path.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};

use crate::control::{ControlClient, Request, Response};
use crate::error::{Error, Result};
use crate::mac::MacAddr;

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const ACCEPT_POLL: Duration = Duration::from_millis(50);

/// HTTP API listener. Dropping it stops accepting new requests.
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

fn accept_loop(listener: TcpListener, socket: PathBuf, token: String, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let socket = socket.clone();
                let stop = Arc::clone(&shutdown);
                let token = token.clone();
                let _ = thread::Builder::new()
                    .name("dhxpro-http-request".into())
                    .spawn(move || {
                        let _ = handle_connection(stream, &socket, &token, &stop);
                    });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(ACCEPT_POLL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                eprintln!("dhxpro: HTTP API accept failed: {error}");
                break;
            }
        }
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
    mut stream: TcpStream,
    socket: &Path,
    token: &str,
    shutdown: &AtomicBool,
) -> Result<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(Error::Io)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(Error::Io)?;
    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(error) => {
            write_response(&mut stream, 400, &json!({"error": error.to_string()}))?;
            return Ok(());
        }
    };
    if shutdown.load(Ordering::Relaxed) {
        return Ok(());
    }
    let authorized = request
        .authorization
        .as_deref()
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|provided| constant_time_eq(provided.as_bytes(), token.as_bytes()));
    if !authorized {
        write_response(&mut stream, 401, &json!({"error":"unauthorized"}))?;
        return Ok(());
    }
    let (status, body) = dispatch(request, socket);
    Ok(write_response(&mut stream, status, &body)?)
}

fn read_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 2048];
    let header_end;
    loop {
        let count = stream.read(&mut chunk)?;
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
        let count = stream.read(&mut chunk)?;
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

fn dispatch(request: HttpRequest, socket: &Path) -> (u16, Value) {
    let result = (|| -> Result<(u16, Value)> {
        let mut client = ControlClient::connect(socket)?;
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/health") => Ok((200, json!({"status":"ok"}))),
            ("GET", "/v1/status") => match client.request(&Request::Status)? {
                Response::Status(status) => {
                    Ok((200, serde_json::to_value(status).map_err(json_error)?))
                }
                other => Err(unexpected_response(other)),
            },
            ("GET", "/v1/reservations") => {
                let records = client.list_reservations()?;
                let records: Vec<Value> = records
                    .into_iter()
                    .map(|record| {
                        json!({
                            "mac": record.mac.to_string(),
                            "entries_by_subnet": record.entries_by_subnet,
                        })
                    })
                    .collect();
                Ok((200, json!(records)))
            }
            ("GET", "/v1/leases") => {
                let records = client.list_leases()?;
                let records: Vec<Value> = records
                    .into_iter()
                    .map(|record| {
                        json!({
                            "mac": record.mac.to_string(),
                            "entries_by_subnet": record.entries_by_subnet,
                        })
                    })
                    .collect();
                Ok((200, json!(records)))
            }
            ("POST", "/v1/reservations") => {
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
            ("PUT", path) if path.starts_with("/v1/reservations/") => {
                let mac = MacAddr::parse(path.trim_start_matches("/v1/reservations/"))?;
                let input: ReservationUpdate = parse_body(&request.body)?;
                expect_ok(client.request(&Request::UpdateReservation {
                    mac,
                    subnet: input.subnet,
                    ip: input.ip,
                    hostname: input.hostname,
                })?)?;
                Ok((200, json!({"result":"updated"})))
            }
            ("POST", path) if path.starts_with("/v1/reservations/") => {
                let suffix = path.trim_start_matches("/v1/reservations/");
                let (mac, action) = suffix.split_once('/').ok_or_else(|| {
                    Error::control("expected /v1/reservations/{mac}/{enable|disable}")
                })?;
                let mac = MacAddr::parse(mac)?;
                #[derive(Deserialize)]
                struct SubnetInput {
                    subnet: String,
                }
                let input: SubnetInput = parse_body(&request.body)?;
                let command = match action {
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
            ("DELETE", path) if path.starts_with("/v1/reservations/") => {
                let suffix = path.trim_start_matches("/v1/reservations/");
                let (mac, subnet) = suffix
                    .split_once('/')
                    .ok_or_else(|| Error::control("expected /v1/reservations/{mac}/{subnet}"))?;
                let mac = MacAddr::parse(mac)?;
                expect_ok(client.request(&Request::RemoveReservation {
                    mac,
                    subnet: subnet.to_string(),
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

fn write_response(stream: &mut TcpStream, status: u16, body: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(body).map_err(io::Error::other)?;
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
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
        let request = read_request(&mut stream).unwrap();
        writer.join().unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/v1/reservations");
        assert_eq!(request.authorization.as_deref(), Some("Bearer test-token"));
        assert_eq!(request.body, b"{}");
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
