//! `dhxtool reservation`: MAC-to-IP reservation management.
//!
//! The domain logic and validation live in [`dhxpro::admin`]. When the
//! `dhxpro` service is running, commands go through its local control socket;
//! otherwise the tool opens the store directly, taking the same exclusive lock
//! the service uses. Every mutation goes through the same durable redo journal.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::Subcommand;

use dhxpro::admin;
use dhxpro::config::Config;
use dhxpro::control::{ControlClient, Request, Response};
use dhxpro::error::{Error, Result};
use dhxpro::mac::MacAddr;
use dhxpro::model::ReservationRecord;
use dhxpro::storage::{Clock, StateCoordinator, StoreOptions};

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List every stored reservation entry.
    List,

    /// Add an enabled reservation.
    Add {
        #[arg(long)]
        mac: String,
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        ip: Ipv4Addr,
        #[arg(long)]
        hostname: Option<String>,
    },

    /// Change the address of an existing reservation.
    Update {
        #[arg(long)]
        mac: String,
        #[arg(long)]
        subnet: String,
        #[arg(long)]
        ip: Ipv4Addr,
        #[arg(long, conflicts_with = "clear_hostname")]
        hostname: Option<String>,
        #[arg(long)]
        clear_hostname: bool,
    },

    /// Disable a reservation without deleting it.
    Disable {
        #[arg(long)]
        mac: String,
        #[arg(long)]
        subnet: String,
    },

    /// Re-enable a disabled reservation.
    Enable {
        #[arg(long)]
        mac: String,
        #[arg(long)]
        subnet: String,
    },

    /// Remove a reservation entry.
    Remove {
        #[arg(long)]
        mac: String,
        #[arg(long)]
        subnet: String,
    },
}

/// A validated reservation operation, shared by the online and offline paths.
#[derive(Debug)]
enum Action {
    List,
    Add {
        mac: MacAddr,
        subnet: String,
        ip: Ipv4Addr,
        hostname: Option<String>,
    },
    Update {
        mac: MacAddr,
        subnet: String,
        ip: Ipv4Addr,
        hostname: Option<Option<String>>,
    },
    Disable {
        mac: MacAddr,
        subnet: String,
    },
    Enable {
        mac: MacAddr,
        subnet: String,
    },
    Remove {
        mac: MacAddr,
        subnet: String,
    },
}

impl Action {
    fn parse(command: Command) -> Result<Self> {
        Ok(match command {
            Command::List => Self::List,
            Command::Add {
                mac,
                subnet,
                ip,
                hostname,
            } => Self::Add {
                mac: MacAddr::parse(&mac)?,
                subnet,
                ip,
                hostname,
            },
            Command::Update {
                mac,
                subnet,
                ip,
                hostname,
                clear_hostname,
            } => Self::Update {
                mac: MacAddr::parse(&mac)?,
                subnet,
                ip,
                hostname: if clear_hostname {
                    Some(None)
                } else {
                    hostname.map(Some)
                },
            },
            Command::Disable { mac, subnet } => Self::Disable {
                mac: MacAddr::parse(&mac)?,
                subnet,
            },
            Command::Enable { mac, subnet } => Self::Enable {
                mac: MacAddr::parse(&mac)?,
                subnet,
            },
            Command::Remove { mac, subnet } => Self::Remove {
                mac: MacAddr::parse(&mac)?,
                subnet,
            },
        })
    }
}

static LIST_CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn cancel_listing(_: libc::c_int) {
    LIST_CANCELLED.store(true, Ordering::Relaxed);
}

fn install_listing_signal_handlers() -> Result<()> {
    // This CLI executes one command and exits. Only the online listing needs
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

/// Execute a reservation operation against the running service when its
/// control socket is live, and against the store directly otherwise.
pub fn run(config_path: &Path, command: Command) -> Result<()> {
    let action = Action::parse(command)?;
    let config = Config::load(config_path)?;
    let socket = config.control_socket_path();

    if let Some(mut client) = ControlClient::connect_if_running(&socket)? {
        let cancelled = if matches!(action, Action::List) {
            install_listing_signal_handlers()?;
            Some(&LIST_CANCELLED)
        } else {
            verify_store(&mut client, &config.storage.path)?;
            None
        };
        return execute(&mut OnlineBackend { client }, action, cancelled);
    }

    let options = StoreOptions::from_config(&config.storage);
    let coordinator = StateCoordinator::open(&options)?;
    let mut backend = OfflineBackend {
        config: &config,
        coordinator,
        now: Clock::system()?.now(),
    };
    execute(&mut backend, action, None)
}

fn verify_store(client: &mut ControlClient, configured_path: &Path) -> Result<()> {
    let configured_path = std::path::absolute(configured_path)?;
    let status = match client.request(&Request::Status)? {
        Response::Status(status) => status,
        other => return Err(unexpected(&other)),
    };
    if Path::new(&status.store_path) != configured_path {
        return Err(Error::control(format!(
            "daemon store path {:?} does not match the store path selected by --config ({configured_path:?})",
            status.store_path
        )));
    }
    Ok(())
}

trait Backend {
    fn list(&mut self, visit: &mut dyn FnMut(ReservationRecord) -> Result<()>) -> Result<()>;
    fn add(
        &mut self,
        mac: MacAddr,
        subnet: &str,
        ip: Ipv4Addr,
        hostname: Option<&str>,
    ) -> Result<()>;
    fn update(
        &mut self,
        mac: MacAddr,
        subnet: &str,
        ip: Ipv4Addr,
        hostname: Option<Option<String>>,
    ) -> Result<()>;
    fn enable(&mut self, mac: MacAddr, subnet: &str) -> Result<()>;
    fn disable(&mut self, mac: MacAddr, subnet: &str) -> Result<()>;
    fn remove(&mut self, mac: MacAddr, subnet: &str) -> Result<()>;
}

struct OnlineBackend {
    client: ControlClient,
}

impl OnlineBackend {
    fn expect_ok(response: Response) -> Result<()> {
        match response {
            Response::Ok => Ok(()),
            other => Err(unexpected(&other)),
        }
    }
}

impl Backend for OnlineBackend {
    fn list(&mut self, visit: &mut dyn FnMut(ReservationRecord) -> Result<()>) -> Result<()> {
        self.client
            .stream_reservations_cancellable(&LIST_CANCELLED, visit)
    }

    fn add(
        &mut self,
        mac: MacAddr,
        subnet: &str,
        ip: Ipv4Addr,
        hostname: Option<&str>,
    ) -> Result<()> {
        Self::expect_ok(self.client.request(&Request::AddReservation {
            mac,
            subnet: subnet.to_string(),
            ip,
            hostname: hostname.map(str::to_string),
        })?)
    }

    fn update(
        &mut self,
        mac: MacAddr,
        subnet: &str,
        ip: Ipv4Addr,
        hostname: Option<Option<String>>,
    ) -> Result<()> {
        Self::expect_ok(self.client.request(&Request::UpdateReservation {
            mac,
            subnet: subnet.to_string(),
            ip,
            hostname,
        })?)
    }

    fn enable(&mut self, mac: MacAddr, subnet: &str) -> Result<()> {
        Self::expect_ok(self.client.request(&Request::EnableReservation {
            mac,
            subnet: subnet.to_string(),
        })?)
    }

    fn disable(&mut self, mac: MacAddr, subnet: &str) -> Result<()> {
        Self::expect_ok(self.client.request(&Request::DisableReservation {
            mac,
            subnet: subnet.to_string(),
        })?)
    }

    fn remove(&mut self, mac: MacAddr, subnet: &str) -> Result<()> {
        Self::expect_ok(self.client.request(&Request::RemoveReservation {
            mac,
            subnet: subnet.to_string(),
        })?)
    }
}

struct OfflineBackend<'a> {
    config: &'a Config,
    coordinator: StateCoordinator,
    now: u64,
}

impl Backend for OfflineBackend<'_> {
    fn list(&mut self, visit: &mut dyn FnMut(ReservationRecord) -> Result<()>) -> Result<()> {
        for record in admin::list(&self.coordinator)? {
            visit(record)?;
        }
        Ok(())
    }

    fn add(
        &mut self,
        mac: MacAddr,
        subnet: &str,
        ip: Ipv4Addr,
        hostname: Option<&str>,
    ) -> Result<()> {
        admin::add(
            &mut self.coordinator,
            self.config,
            mac,
            subnet,
            ip,
            hostname,
            self.now,
        )
        .map(|_| ())
    }

    fn update(
        &mut self,
        mac: MacAddr,
        subnet: &str,
        ip: Ipv4Addr,
        hostname: Option<Option<String>>,
    ) -> Result<()> {
        admin::update(
            &mut self.coordinator,
            self.config,
            mac,
            subnet,
            ip,
            hostname,
            self.now,
        )
        .map(|_| ())
    }

    fn enable(&mut self, mac: MacAddr, subnet: &str) -> Result<()> {
        admin::enable(&mut self.coordinator, self.config, mac, subnet, self.now).map(|_| ())
    }

    fn disable(&mut self, mac: MacAddr, subnet: &str) -> Result<()> {
        admin::disable(&mut self.coordinator, mac, subnet, self.now).map(|_| ())
    }

    fn remove(&mut self, mac: MacAddr, subnet: &str) -> Result<()> {
        admin::remove(&mut self.coordinator, mac, subnet, self.now).map(|_| ())
    }
}

fn unexpected(response: &Response) -> Error {
    Error::control_protocol(format!("unexpected reservation response: {response:?}"))
}

fn execute(
    backend: &mut dyn Backend,
    action: Action,
    cancelled: Option<&AtomicBool>,
) -> Result<()> {
    match action {
        Action::List => {
            let mut output = ReservationListOutput::default();
            let mut stdout = io::stdout().lock();
            let nonblocking = cancelled
                .map(|_| NonblockingOutput::new(libc::STDOUT_FILENO))
                .transpose()?;
            let mut write_line = |line: &str| {
                if let (Some(output), Some(cancelled)) = (&nonblocking, cancelled) {
                    output.write_all(format!("{line}\n").as_bytes(), cancelled)
                } else {
                    writeln!(stdout, "{line}")?;
                    stdout.flush()?;
                    Ok(())
                }
            };
            backend.list(&mut |record| output.push(&record, &mut write_line))?;
            if !output.row_written {
                write_line("no reservations")?;
            }
        }
        Action::Add {
            mac,
            subnet,
            ip,
            hostname,
        } => {
            backend.add(mac, &subnet, ip, hostname.as_deref())?;
            println!("reservation added: {mac} subnet {subnet:?} -> {ip}");
        }
        Action::Update {
            mac,
            subnet,
            ip,
            hostname,
        } => {
            backend.update(mac, &subnet, ip, hostname)?;
            println!("reservation updated: {mac} subnet {subnet:?} -> {ip}");
        }
        Action::Disable { mac, subnet } => {
            backend.disable(mac, &subnet)?;
            println!("reservation disabled: {mac} subnet {subnet:?}");
        }
        Action::Enable { mac, subnet } => {
            backend.enable(mac, &subnet)?;
            println!("reservation enabled: {mac} subnet {subnet:?}");
        }
        Action::Remove { mac, subnet } => {
            backend.remove(mac, &subnet)?;
            println!("reservation removed: {mac} subnet {subnet:?}");
        }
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

/// Incremental renderer for `reservation list`. Rows are flushed as records
/// arrive so Ctrl+C can stop a large listing without first buffering all rows.
#[derive(Default)]
struct ReservationListOutput {
    row_written: bool,
}

impl ReservationListOutput {
    fn push(
        &mut self,
        record: &ReservationRecord,
        write_line: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        for (subnet_id, entry) in &record.entries_by_subnet {
            if !self.row_written {
                write_line(&listing_header())?;
            }
            write_line(&format_listing_row(record, subnet_id, entry))?;
            self.row_written = true;
        }
        Ok(())
    }
}

/// Render the reservation table printed by `reservation list`. The result has
/// no trailing newline; retained for deterministic formatting tests.
#[cfg(test)]
fn format_listing(records: &[ReservationRecord]) -> String {
    let mut rows = Vec::new();
    for record in records {
        for (subnet_id, entry) in &record.entries_by_subnet {
            rows.push(format_listing_row(record, subnet_id, entry));
        }
    }
    if rows.is_empty() {
        return "no reservations".to_string();
    }
    std::iter::once(listing_header().to_string())
        .chain(rows)
        .collect::<Vec<_>>()
        .join("\n")
}

fn listing_header() -> String {
    format!(
        "{:<12}  {:<16}  {:<15}  {:<8}  {:<24}  UPDATED",
        "MAC", "SUBNET", "IP", "STATE", "HOSTNAME"
    )
}

fn format_listing_row(
    record: &ReservationRecord,
    subnet_id: &str,
    entry: &dhxpro::model::ReservationEntry,
) -> String {
    let mut row = String::new();
    let _ = write!(
        row,
        "{:<12}  {:<16}  {:<15}  {:<8}  {:<24}  {}",
        record.mac,
        subnet_id,
        entry.ip,
        if entry.enabled { "enabled" } else { "disabled" },
        entry.hostname.as_deref().unwrap_or("-"),
        entry.updated_at
    );
    row
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use dhxpro::model::ReservationEntry;

    use super::*;

    #[test]
    fn blocked_listing_output_observes_cancellation() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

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

    fn entry(subnet: &str, ip: [u8; 4], enabled: bool, hostname: Option<&str>) -> ReservationEntry {
        ReservationEntry {
            subnet_id: subnet.to_string(),
            ip: Ipv4Addr::from(ip),
            enabled,
            hostname: hostname.map(str::to_string),
            client_id: None,
            created_at: 100,
            updated_at: 250,
        }
    }

    fn record(mac: &str, entries: Vec<ReservationEntry>) -> ReservationRecord {
        ReservationRecord {
            mac: MacAddr::parse(mac).unwrap(),
            entries_by_subnet: entries
                .into_iter()
                .map(|entry| (entry.subnet_id.clone(), entry))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn empty_listing_says_so() {
        assert_eq!(format_listing(&[]), "no reservations");
        // A record whose entries were all removed contributes no rows.
        assert_eq!(
            format_listing(&[record("aabbccddee01", Vec::new())]),
            "no reservations"
        );
    }

    #[test]
    fn listing_has_a_header_and_one_row_per_subnet_entry() {
        let records = vec![
            record(
                "aa:bb:cc:dd:ee:01",
                vec![
                    entry("guest", [10, 20, 0, 60], false, None),
                    entry("lan", [192, 168, 1, 111], true, Some("printer")),
                ],
            ),
            record(
                "aabbccddee02",
                vec![entry("lan", [192, 168, 1, 112], true, None)],
            ),
        ];

        let listing = format_listing(&records);
        let lines: Vec<&str> = listing.lines().collect();
        assert_eq!(lines.len(), 4, "{listing}");
        assert_eq!(
            lines[0].split_whitespace().collect::<Vec<_>>(),
            ["MAC", "SUBNET", "IP", "STATE", "HOSTNAME", "UPDATED"]
        );
        // Entries within one MAC follow subnet order (BTreeMap).
        assert_eq!(
            lines[1].split_whitespace().collect::<Vec<_>>(),
            [
                "aabbccddee01",
                "guest",
                "10.20.0.60",
                "disabled",
                "-",
                "250"
            ]
        );
        assert_eq!(
            lines[2].split_whitespace().collect::<Vec<_>>(),
            [
                "aabbccddee01",
                "lan",
                "192.168.1.111",
                "enabled",
                "printer",
                "250"
            ]
        );
        assert_eq!(
            lines[3].split_whitespace().collect::<Vec<_>>(),
            [
                "aabbccddee02",
                "lan",
                "192.168.1.112",
                "enabled",
                "-",
                "250"
            ]
        );
        assert!(!listing.ends_with('\n'));
    }

    #[test]
    fn columns_stay_aligned() {
        let listing = format_listing(&[record(
            "aabbccddee01",
            vec![entry("lan", [192, 168, 1, 111], true, Some("printer"))],
        )]);
        let lines: Vec<&str> = listing.lines().collect();
        let header_ip = lines[0].find("IP").unwrap();
        let header_state = lines[0].find("STATE").unwrap();
        assert_eq!(lines[1].find("192.168.1.111"), Some(header_ip));
        assert_eq!(lines[1].find("enabled"), Some(header_state));
    }
}
