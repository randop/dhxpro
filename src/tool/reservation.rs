//! `dhxtool reservation`: MAC-to-IP reservation management.
//!
//! The domain logic and validation live in [`dhxpro::admin`]. When the
//! `dhxpro` service is running, commands go through its local control socket;
//! otherwise the tool opens the store directly, taking the same exclusive lock
//! the service uses. Every mutation goes through the same durable redo journal.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use clap::Subcommand;

use dhxpro::admin;
use dhxpro::config::Config;
use dhxpro::control::{ControlClient, Request, Response};
use dhxpro::error::{Error, Result};
use dhxpro::mac::MacAddr;
use dhxpro::model::ReservationRecord;
use dhxpro::storage::{Clock, StateCoordinator, StoreOptions};

use crate::format;
use crate::listing;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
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
        #[expect(
            clippy::option_option,
            reason = "tri-state flag mirroring the control protocol's keep/clear/set semantics"
        )]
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

/// Execute a reservation operation against the running service when its
/// control socket is live, and against the store directly otherwise.
pub(crate) fn run(config_path: &Path, command: Command) -> Result<()> {
    let action = Action::parse(command)?;
    let config = Config::load(config_path)?;
    let socket = config.control_socket_path();

    if let Some(mut client) = ControlClient::connect_if_running(&socket)? {
        let cancelled = if matches!(action, Action::List) {
            listing::install_signal_handlers()?;
            Some(listing::cancelled_flag())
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
            "daemon store path {:?} does not match the store path selected by --config ({})",
            status.store_path,
            configured_path.display()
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
    #[expect(
        clippy::option_option,
        reason = "tri-state flag mirroring the control protocol's keep/clear/set semantics"
    )]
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
            .stream_reservations_cancellable(listing::cancelled_flag(), visit)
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
        for record in admin::list_reservations(&self.coordinator)? {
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

#[expect(
    clippy::print_stdout,
    reason = "stdout is the intended output channel of this CLI"
)]
fn execute(
    backend: &mut dyn Backend,
    action: Action,
    cancelled: Option<&AtomicBool>,
) -> Result<()> {
    match action {
        Action::List => listing::render(
            cancelled,
            "no reservations",
            &listing_header(),
            |visit| backend.list(visit),
            reservation_rows,
        )?,
        Action::Add {
            mac,
            subnet,
            ip,
            hostname,
        } => {
            backend.add(mac, &subnet, ip, hostname.as_deref())?;
            println!(
                "reservation added: {} subnet {subnet:?} -> {ip}",
                format::mac(mac)
            );
        }
        Action::Update {
            mac,
            subnet,
            ip,
            hostname,
        } => {
            backend.update(mac, &subnet, ip, hostname)?;
            println!(
                "reservation updated: {} subnet {subnet:?} -> {ip}",
                format::mac(mac)
            );
        }
        Action::Disable { mac, subnet } => {
            backend.disable(mac, &subnet)?;
            println!(
                "reservation disabled: {} subnet {subnet:?}",
                format::mac(mac)
            );
        }
        Action::Enable { mac, subnet } => {
            backend.enable(mac, &subnet)?;
            println!(
                "reservation enabled: {} subnet {subnet:?}",
                format::mac(mac)
            );
        }
        Action::Remove { mac, subnet } => {
            backend.remove(mac, &subnet)?;
            println!(
                "reservation removed: {} subnet {subnet:?}",
                format::mac(mac)
            );
        }
    }
    Ok(())
}

/// Rows for one reservation record, in subnet order.
fn reservation_rows(record: &ReservationRecord) -> Vec<String> {
    record
        .entries_by_subnet
        .iter()
        .map(|(subnet_id, entry)| format_listing_row(record, subnet_id, entry))
        .collect()
}

/// Render the reservation table printed by `reservation list`. The result has
/// no trailing newline; retained for deterministic formatting tests.
#[cfg(test)]
fn format_listing(records: &[ReservationRecord]) -> String {
    let mut rows = Vec::new();
    for record in records {
        rows.extend(reservation_rows(record));
    }
    if rows.is_empty() {
        return "no reservations".to_string();
    }
    std::iter::once(listing_header())
        .chain(rows)
        .collect::<Vec<_>>()
        .join("\n")
}

fn listing_header() -> String {
    format!(
        "{:<17}  {:<16}  {:<15}  {:<8}  {:<24}  UPDATED",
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
        "{:<17}  {:<16}  {:<15}  {:<8}  {:<24}  {}",
        format::mac(record.mac),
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

    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "test helper flag; two wrappers would hide that only one bit varies"
    )]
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
                "aa:bb:cc:dd:ee:01",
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
                "aa:bb:cc:dd:ee:01",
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
                "aa:bb:cc:dd:ee:02",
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
