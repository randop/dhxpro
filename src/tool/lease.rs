//! `dhxtool lease`: read-only DHCP lease inspection.
//!
//! Lease records are written by the DHCP state machine, so this command only
//! lists them; it never mutates lease state. When `dhxpro` is running the
//! listing streams from its control socket, exactly like `reservation list`.
//! Otherwise the tool takes the same exclusive store lock as the service and
//! reads `FeOxDB` directly.
//!
//! Unlike reservations, leases are not sorted. Both backends stream bounded
//! pages in store key order so the first rows appear quickly and peak memory
//! stays small.

use std::fmt::Write as _;
use std::path::Path;

use clap::Subcommand;

use dhxpro::config::Config;
use dhxpro::control::ControlClient;
use dhxpro::error::Result;
use dhxpro::model::{LeaseEntry, LeaseRecord, LeaseState};
use dhxpro::storage::{StateCoordinator, StoreOptions};

use crate::format;
use crate::listing;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List every stored lease entry.
    List,
}

pub(crate) fn run(config_path: &Path, command: &Command) -> Result<()> {
    match command {
        Command::List => list(config_path),
    }
}

fn list(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let socket = config.control_socket_path();

    if let Some(mut client) = ControlClient::connect_if_running(&socket)? {
        listing::install_signal_handlers()?;
        let cancelled = listing::cancelled_flag();
        return listing::render(
            Some(cancelled),
            "no leases",
            &listing_header(),
            |visit| client.stream_leases_cancellable(cancelled, visit),
            lease_rows,
        );
    }

    let options = StoreOptions::from_config(&config.storage);
    let coordinator = StateCoordinator::open(&options)?;
    listing::render(
        None,
        "no leases",
        &listing_header(),
        |visit| coordinator.for_each_lease(visit),
        lease_rows,
    )
}

/// Rows for one lease record, in subnet order.
fn lease_rows(record: &LeaseRecord) -> Vec<String> {
    record
        .entries_by_subnet
        .iter()
        .map(|(subnet_id, entry)| format_listing_row(record, subnet_id, entry))
        .collect()
}

/// Render the lease table printed by `lease list`. The result has no trailing
/// newline; retained for deterministic formatting tests.
#[cfg(test)]
fn format_listing(records: &[LeaseRecord]) -> String {
    let mut rows = Vec::new();
    for record in records {
        rows.extend(lease_rows(record));
    }
    if rows.is_empty() {
        return "no leases".to_string();
    }
    std::iter::once(listing_header())
        .chain(rows)
        .collect::<Vec<_>>()
        .join("\n")
}

fn listing_header() -> String {
    format!(
        "{:<17}  {:<16}  {:<15}  {:<8}  {:<12}  {:<24}  UPDATED",
        "MAC", "SUBNET", "IP", "STATE", "EXPIRES", "HOSTNAME"
    )
}

fn format_listing_row(record: &LeaseRecord, subnet_id: &str, entry: &LeaseEntry) -> String {
    let hostname = entry.hostname.as_deref().unwrap_or("-");
    let mut escaped_hostname = String::with_capacity(hostname.len());
    for ch in hostname.chars() {
        if ch.is_control() {
            escaped_hostname.extend(ch.escape_debug());
        } else {
            escaped_hostname.push(ch);
        }
    }

    let mut row = String::new();
    let _ = write!(
        row,
        "{:<17}  {:<16}  {:<15}  {:<8}  {:<12}  {:<24}  {}",
        format::mac(record.mac),
        subnet_id,
        entry.ip,
        lease_state_name(entry.state),
        entry.blocking_until(),
        escaped_hostname,
        entry.updated_at
    );
    row
}

fn lease_state_name(state: LeaseState) -> &'static str {
    match state {
        LeaseState::Offered => "offered",
        LeaseState::Active => "active",
        LeaseState::Declined => "declined",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use dhxpro::mac::MacAddr;

    use super::*;

    fn entry(
        subnet: &str,
        ip: [u8; 4],
        state: LeaseState,
        hostname: Option<&str>,
        expires: u64,
    ) -> LeaseEntry {
        LeaseEntry {
            subnet_id: subnet.to_string(),
            ip: Ipv4Addr::from(ip),
            client_id: None,
            hostname: hostname.map(str::to_string),
            state,
            lease_started_at: 100,
            lease_expires_at: if state == LeaseState::Active {
                expires
            } else {
                0
            },
            offer_expires_at: if state == LeaseState::Offered {
                expires
            } else {
                0
            },
            declined_until: if state == LeaseState::Declined {
                expires
            } else {
                0
            },
            generation: 4,
            updated_at: 250,
        }
    }

    fn record(mac: &str, entries: Vec<LeaseEntry>) -> LeaseRecord {
        LeaseRecord {
            mac: MacAddr::parse(mac).unwrap(),
            entries_by_subnet: entries
                .into_iter()
                .map(|entry| (entry.subnet_id.clone(), entry))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn empty_listing_says_so() {
        assert_eq!(format_listing(&[]), "no leases");
        // A record whose entries were all removed contributes no rows.
        assert_eq!(
            format_listing(&[record("aabbccddee01", Vec::new())]),
            "no leases"
        );
    }

    #[test]
    fn listing_preserves_input_order() {
        let records = vec![
            record(
                "aabbccddee02",
                vec![entry(
                    "lan",
                    [192, 168, 1, 112],
                    LeaseState::Active,
                    None,
                    4600,
                )],
            ),
            record(
                "aabbccddee01",
                vec![entry(
                    "lan",
                    [192, 168, 1, 111],
                    LeaseState::Active,
                    None,
                    4600,
                )],
            ),
        ];
        let listing = format_listing(&records);
        let lines: Vec<&str> = listing.lines().collect();
        assert!(lines[1].starts_with("aa:bb:cc:dd:ee:02"), "{listing}");
        assert!(lines[2].starts_with("aa:bb:cc:dd:ee:01"), "{listing}");
    }

    #[test]
    fn listing_has_a_header_and_one_row_per_subnet_entry() {
        let records = vec![
            record(
                "aa:bb:cc:dd:ee:01",
                vec![
                    entry("guest", [10, 20, 0, 60], LeaseState::Offered, None, 300),
                    entry(
                        "lan",
                        [192, 168, 1, 111],
                        LeaseState::Active,
                        Some("printer"),
                        4600,
                    ),
                ],
            ),
            record(
                "aabbccddee02",
                vec![entry(
                    "lan",
                    [192, 168, 1, 112],
                    LeaseState::Declined,
                    None,
                    900,
                )],
            ),
        ];

        let listing = format_listing(&records);
        let lines: Vec<&str> = listing.lines().collect();
        assert_eq!(lines.len(), 4, "{listing}");
        assert_eq!(
            lines[0].split_whitespace().collect::<Vec<_>>(),
            ["MAC", "SUBNET", "IP", "STATE", "EXPIRES", "HOSTNAME", "UPDATED"]
        );
        // Entries within one MAC follow subnet order (BTreeMap).
        assert_eq!(
            lines[1].split_whitespace().collect::<Vec<_>>(),
            [
                "aa:bb:cc:dd:ee:01",
                "guest",
                "10.20.0.60",
                "offered",
                "300",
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
                "active",
                "4600",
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
                "declined",
                "900",
                "-",
                "250"
            ]
        );
        assert!(!listing.ends_with('\n'));
    }

    #[test]
    fn listing_escapes_hostname_control_characters() {
        let listing = format_listing(&[record(
            "aabbccddee01",
            vec![entry(
                "lan",
                [192, 168, 1, 111],
                LeaseState::Active,
                Some("café\n\r\t\0\x1b\x7f\u{85}"),
                4600,
            )],
        )]);

        let (_, row) = listing.split_once('\n').unwrap();
        assert!(!row.chars().any(char::is_control));
        assert!(row.contains(r"café\n\r\t\0\u{1b}\u{7f}\u{85}"));
    }

    #[test]
    fn columns_stay_aligned() {
        let listing = format_listing(&[record(
            "aabbccddee01",
            vec![entry(
                "lan",
                [192, 168, 1, 111],
                LeaseState::Active,
                Some("printer"),
                4600,
            )],
        )]);
        let lines: Vec<&str> = listing.lines().collect();
        let header_ip = lines[0].find("IP").unwrap();
        let header_state = lines[0].find("STATE").unwrap();
        assert_eq!(lines[1].find("192.168.1.111"), Some(header_ip));
        assert_eq!(lines[1].find("active"), Some(header_state));
    }
}
