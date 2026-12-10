//! `dhxtool` utility commands: configuration validation, readiness checks,
//! target smoke tests, MAC normalization and runtime status.

use std::path::Path;

use dhxpro::config::Config;
use dhxpro::control::{ControlClient, Request, Response, StatusReport};
use dhxpro::error::{Error, Result};
use dhxpro::keys;
use dhxpro::mac::MacAddr;
use dhxpro::net;
use dhxpro::preflight;
use dhxpro::storage::StoreOptions;

use crate::format;

/// Parse and validate the configuration, then print a summary. Touches
/// neither the network nor the store.
#[expect(
    clippy::print_stdout,
    reason = "stdout is the intended output channel of this CLI"
)]
pub(crate) fn config_check(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    println!("{}", config.details());
    println!("configuration OK");
    Ok(())
}

/// Run every readiness check the service runs at startup and fail when the
/// target is not ready. Takes the exclusive store lock.
#[expect(
    clippy::print_stdout,
    reason = "stdout is the intended output channel of this CLI"
)]
pub(crate) fn preflight(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let report = preflight::run(&config)?;
    print!("{report}");
    if report.is_healthy() {
        Ok(())
    } else {
        Err(Error::Other(format!(
            "preflight found {} problem(s); refusing to report readiness",
            report.problems.len()
        )))
    }
}

/// Persistent-storage and `io_uring` loopback smoke tests. Takes the exclusive
/// store lock.
#[expect(
    clippy::print_stdout,
    reason = "stdout is the intended output channel of this CLI"
)]
pub(crate) fn smoke_test(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let options = StoreOptions::from_config(&config.storage);
    println!("storage smoke test: {}", config.storage.path.display());
    preflight::storage_smoke_test(&options)
        .map_err(|error| Error::Other(format!("storage smoke test failed: {error}")))?;
    println!("storage smoke test: PASS (put/get/CAS/prefix/flush/reopen)");

    println!("`io_uring` smoke test: ring + UDP RECVMSG/SENDMSG + IP_PKTINFO");
    net::io_uring_smoke_test()
        .map_err(|error| Error::Other(format!("`io_uring` smoke test failed: {error}")))?;
    println!("`io_uring` smoke test: PASS");
    Ok(())
}

/// Query the running service for its pid, storage health and state counts.
/// Unlike the other diagnostics this requires `dhxpro` to be running.
#[expect(
    clippy::print_stdout,
    reason = "stdout is the intended output channel of this CLI"
)]
pub(crate) fn status(config_path: &Path) -> Result<()> {
    let config = Config::load(config_path)?;
    let socket = config.control_socket_path();
    let mut client =
        ControlClient::connect_if_running(&socket)?.ok_or(Error::ControlUnavailable(socket))?;
    let server_version = client.server_version().to_string();
    match client.request(&Request::Status)? {
        Response::Status(status) => {
            println!("{}", describe_status(&status, &server_version));
            Ok(())
        }
        other => Err(Error::control_protocol(format!(
            "unexpected status response: {other:?}"
        ))),
    }
}

fn describe_status(status: &StatusReport, server_version: &str) -> String {
    let storage = if status.store_healthy {
        "healthy".to_string()
    } else {
        format!(
            "UNHEALTHY ({})",
            status.store_health.as_deref().unwrap_or("no detail")
        )
    };
    [
        format!("dhxpro {server_version}"),
        format!("control_version: {}", status.protocol),
        format!("pid: {}", status.pid),
        format!("store: {}", status.store_path),
        format!("storage: {storage}"),
        format!("reservations: {}", status.reservations),
        format!("leases: {}", status.leases),
        format!("ip owners: {}", status.ip_owners),
        format!("subnets: {}", status.subnets),
    ]
    .join("\n")
}

/// Normalize a MAC address and show the store keys derived from it. Needs no
/// configuration and does not open the store.
#[expect(
    clippy::print_stdout,
    reason = "stdout is the intended output channel of this CLI"
)]
pub(crate) fn mac(input: &str) -> Result<()> {
    println!("{}", describe_mac(MacAddr::parse(input)?));
    Ok(())
}

fn describe_mac(mac: MacAddr) -> String {
    let usable = if mac.is_usable_client() {
        "yes".to_string()
    } else {
        "no (all-zero, broadcast or multicast address)".to_string()
    };
    [
        format!("mac: {}", format::mac(mac)),
        format!("reservation key: {}", keys::reservation_key(mac)),
        format!("lease key: {}", keys::lease_key(mac)),
        format!("usable as a DHCP client: {usable}"),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_normalized_mac_and_store_keys() {
        let mac = MacAddr::parse("AA-BB-CC-DD-EE-FF").unwrap();
        assert_eq!(
            describe_mac(mac),
            "mac: aa:bb:cc:dd:ee:ff\n\
             reservation key: dhxpro:reservation:v1:aabbccddeeff\n\
             lease key: dhxpro:lease:v1:aabbccddeeff\n\
             usable as a DHCP client: yes"
        );
    }

    #[test]
    fn flags_addresses_that_cannot_identify_a_client() {
        let unicast = describe_mac(MacAddr::parse("02:aa:bb:cc:dd:01").unwrap());
        assert!(
            unicast.ends_with("usable as a DHCP client: yes"),
            "{unicast}"
        );

        for unusable in [
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
        ] {
            let text = describe_mac(MacAddr::parse(unusable).unwrap());
            assert!(text.contains("usable as a DHCP client: no"), "{text}");
        }
    }

    #[test]
    fn status_reports_health_and_counts() {
        let status = StatusReport {
            pid: 42,
            version: "0.1.1".to_string(),
            protocol: 1,
            store_path: "/var/lib/dhxpro/state.feox".to_string(),
            store_healthy: true,
            store_health: None,
            reservations: 3,
            leases: 7,
            ip_owners: 10,
            subnets: 2,
        };
        let text = describe_status(&status, "0.1.1");
        assert!(
            text.starts_with("dhxpro 0.1.1\ncontrol_version: 1\npid: 42"),
            "{text}"
        );
        assert!(text.contains("pid: 42"), "{text}");
        assert!(text.contains("storage: healthy"), "{text}");
        assert!(text.contains("reservations: 3"), "{text}");
        assert!(text.contains("leases: 7"), "{text}");
        assert!(text.contains("ip owners: 10"), "{text}");
        assert!(text.contains("subnets: 2"), "{text}");
    }

    #[test]
    fn unhealthy_status_includes_the_reason() {
        let status = StatusReport {
            pid: 42,
            version: "0.1.1".to_string(),
            protocol: 1,
            store_path: "/var/lib/dhxpro/state.feox".to_string(),
            store_healthy: false,
            store_health: Some("journal replay failed".to_string()),
            reservations: 0,
            leases: 0,
            ip_owners: 0,
            subnets: 1,
        };
        assert!(describe_status(&status, "0.1.1")
            .contains("storage: UNHEALTHY (journal replay failed)"));
    }
}
