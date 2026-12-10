//! Black-box tests for the two executables: `dhxpro` (service only) and
//! `dhxtool` (administration). Each invocation is a separate process against a
//! temporary on-disk store, so these also prove that state persists between
//! tool runs and that the exclusive store lock is honoured.

use std::net::Ipv4Addr;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;

use dhxpro::config::Config;
use dhxpro::control::{ControlServer, PROTOCOL_VERSION};
use dhxpro::keys;
use dhxpro::mac::MacAddr;
use dhxpro::model::{
    encode_record, IpOwner, JournalOp, LeaseEntry, LeaseRecord, LeaseState, OwnerRole,
};
use dhxpro::server::DhcpServer;
use dhxpro::storage::{StateCoordinator, StoreLock, StoreOptions};

const DHXPRO: &str = env!("CARGO_BIN_EXE_dhxpro");
const DHXTOOL: &str = env!("CARGO_BIN_EXE_dhxtool");

struct Fixture {
    _dir: TempDir,
    config: PathBuf,
    store: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("create temporary directory");
        let store = dir.path().join("state.feox");
        let socket = dir.path().join("control.sock");
        let config = dir.path().join("dhxpro.yaml");

        let yaml = dhxpro::config::example_config();
        for needle in [
            "/var/lib/dhxpro/state.feox",
            "file_size_mib: 64",
            "max_memory_mib: 64",
            "hash_bits: 16",
        ] {
            assert!(yaml.contains(needle), "example config lost {needle:?}");
        }
        let yaml = yaml
            .replacen(
                "storage:\n",
                &format!("control_socket: {}\nstorage:\n", socket.display()),
                1,
            )
            .replacen(
                "/var/lib/dhxpro/state.feox",
                &store.display().to_string(),
                1,
            )
            .replacen("file_size_mib: 64", "file_size_mib: 16", 1)
            .replacen("max_memory_mib: 64", "max_memory_mib: 16", 1)
            .replacen("hash_bits: 16", "hash_bits: 12", 1);
        std::fs::write(&config, yaml).expect("write example config");

        Self {
            _dir: dir,
            config,
            store,
        }
    }

    fn tool(&self, args: &[&str]) -> Output {
        Command::new(DHXTOOL)
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .output()
            .expect("failed to run dhxtool")
    }

    /// Run dhxtool, require success and return stdout.
    fn tool_ok(&self, args: &[&str]) -> String {
        let output = self.tool(args);
        assert!(
            output.status.success(),
            "dhxtool {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("dhxtool stdout is UTF-8")
    }

    /// Rewrite the fixture configuration with `reservation_bump: on`.
    /// Call before starting the service or running the tool against a
    /// seeded lease.
    fn enable_reservation_bump(&self) {
        let text = std::fs::read_to_string(&self.config).expect("read test configuration");
        let updated = text.replacen(
            "authoritative: true",
            "authoritative: true\nreservation_bump: on",
            1,
        );
        assert_ne!(updated, text, "fixture config lost its authoritative line");
        std::fs::write(&self.config, updated).expect("enable reservation_bump");
    }

    /// Run dhxtool, require failure and return stderr.
    fn tool_err(&self, args: &[&str]) -> String {
        let output = self.tool(args);
        assert!(
            !output.status.success(),
            "dhxtool {args:?} unexpectedly succeeded: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        String::from_utf8(output.stderr).expect("dhxtool stderr is UTF-8")
    }
}

fn run(program: &str, args: &[&str]) -> Output {
    Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("failed to run {program}: {error}"))
}

/// Stand in for a running service: own the store through `DhcpServer` and
/// serve the real control protocol. Tests cannot bind UDP port 67; the online
/// reservation stream still exercises its `io_uring` send/receive path.
fn running_service(fx: &Fixture) -> (Arc<Mutex<DhcpServer>>, ControlServer) {
    let config = Config::load(&fx.config).expect("load test configuration");
    let options = StoreOptions::from_config(&config.storage);
    let server = Arc::new(Mutex::new(
        DhcpServer::new(config, &options).expect("create DHCP server"),
    ));
    let control = ControlServer::start(Arc::clone(&server)).expect("start control server");
    (server, control)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Seed one durable active lease (and its IP-owner index entry) while no
/// service owns the store. The timestamps are far in the future so the lease
/// remains live for the duration of the test.
fn seed_lease(fx: &Fixture, mac: &str, subnet: &str, ip: Ipv4Addr, hostname: &str) {
    let config = Config::load(&fx.config).expect("load test configuration");
    let options = StoreOptions::from_config(&config.storage);
    let mut coordinator = StateCoordinator::open(&options).expect("open state coordinator");
    let mac = MacAddr::parse(mac).expect("parse test MAC address");
    let now = 3_999_996_400;
    let expires_at = 4_000_000_000;
    let mut record = LeaseRecord {
        mac,
        ..Default::default()
    };
    record.entries_by_subnet.insert(
        subnet.to_string(),
        LeaseEntry {
            subnet_id: subnet.to_string(),
            ip,
            client_id: None,
            hostname: Some(hostname.to_string()),
            state: LeaseState::Active,
            lease_started_at: now,
            lease_expires_at: expires_at,
            offer_expires_at: 0,
            declined_until: 0,
            generation: 1,
            updated_at: now,
        },
    );
    let owner = IpOwner {
        ip,
        subnet_id: subnet.to_string(),
        mac,
        role: OwnerRole::Lease,
        generation: 1,
        expires_at,
        updated_at: now,
    };
    coordinator
        .apply(
            vec![
                JournalOp::put(
                    keys::lease_key(mac),
                    encode_record(&record).expect("encode lease record"),
                ),
                JournalOp::put(
                    keys::ip_owner_key(ip),
                    encode_record(&owner).expect("encode owner record"),
                ),
            ],
            now,
        )
        .expect("seed lease journal");
}

#[test]
fn reservation_bump_rectifies_the_lease_through_the_tool() {
    let fx = Fixture::new();
    fx.enable_reservation_bump();
    let mac = "AA:BB:CC:DD:EE:07";
    let old_ip = Ipv4Addr::new(192, 168, 1, 120);
    seed_lease(&fx, mac, "lan", old_ip, "bump-host");

    // Offline add: the existing lease moves to the reserved address.
    fx.tool_ok(&[
        "reservation",
        "add",
        "--mac",
        mac,
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.111",
    ]);
    let listing = fx.tool_ok(&["lease", "list"]);
    assert!(listing.contains("aa:bb:cc:dd:ee:07"), "{listing}");
    assert!(listing.contains("192.168.1.111"), "{listing}");
    assert!(!listing.contains("192.168.1.120"), "{listing}");

    // Online update: the lease follows the reservation to its new address.
    let (_server, _control) = running_service(&fx);
    fx.tool_ok(&[
        "reservation",
        "update",
        "--mac",
        mac,
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.112",
    ]);
    let listing = fx.tool_ok(&["lease", "list"]);
    assert!(listing.contains("192.168.1.112"), "{listing}");
    assert!(!listing.contains("192.168.1.111"), "{listing}");
}

#[test]
fn reservation_lifecycle_persists_across_tool_runs() {
    let fx = Fixture::new();
    let mac = "AA:BB:CC:DD:EE:01";

    assert_eq!(
        fx.tool_ok(&["reservation", "list"]).trim(),
        "no reservations"
    );

    let added = fx.tool_ok(&[
        "reservation",
        "add",
        "--mac",
        mac,
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.111",
        "--hostname",
        "printer",
    ]);
    assert_eq!(
        added.trim(),
        "reservation added: aa:bb:cc:dd:ee:01 subnet \"lan\" -> 192.168.1.111"
    );

    // A fresh process sees what the previous one committed.
    let listing = fx.tool_ok(&["reservation", "list"]);
    let row: Vec<&str> = listing.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(
        &row[..5],
        [
            "aa:bb:cc:dd:ee:01",
            "lan",
            "192.168.1.111",
            "enabled",
            "printer"
        ]
    );

    let duplicate = fx.tool_err(&[
        "reservation",
        "add",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.112",
    ]);
    assert!(duplicate.contains("already has"), "{duplicate}");

    fx.tool_ok(&[
        "reservation",
        "update",
        "--mac",
        mac,
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.112",
        "--clear-hostname",
    ]);
    let listing = fx.tool_ok(&["reservation", "list"]);
    let row: Vec<&str> = listing.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!(
        &row[..5],
        ["aa:bb:cc:dd:ee:01", "lan", "192.168.1.112", "enabled", "-"]
    );

    fx.tool_ok(&["reservation", "disable", "--mac", mac, "--subnet", "lan"]);
    assert!(fx.tool_ok(&["reservation", "list"]).contains("disabled"));

    fx.tool_ok(&["reservation", "enable", "--mac", mac, "--subnet", "lan"]);
    assert!(fx.tool_ok(&["reservation", "list"]).contains("enabled"));

    fx.tool_ok(&["reservation", "remove", "--mac", mac, "--subnet", "lan"]);
    assert_eq!(
        fx.tool_ok(&["reservation", "list"]).trim(),
        "no reservations"
    );
}

#[test]
fn reservation_validation_errors_are_reported_and_exit_non_zero() {
    let fx = Fixture::new();

    let outside_cidr = fx.tool_err(&[
        "reservation",
        "add",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "lan",
        "--ip",
        "10.0.0.5",
    ]);
    assert!(outside_cidr.starts_with("dhxtool: "), "{outside_cidr}");
    assert!(
        outside_cidr.contains("not a valid reservation address"),
        "{outside_cidr}"
    );

    let unknown_subnet = fx.tool_err(&[
        "reservation",
        "add",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "nope",
        "--ip",
        "192.168.1.111",
    ]);
    assert!(unknown_subnet.contains("nope"), "{unknown_subnet}");

    let bad_mac = fx.tool_err(&[
        "reservation",
        "add",
        "--mac",
        "not-a-mac",
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.111",
    ]);
    assert!(bad_mac.contains("invalid MAC address"), "{bad_mac}");

    // None of the rejected commands left anything behind.
    assert_eq!(
        fx.tool_ok(&["reservation", "list"]).trim(),
        "no reservations"
    );
}

#[test]
fn tool_refuses_to_open_a_store_held_by_another_process() {
    let fx = Fixture::new();
    // Stand in for a running service: hold the same exclusive store lock.
    let _service = StoreLock::acquire(&fx.store).unwrap();

    let stderr = fx.tool_err(&["reservation", "list"]);
    assert!(stderr.starts_with("dhxtool: "), "{stderr}");
    assert!(stderr.contains("holds the store lock"), "{stderr}");
    assert!(
        stderr.contains(&format!("pid {}", std::process::id())),
        "{stderr}"
    );
    assert!(stderr.contains("stop the dhxpro service"), "{stderr}");
}

#[test]
fn reservation_commands_use_the_running_service_control_socket() {
    let fx = Fixture::new();
    let (server, _control) = running_service(&fx);

    // The service owns the store lock, so these commands can only succeed
    // through the control channel.
    let added = fx.tool_ok(&[
        "reservation",
        "add",
        "--mac",
        "AA:BB:CC:DD:EE:01",
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.111",
        "--hostname",
        "printer",
    ]);
    assert_eq!(
        added.trim(),
        "reservation added: aa:bb:cc:dd:ee:01 subnet \"lan\" -> 192.168.1.111"
    );

    let listing = fx.tool_ok(&["reservation", "list"]);
    assert!(listing.contains("aa:bb:cc:dd:ee:01"), "{listing}");
    assert!(listing.contains("192.168.1.111"), "{listing}");
    {
        let guard = server.lock().unwrap();
        let records = guard.coordinator().reservations().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].entries_by_subnet["lan"].hostname.as_deref(),
            Some("printer")
        );
    }

    fx.tool_ok(&[
        "reservation",
        "update",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.112",
        "--clear-hostname",
    ]);
    fx.tool_ok(&[
        "reservation",
        "disable",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "lan",
    ]);
    let listing = fx.tool_ok(&["reservation", "list"]);
    assert!(listing.contains("192.168.1.112"), "{listing}");
    assert!(listing.contains("disabled"), "{listing}");

    let status = fx.tool_ok(&["status"]);
    assert!(
        status.starts_with(&format!(
            "dhxpro {}\ncontrol_version: {}\n",
            env!("CARGO_PKG_VERSION"),
            PROTOCOL_VERSION
        )),
        "{status}"
    );
    assert!(
        status.contains(&format!("pid: {}", std::process::id())),
        "{status}"
    );
    assert!(status.contains("storage: healthy"), "{status}");
    assert!(status.contains("reservations: 1"), "{status}");
    assert!(status.contains("subnets: 2"), "{status}");

    fx.tool_ok(&[
        "reservation",
        "remove",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "lan",
    ]);
    assert_eq!(
        fx.tool_ok(&["reservation", "list"]).trim(),
        "no reservations"
    );
}

#[test]
fn lease_listing_reports_stored_leases_offline_and_online() {
    let fx = Fixture::new();
    assert_eq!(fx.tool_ok(&["lease", "list"]).trim(), "no leases");

    seed_lease(
        &fx,
        "AA:BB:CC:DD:EE:02",
        "lan",
        Ipv4Addr::new(192, 168, 1, 120),
        "printer",
    );
    let offline = fx.tool_ok(&["lease", "list"]);
    let lines: Vec<&str> = offline.lines().collect();
    assert_eq!(lines.len(), 2, "{offline}");
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["MAC", "SUBNET", "IP", "STATE", "EXPIRES", "HOSTNAME", "UPDATED"]
    );
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        [
            "aa:bb:cc:dd:ee:02",
            "lan",
            "192.168.1.120",
            "active",
            "4000000000",
            "printer",
            "3999996400"
        ]
    );

    // The online path streams the same listing through the control socket.
    let (_server, _control) = running_service(&fx);
    assert_eq!(fx.tool_ok(&["lease", "list"]), offline);
}

#[test]
fn reservation_mutation_rejects_a_daemon_serving_a_different_store() {
    let fx = Fixture::new();
    let (server, _control) = running_service(&fx);
    let other_store = fx.store.with_file_name("other.feox");
    let yaml = std::fs::read_to_string(&fx.config).unwrap();
    let yaml = yaml.replace(fx.store.to_str().unwrap(), other_store.to_str().unwrap());
    std::fs::write(&fx.config, yaml).unwrap();

    let stderr = fx.tool_err(&[
        "reservation",
        "add",
        "--mac",
        "aabbccddee01",
        "--subnet",
        "lan",
        "--ip",
        "192.168.1.111",
    ]);
    assert!(stderr.contains("does not match"), "{stderr}");
    assert!(stderr.contains(fx.store.to_str().unwrap()), "{stderr}");
    assert!(stderr.contains(other_store.to_str().unwrap()), "{stderr}");
    assert_eq!(
        server.lock().unwrap().coordinator().reservations().unwrap(),
        []
    );
    assert!(!other_store.exists());
}

#[test]
fn status_requires_a_running_service_and_stale_sockets_fall_back_offline() {
    let fx = Fixture::new();
    let socket = Config::load(&fx.config).unwrap().control_socket_path();
    // A socket file without a listener stands in for a crashed service.
    let stale = UnixListener::bind(&socket).unwrap();
    drop(stale);

    let stderr = fx.tool_err(&["status"]);
    assert!(stderr.contains("control socket"), "{stderr}");
    assert!(stderr.contains("is the service running?"), "{stderr}");

    // A stale socket must not stop the tool from managing the unlocked store.
    assert_eq!(
        fx.tool_ok(&["reservation", "list"]).trim(),
        "no reservations"
    );
}

#[test]
fn config_check_validates_without_touching_the_store() {
    let fx = Fixture::new();

    let stdout = fx.tool_ok(&["config-check"]);
    assert!(
        stdout.contains("2 subnet(s) (1 direct, 1 relay-only)"),
        "{stdout}"
    );
    assert!(stdout.contains("subnet \"lan\""), "{stdout}");
    assert!(
        stdout.contains("relay 10.20.0.1 -> subnet \"guest\""),
        "{stdout}"
    );
    assert!(stdout.trim_end().ends_with("configuration OK"), "{stdout}");
    assert!(!fx.store.exists(), "config-check must not create the store");

    std::fs::write(&fx.config, "schema_version: 99\n").unwrap();
    let stderr = fx.tool_err(&["config-check"]);
    assert!(stderr.starts_with("dhxtool: "), "{stderr}");

    let missing = run(
        DHXTOOL,
        &["--config", "/nonexistent/dhxpro.yaml", "config-check"],
    );
    assert!(!missing.status.success());
    assert!(text(&missing.stderr).contains("failed to read configuration"));
}

#[test]
fn smoke_test_runs_storage_and_io_uring_probes() {
    let fx = Fixture::new();
    let stdout = fx.tool_ok(&["smoke-test"]);
    assert!(stdout.contains("storage smoke test: PASS"), "{stdout}");
    assert!(stdout.contains("`io_uring` smoke test: PASS"), "{stdout}");
}

#[test]
fn mac_utility_normalizes_and_shows_store_keys() {
    let stdout = text(&run(DHXTOOL, &["mac", "AABB.CCDD.EEFF"]).stdout);
    assert!(stdout.contains("mac: aa:bb:cc:dd:ee:ff"), "{stdout}");
    assert!(
        stdout.contains("reservation key: dhxpro:reservation:v1:aabbccddeeff"),
        "{stdout}"
    );
    assert!(
        stdout.contains("lease key: dhxpro:lease:v1:aabbccddeeff"),
        "{stdout}"
    );

    let bad = run(DHXTOOL, &["mac", "zz:zz"]);
    assert!(!bad.status.success());
    assert!(text(&bad.stderr).contains("invalid MAC address"));
}

#[test]
fn tool_help_lists_every_command() {
    let output = run(DHXTOOL, &["--help"]);
    assert!(output.status.success());
    let help = text(&output.stdout);
    for command in [
        "config-check",
        "preflight",
        "smoke-test",
        "status",
        "mac",
        "reservation",
        "lease",
    ] {
        assert!(help.contains(command), "missing {command}: {help}");
    }
}

#[test]
fn service_takes_no_commands() {
    let help = text(&run(DHXPRO, &["--help"]).stdout);
    assert!(help.contains("--config"), "{help}");
    assert!(
        !help.contains("Commands:"),
        "dhxpro grew subcommands: {help}"
    );
    assert!(help.contains("dhxtool"), "{help}");

    for command in ["serve", "preflight", "reservation", "lease"] {
        let output = run(DHXPRO, &["--config", "/nonexistent.yaml", command]);
        assert!(!output.status.success(), "{command} was accepted");
        let stderr = text(&output.stderr);
        assert!(stderr.starts_with("dhxpro: "), "{stderr}");
        assert!(stderr.contains("dhxtool"), "{stderr}");
        // Rejected before the configuration is even read.
        assert!(!stderr.contains("failed to read configuration"), "{stderr}");
    }
}

#[test]
fn service_reports_configuration_failures_before_binding_anything() {
    let output = run(DHXPRO, &["--config", "/nonexistent/dhxpro.yaml"]);
    assert!(!output.status.success());
    let stderr = text(&output.stderr);
    assert!(stderr.starts_with("dhxpro: "), "{stderr}");
    assert!(stderr.contains("failed to read configuration"), "{stderr}");
}

#[test]
fn both_binaries_report_their_version() {
    for (program, name) in [(DHXPRO, "dhxpro"), (DHXTOOL, "dhxtool")] {
        let output = run(program, &["--version"]);
        assert!(output.status.success());
        assert_eq!(
            text(&output.stdout).trim(),
            format!("{name} {}", env!("CARGO_PKG_VERSION"))
        );
    }
}
