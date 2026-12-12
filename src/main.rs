//! `dhxpro` `DHCPv4` service.
//!
//! This binary only runs the server. Reservation management, diagnostics and
//! other utilities live in the separate `dhxtool` binary. While the service is
//! running it serves local management requests on a Unix-socket control
//! channel; it still accepts no commands of its own.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use clap::Parser;

use dhxpro::config::Config;
use dhxpro::control::{self, ControlServer};
use dhxpro::error::{Error, Result};
use dhxpro::net;
use dhxpro::preflight;
use dhxpro::server::DhcpServer;
use dhxpro::storage::StoreOptions;

#[derive(Debug, Parser)]
#[command(
    name = "dhxpro",
    version,
    about = "Static ARM musl DHCPv4 server (io_uring + FeOxDB)",
    after_help = "dhxpro only runs the DHCP service and takes no commands.\n\
                  Use `dhxtool` for reservations, config-check, preflight and smoke-test."
)]
struct Cli {
    /// YAML configuration file.
    #[arg(long, default_value = "/etc/dhxpro.yaml")]
    config: PathBuf,

    /// Accepted only so that a leftover command (for example the former
    /// `serve`) produces a clear error instead of a generic usage failure.
    #[arg(hide = true, value_name = "COMMAND")]
    unexpected: Vec<String>,
}

#[expect(
    clippy::print_stderr,
    reason = "stderr is the intended operator-facing diagnostic channel; this static musl build has no logging framework"
)]
fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("dhxpro: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<()> {
    if !cli.unexpected.is_empty() {
        return Err(Error::Other(format!(
            "unexpected argument {:?}: dhxpro only runs the DHCP service and takes no \
             commands (the former `serve` is now implicit); use `dhxtool` for \
             config-check, preflight, smoke-test and reservation management",
            cli.unexpected.join(" ")
        )));
    }
    serve(&cli.config)
}

#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "stdout/stderr are the intended operator-facing channels; this static musl build has no logging framework"
)]
fn serve(config_path: &Path) -> Result<()> {
    // Must precede every thread spawn so all threads inherit the blocked mask.
    net::block_shutdown_signals()?;
    let config = Config::load(config_path)?;
    println!("{}", config.details());

    // Serving without the full readiness probe would let a target with
    // incomplete io_uring or IP_PKTINFO support bind the port and then drop
    // every packet. Run the same checks as `dhxtool preflight` before touching
    // the store or binding DHCP.
    let readiness = preflight::run(&config)?;
    if !readiness.is_healthy() {
        for problem in &readiness.problems {
            eprintln!("dhxpro: preflight problem: {problem}");
        }
        return Err(Error::Other(format!(
            "startup preflight found {} problem(s); refusing to serve",
            readiness.problems.len()
        )));
    }

    let store = StoreOptions::from_config(&config.storage);
    eprintln!(
        "dhxpro: opening persistent store {}",
        config.storage.path.display()
    );
    let server = DhcpServer::new(config, &store)?;
    eprintln!("dhxpro: storage health: {:?}", server.health());
    let server = Arc::new(Mutex::new(server));

    let mut socket = net::UdpDhcpSocket::bind_dhcp()?;
    // Start control only after DHCP is bound: a failed bind should not leave
    // an advertised management surface behind.
    let control = ControlServer::start(Arc::clone(&server))?;
    eprintln!(
        "dhxpro: control socket {} (protocol {})",
        control.socket_path().display(),
        control::PROTOCOL_VERSION
    );
    socket.run(&server)?;
    drop(control);
    eprintln!("dhxpro: stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_to_etc_and_takes_no_command() {
        let cli = Cli::try_parse_from(["dhxpro"]).unwrap();
        assert_eq!(cli.config, PathBuf::from("/etc/dhxpro.yaml"));
        assert_eq!(cli.unexpected, Vec::<String>::new());
    }

    #[test]
    fn config_path_can_be_overridden() {
        let cli = Cli::try_parse_from(["dhxpro", "--config", "/tmp/custom.yaml"]).unwrap();
        assert_eq!(cli.config, PathBuf::from("/tmp/custom.yaml"));
    }

    #[test]
    fn former_commands_are_rejected_with_a_pointer_to_dhxtool() {
        for command in [
            "serve",
            "preflight",
            "config-check",
            "smoke-test",
            "reservation",
        ] {
            let cli = Cli::try_parse_from(["dhxpro", "--config", "x.yaml", command]).unwrap();
            let error = run(&cli).unwrap_err().to_string();
            assert!(error.contains(command), "{error}");
            assert!(error.contains("dhxtool"), "{error}");
        }
    }
}
