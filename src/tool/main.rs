//! dhxtool: administration and diagnostics for dhxpro.
//!
//! `dhxpro` is the DHCP service only. Everything an operator runs by hand
//! (reservation management, lease inspection, status, configuration checks,
//! readiness probes and smoke tests) lives here.
//!
//! Reservation commands, lease listing and `status` use the running service's
//! local control socket when available. `FeOxDB` has no cross-process locking,
//! so commands that must open the store take the same exclusive `<store>.lock`
//! the service holds and only work while `dhxpro` is stopped.

mod format;
mod lease;
mod listing;
mod reservation;
mod utility;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use dhxpro::error::{Error, Result};

#[derive(Debug, Parser)]
#[command(
    name = "dhxtool",
    version,
    about = "Administration and diagnostics for the dhxpro DHCPv4 server",
    after_help = "reservation, lease and status use the running service's control socket when \
                  available. preflight and smoke-test open the store directly and need \
                  exclusive access: stop the dhxpro service first."
)]
struct Cli {
    /// YAML configuration file.
    #[arg(long, global = true, default_value = "/etc/dhxpro.yaml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and validate the configuration, then print a summary.
    ConfigCheck,

    /// Check `io_uring`, storage, interfaces and state consistency.
    Preflight,

    /// Run persistent-storage and `io_uring` loopback smoke tests.
    SmokeTest,

    /// Show the running service's pid, storage health and state counts.
    Status,

    /// Normalize a MAC address and show the store keys derived from it.
    Mac {
        /// aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff or aabbccddeeff.
        address: String,
    },

    /// Inspect or administer MAC-to-IP reservations.
    Reservation {
        #[command(subcommand)]
        command: reservation::Command,
    },

    /// List stored DHCP leases.
    Lease {
        #[command(subcommand)]
        command: lease::Command,
    },
}

#[expect(
    clippy::print_stderr,
    reason = "stderr is the intended operator-facing channel of this CLI"
)]
fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Cancelled) => ExitCode::from(130),
        Err(error) => {
            eprintln!("dhxtool: {}", describe_error(&error));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::ConfigCheck => utility::config_check(&cli.config),
        Command::Preflight => utility::preflight(&cli.config),
        Command::SmokeTest => utility::smoke_test(&cli.config),
        Command::Status => utility::status(&cli.config),
        Command::Mac { address } => utility::mac(&address),
        Command::Reservation { command } => reservation::run(&cli.config, command),
        Command::Lease { command } => lease::run(&cli.config, &command),
    }
}

/// Render an error for the terminal. Store-lock contention is the one failure
/// an operator can fix immediately, so it gets an actionable hint.
fn describe_error(error: &Error) -> String {
    match error {
        Error::StoreLocked(lock_path) => {
            let holder = lock_holder(lock_path)
                .map(|pid| format!(" (lock file names pid {pid})"))
                .unwrap_or_default();
            format!(
                "{error}{holder}; dhxtool needs exclusive access to the store, \
                 so stop the dhxpro service first"
            )
        }
        other => other.to_string(),
    }
}

/// Best-effort PID of the current lock holder. The holder records its PID in
/// the lock file when it acquires the lock; the lock itself is what enforces
/// exclusivity, so this is only ever a hint.
fn lock_holder(lock_path: &Path) -> Option<u32> {
    std::fs::read_to_string(lock_path).ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_to_etc_and_can_follow_the_subcommand() {
        let cli = Cli::try_parse_from(["dhxtool", "config-check"]).unwrap();
        assert_eq!(cli.config, PathBuf::from("/etc/dhxpro.yaml"));
        assert!(matches!(cli.command, Command::ConfigCheck));

        // `--config` is global, so it may come after the subcommand too.
        let cli =
            Cli::try_parse_from(["dhxtool", "reservation", "list", "--config", "x.yaml"]).unwrap();
        assert_eq!(cli.config, PathBuf::from("x.yaml"));
        assert!(matches!(
            cli.command,
            Command::Reservation {
                command: reservation::Command::List
            }
        ));
    }

    #[test]
    fn lease_list_parses() {
        let cli = Cli::try_parse_from(["dhxtool", "lease", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Lease {
                command: lease::Command::List
            }
        ));
    }

    #[test]
    fn utility_commands_parse() {
        for (args, expect) in [
            (vec!["dhxtool", "preflight"], "preflight"),
            (vec!["dhxtool", "smoke-test"], "smoke-test"),
            (vec!["dhxtool", "status"], "status"),
            (vec!["dhxtool", "mac", "aabb.ccdd.eeff"], "mac"),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            let name = match cli.command {
                Command::Preflight => "preflight",
                Command::SmokeTest => "smoke-test",
                Command::Status => "status",
                Command::Mac { .. } => "mac",
                other => panic!("unexpected command {other:?}"),
            };
            assert_eq!(name, expect);
        }
    }

    #[test]
    fn update_rejects_hostname_together_with_clear_hostname() {
        let result = Cli::try_parse_from([
            "dhxtool",
            "reservation",
            "update",
            "--mac",
            "aabbccddeeff",
            "--subnet",
            "lan",
            "--ip",
            "192.168.1.50",
            "--hostname",
            "printer",
            "--clear-hostname",
        ]);
        assert!(result.is_err());
    }

    #[test]
    fn a_subcommand_is_required() {
        assert!(Cli::try_parse_from(["dhxtool"]).is_err());
    }

    #[test]
    fn lock_contention_error_tells_the_operator_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("state.feox.lock");
        std::fs::write(&lock_path, "4242\n").unwrap();

        let message = describe_error(&Error::StoreLocked(lock_path));
        assert!(message.contains("state.feox.lock"), "{message}");
        assert!(message.contains("pid 4242"), "{message}");
        assert!(message.contains("stop the dhxpro service"), "{message}");
    }

    #[test]
    fn unreadable_lock_file_only_drops_the_pid_hint() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent.lock");
        assert_eq!(lock_holder(&missing), None);

        let garbage = dir.path().join("garbage.lock");
        std::fs::write(&garbage, "not-a-pid").unwrap();
        assert_eq!(lock_holder(&garbage), None);

        let message = describe_error(&Error::StoreLocked(garbage));
        assert!(!message.contains("pid"), "{message}");
        assert!(message.contains("stop the dhxpro service"), "{message}");
    }

    #[test]
    fn other_errors_are_shown_unchanged() {
        let error = Error::Other("boom".to_string());
        assert_eq!(describe_error(&error), "boom");
    }
}
