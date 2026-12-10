# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.6] - 2026-12-10

### Added
- Added the optional top-level `reservation_bump` configuration key (`on` or `off`, default `off`). When set to `on`, adding a reservation for a MAC or changing an enabled reservation's address rectifies that MAC's live lease or offer in the subnet to use the new reservation IP, in the same journal mutation. The binding keeps its state and expiry; declined and expired bindings are not moved. With the default `off`, leases are left unchanged. The setting is shown by `dhxtool config-check` and documented in `config/dhxpro.example.yaml` and `ARCHITECTURE.md`.

### Changed
- `dhxtool status` now prints the control version on its own line as `control_version: 1`, matching the `key: value` style of the `pid`, `store` and `storage` lines that follow. The first line (`dhxpro <version>`) is unchanged, so existing first-line parsers keep working, and the control protocol version itself remains `1`. Updated the unit and black-box status expectations to the new format.
- Documented `validator/scripts/run-e2e.sh` as the full end-to-end test suite in `AGENTS.md`.

## [0.1.5] - 2026-12-09

### Added
- Bundled the BeautifulRust `rust-best-practices` agent skill under `.agents/skills/rust-best-practices/` and made following it mandatory for Rust changes in `AGENTS.md`, together with running `cargo fmt`, `cargo clippy`, `cargo test` and `cargo doc`.

### Changed
- Adopted the BeautifulRust lint configuration: added the `[lints]` tables to `Cargo.toml` and a `clippy.toml` (`all` and `pedantic` at warn, with selected allow overrides and test allowances), and brought the codebase into compliance. Public APIs are now documented, including `# Errors` and `# Panics` sections; helpers were extracted; `map_or` and `try_from` are preferred where pedantic lints require them; the remaining `unsafe` blocks gained `SAFETY` comments; public enums are marked `#[non_exhaustive]`; and visibility was tightened where appropriate.

### Fixed
- Fixed the end-to-end validator to normalize reservation MAC addresses (strip colons, lowercase) when verifying a seeded reservation was persisted, matching the MAC and IP on the same listing row regardless of colon-separated CLI formatting.
- Configured the end-to-end validator to use a dedicated control socket inside its temporary working directory, avoiding permission errors in unprivileged CI environments.

## [0.1.4] - 2026-12-07

### Added
- Added a CodeRabbit review configuration in `.coderabbit.yaml`, and documented the project's commit conventions in `AGENTS.md` (Conventional Commits, one logical change per commit, and the `Assisted-by` trailer).

### Changed
- Updated dependencies: `io-uring` 0.7.15 → 0.7.17, `postcard` 1.1.3 → 1.2.0, and `clap` 4.6.7 → 4.6.10.
- Replaced the deprecated `serde_yaml` 0.9 with `yaml_serde` 0.10 for configuration parsing, including the error type carried by `Error::ConfigParse`.

## [0.1.3] - 2026-12-07

### Added
- Added `dhxtool lease list` for read-only inspection of stored DHCP leases. It streams bounded pages from the running service's control socket and falls back to exclusive store access when `dhxpro` is stopped.
- Added lease listing to the control protocol with `ListLeases`, `LeaseChunk` and `LeasesEnd`, including incremental multi-frame record streaming and cancellation. Existing request and response variants keep their postcard discriminants.
- Added a shared listing renderer for `reservation list` and `lease list` with lazy headers, empty-listing messages, nonblocking stdout and `SIGINT`/`SIGTERM` cancellation.
- Added unit and black-box tests for online and offline lease listing, multi-frame and multi-page records, cancellation, output formatting and help output.

### Changed
- Lease listings are no longer sorted or collected as a full snapshot. The daemon fetches small pages in store key order, releases the state lock, and sends each page immediately; the offline path uses the same bounded scan. This lowers time-to-first-row and peak memory.
- `dhxtool` now prints MAC addresses as colon-separated octets (`aa:bb:cc:dd:ee:ff`) in reservation and lease listings, mutation confirmations and the `mac` utility. Storage keys and control frames keep the compact 12-hex form.
- Reservation and lease listings now share the daemon-side frame streaming and client-side record-stream implementation.
- Updated architecture documentation for lease inspection and the shared listing transport. The control protocol version remains `1`.

## [0.1.2] - 2026-12-07

### Added
- Added cancellable `io_uring` `RECV` and `SEND` operations for reservation-list streaming over the Unix control socket.
- Added incremental reservation streaming through `ControlClient::stream_reservations()` and `stream_reservations_cancellable()`.
- Added incremental reservation decoding and CLI output to avoid buffering the entire reservation listing.
- Added Ctrl+C (`SIGINT`) and termination (`SIGTERM`) handling for online reservation listings.
- Added nonblocking stdout writes so CLI output cancellation remains responsive.
- Added inactivity timeouts and asynchronous cancellation of pending socket operations.
- Added safe completion reaping to ensure buffers are not released while the kernel may still access them.
- Added `Error::Cancelled` to represent interrupted operations.
- Added tests covering stalled I/O, cancellation, abandoned streams, visitor unwinding, and blocked output.

### Changed
- Reservation-list responses are now transmitted using `io_uring` on both the daemon and client.
- Reservation snapshots are still generated under the server state lock, but socket streaming happens after releasing the lock.
- The CLI now processes and renders reservation records incrementally.
- Extended startup and preflight capability checks to require `IORING_OP_RECV` and `IORING_OP_SEND`, in addition to the existing required operations.
- Updated architecture documentation to describe the control-stream transport and cancellation behavior.

### Fixed
- Ensure interrupted or abandoned reservation streams close the client socket, allowing the daemon to stop pending transmissions.
- Ensure daemon shutdown and client cancellation interrupt pending socket operations.
- Prevent outstanding io_uring operations from accessing released buffers.
- Preserve control-server availability after an interrupted reservation listing.

## [0.1.1] - 2026-12-07

### Added
- Added a service-owned Unix-socket control channel so `dhxtool` can list, add, update, disable, enable and remove reservations while `dhxpro` is running, without a second process opening FeOxDB.
- Added `dhxtool status` for the running service's PID, storage health and reservation/lease/IP-owner/subnet counts.
- Added an optional top-level `control_socket` path (default `/run/dhxpro.sock`) with a protocol handshake, a 1 MiB frame cap and a mode `0600` socket.
- Added `dhxtool`, an administration CLI that owns reservation management (`reservation list|add|update|disable|enable|remove`), `config-check`, `preflight` and `smoke-test`.
- Added `dhxtool mac <address>` to normalize a MAC address and show its reservation and lease store keys.
- Added an actionable `dhxtool` error, including the holder's PID when known, when the store is locked by a running service.
- Added unit and black-box tests covering control framing, socket lifecycle and permissions, online reservation management through a running service, stale-socket fallback, and both executables against a temporary store.

### Changed
- `dhxtool reservation` now uses the control channel when the service is running and falls back to exclusive offline store access only when no live control socket exists.
- Reservation management and `status` no longer require stopping the service; `preflight` and `smoke-test` still take the exclusive store lock.
- **BREAKING:** `dhxpro` is now the DHCP service only. It takes just `--config` and rejects commands, so `dhxpro serve` is now `dhxpro`, and `preflight`, `smoke-test`, `config-check` and `reservation` moved to `dhxtool`.
- The init script runs `dhxtool preflight` before starting `dhxpro` and skips it with a log note when `dhxtool` is not installed.
- `scripts/check-static-arm.sh` verifies both binaries, and the end-to-end validator seeds reservations through `dhxtool`.
- Install both `dhxpro` and `dhxtool` on the target; the service binary no longer carries the administration code.
- Documented the control channel, configuration, init-script behavior and online reservation workflow.

## [0.1.0]

### Added
- Added an ARMv7-ready DHCPv4 server with direct and relay support, configurable address allocation, and persistent leases and reservations.
- Added commands to check configuration and readiness, run the server, and manage reservations.
- Added startup checks for network interfaces, storage, and required system capabilities.
- Added setup, configuration, deployment, and end-to-end validation guides.
- Added end-to-end coverage for DHCP exchanges, relays, reservations, and persistence across restarts.
- Fixed correct DHCP lease ownership and reply delivery, validate daemon PIDs, verify ARM toolchain and io_uring ABI, and include the FeOxDB 32-bit overflow patch.
