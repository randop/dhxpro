# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.5] - 2026-12-07

### Added
- Added optional per-subnet network boot (`boot`) configuration with iPXE and
  UEFI support, modeled on the Kea `ipxe`, `bios` and `uefi-x64`
  client-classes. Native iPXE clients (proprietary option 175, or an `iPXE`
  user class in option 77) receive the configured HTTP(S) script in DHCP
  option 67; BIOS clients (client architecture 0) and UEFI x64 clients
  (architectures 7 and 9) receive their chainload image in option 67 with
  `next_server` encoded as the BOOTP `siaddr`. Clients without PXE markers
  receive no boot options.
- Added DHCP codec support for options 67 (bootfile name), 77 (user class)
  and 93 (client architecture), plus a `firmware_class` request classifier.

### Changed
- `Config::details` and the example configuration now describe per-subnet
  boot files.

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
