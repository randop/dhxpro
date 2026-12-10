# dhxpro

dhxpro is a static ARMv7-A musl DHCPv4 server for embedded Linux. All DHCP
packet I/O is performed through Linux `io_uring`; all reservations, leases and
allocator state live in FeOxDB. There is no DHCP socket or storage fallback.
Local management uses a separate Unix-socket control channel owned by the
service.

The primary target is the Luckfox Pico Pro / Max running a Buildroot kernel
with `io_uring` enabled.

The project builds two static executables from one crate:

- `dhxpro` is the DHCP service. It takes only `--config` and has no
  subcommands. While it runs it serves a local management RPC on a Unix
  domain socket; the control channel is not a command-line surface.
- `dhxtool` is the administration CLI: reservation management, lease
  inspection, runtime status, configuration checks, readiness probes, smoke
  tests and small utilities. Reservation commands use the running service's
  control socket when it is available and otherwise work offline while the
  service is stopped.

## Architecture

- `src/net.rs` owns the UDP socket, `IP_PKTINFO` ancillary data, io_uring
  `RECVMSG`/`SENDMSG`/`TIMEOUT`/`ASYNC_CANCEL` operations, send buffer
  lifetimes, signal-driven shutdown and operation cancellation.
- `src/dhcp.rs` is a purpose-built DHCPv4 codec. It parses and validates
  packets and builds OFFER, ACK, NAK and INFORM replies without a DHCP crate
  dependency. It performs no network I/O.
- `src/server.rs` implements subnet/relay selection and the DHCP state machine.
- `src/alloc.rs` applies one eligibility policy to incremental and random
  allocation, reservations, offers, renewals, releases, declines and expiry.
- `src/storage/` wraps FeOxDB in a single-writer coordinator with an exclusive
  process lock and a durable redo journal.
- `src/config.rs` validates the complete YAML document before any network or
  storage I/O.
- `src/main.rs` is the `dhxpro` service entry point: load the configuration,
  run the readiness checks, open the store, bind DHCP, start the control
  channel and serve.
- `src/admin.rs` holds the reservation management logic (validation and
  durable journaled mutations). It is shared by the control channel, the
  offline `dhxtool` path and the service's tests.
- `src/control.rs` is the local Unix-socket RPC between `dhxpro` and
  `dhxtool`. It uses length-prefixed postcard frames, applies mutations under
  the same server state lock the io_uring loop uses, streams reservation
  snapshots after releasing that lock, and streams lease pages without sorting.
- `src/uring.rs` owns cancellable `io_uring` `RECV`/`SEND` operations used by
  the record-list control streams.
- `src/tool/` is the `dhxtool` CLI: `main.rs` (argument parsing and error
  reporting), `reservation.rs`, `lease.rs`, `listing.rs` (shared incremental
  output and cancellation) and `utility.rs`.

`dhxtool preflight` and `dhxtool smoke-test` create an io_uring instance,
verify `RECVMSG`, `SENDMSG`, `RECV`, `SEND`, `TIMEOUT`, `ASYNC_CANCEL` and
`IP_PKTINFO`, and perform a loopback exchange. `dhxpro` runs the same probe at startup, before
opening the store and binding port 67, and fails startup if any capability is
unavailable. Required capabilities are never replaced by another backend.

## Storage model

MAC addresses are normalized to 12 lowercase hexadecimal characters. The
record keys are exactly:

| Record | Key |
| --- | --- |
| Reservation | `dhxpro:reservation:v1:<machex>` |
| Lease | `dhxpro:lease:v1:<machex>` |
| IP owner index | `dhxpro:ip-owner:v1:<ipv4>` |
| Subnet cursor | `dhxpro:subnet:v1:<subnet-id>` |
| Journal intent | `dhxpro:txn:v1:<sequence>` |

Subnet IDs and DHCP client identifiers are fields inside the record value,
never part of a reservation or lease key suffix. A single MAC can hold
independent `entries_by_subnet` entries for multiple subnet scopes while
retaining exactly one reservation key and one lease key.

Multi-key changes use this protocol:

1. Write and flush a versioned intent containing every put/delete.
2. Apply the operations idempotently.
3. Flush the applied state.
4. Retire the intent and flush the retirement.

Any intent left by a crash is replayed at startup before traffic is served.
After replay, the server checks ownership, lease and reservation consistency
and refuses to serve if problems remain. A DHCPACK is emitted only after lease
and IP-owner state have been durably flushed. Storage failures stop new
allocations until replay succeeds.

FeOxDB has no cross-process lock, so dhxpro takes a non-blocking exclusive
`flock` on `<store>.lock`. Offline `dhxtool` commands that open the store
(`preflight`, `smoke-test`, and `reservation ...` when the service is not
running) take the same lock, so the service and those commands cannot run
against the same store simultaneously. When the lock is held, `dhxtool` fails
with the holder's PID (read from the lock file) and a reminder to stop the
service first.

The service remains the only process that writes the store. While it runs,
`dhxtool reservation`, `dhxtool lease` and `dhxtool status` connect to the
service-owned Unix socket instead of opening FeOxDB. `dhxpro` handles those
requests on a dedicated control thread and locks the in-process `DhcpServer`
while a request runs, so DHCP packet handling and reservation changes never
observe partially applied state. The single-writer coordinator, durable redo
journal and exclusive store lock are unchanged. The io_uring event loop never
holds the state lock while waiting for completions, so management stays
responsive between packets.

The control listener, handshake and small management RPCs use
`std::os::unix::net` streams on the dedicated control thread. Reservation and
lease listing use `io_uring` `RECV`/`SEND` operations on both `dhxpro` and
`dhxtool`; the rest of the DHCP io_uring event loop remains independent. Each
stream operation has a short ring timeout so daemon shutdown and client
cancellation can cancel and reap outstanding socket operations. The wire
format is one 4-byte big-endian length followed by a postcard-encoded request
or response.

The first frame must be a protocol handshake; `dhxtool` refuses to operate
against a different control protocol version. Both binaries must be upgraded
together to use protocol v1. The protocol version remains 1 unless the user
explicitly commands a change; feature work does not bump it. Frames are capped
at 1 MiB, and the daemon allows
about five seconds to receive each complete request. Reservation listings
stream a consistent snapshot sorted by MAC. Lease listings do not sort and are
not a point-in-time snapshot: the daemon fetches bounded pages in store key
order, releases the state lock, sends each page, and repeats. Large records are
split across frames. `dhxtool` decodes and renders records incrementally rather
than collecting the complete response. Ctrl+C or SIGTERM cancels the
client-side read and closes the socket; process termination also closes the
socket, causing the daemon to stop its pending send. The daemon checks its
shutdown flag during the stream and cancels pending ring operations before
releasing their buffers.

The socket defaults to `/run/dhxpro.sock` and has mode `0600`. The daemon
also checks that each connecting peer has the same effective UID before reading
its requests. A stale socket left by a crashed process is replaced; a live
socket or a file that is not a socket is never removed.

## Build

Host debug and tests:

```sh
cargo build
cargo test
cargo clippy --all-targets
```

Static ARMv7-A musl release:

```sh
scripts/bootstrap-arm-musl.sh   # once, downloads the musl.cc toolchain
scripts/arm-release.sh          # checks the ARM io_uring ABI before building
scripts/check-static-arm.sh
```

The ABI check requires Python 3, libclang and `bindgen-cli` 0.69.4
(`cargo install bindgen-cli --version 0.69.4 --locked`). It retains the C-header
assertions and compares the selected Rust bindings with ARM-generated bindings
for sizes, alignments, and non-padding field offsets and widths.

The resulting binaries are
`target/armv7-unknown-linux-musleabihf/release/dhxpro` and
`target/armv7-unknown-linux-musleabihf/release/dhxtool`. The check script
verifies both (or the paths given as arguments) and requires an `ELF32` ARM
file with no `INTERP` and no `NEEDED` entries.

`io-uring` 0.7.15 only ships prebuilt ABI definitions for 64-bit architectures.
The ARM build therefore sets `--cfg io_uring_skip_arch_check`. This is used
only after `scripts/check-io-uring-abi.sh` confirms that the core io_uring
kernel structs have identical sizes, alignments and field offsets on ARMv7.
Do not remove that check when updating the io-uring crate.

FeOxDB is pinned to `=0.6.0` with default features disabled and the
`io_uring`, `persistent` and `system-alloc` features enabled. jemalloc is not
part of this build.

## Target compatibility

The static ARMv7-A release builds two binaries: `dhxpro` at **1,088,312
bytes** and `dhxtool` at **1,047,360 bytes**, both stripped `ELF32` ARM EABI5,
statically linked, with no interpreter or `NEEDED` entries. Each statically
links FeOxDB and io_uring.

ARM test binaries also cross-compile; run them with the toolchain on `PATH`
(the release script adds it automatically):

```sh
export PATH="$HOME/opt/armv7l-linux-musleabihf-cross/bin:$PATH"
cargo test --no-run --target armv7-unknown-linux-musleabihf
```

Target requirements and assumptions:

- ARMv7-A, little-endian, EABI5 hard-float, static musl runtime.
- Linux kernel with `CONFIG_IO_URING=y` and the `RECVMSG`, `SENDMSG`, `RECV`,
  `SEND`, `TIMEOUT` and `ASYNC_CANCEL` operations used by DHCP and control I/O.
- `IP_PKTINFO` ancillary data on the DHCP receive path.
- A writable persistent filesystem for `storage.path`; the store file is
  preallocated to `storage.file_size_mib` and must fit on that filesystem.
- No competing DHCP server on configured direct interfaces.

The target firmware/kernel version, actual power-loss durability, runtime RSS
and reboot behavior still need to be measured on Luckfox hardware. Those items
remain open in `plans/project.md`.

## Configuration

See `config/dhxpro.example.yaml`. The schema defines storage sizing,
authoritative mode, one or more subnets and optional relay mappings. The
optional top-level `control_socket` key overrides the local management socket
path; it must be absolute and defaults to `/run/dhxpro.sock`. Unix socket
paths are limited to about 108 bytes, so keep any override short. The
optional top-level `reservation_bump` key (`on` or `off`, default `off`)
controls whether adding or changing a reservation rectifies the MAC's
existing lease to the reserved address (see "Reservation bump" under
Reservations below).

Each subnet has:

- a stable `id` (stored in record values and subnet metadata keys),
- an optional `interface` (omit for relay-only subnets),
- a CIDR, server identifier, inclusive dynamic range and exclusions,
- router, DNS and domain options,
- lease, offer-hold and decline-hold timings,
- `incremental` or `random` allocation.

Each relay mapping binds one `giaddr` to a relay-only subnet. Direct scopes
must not overlap; relay mappings must be usable host addresses inside their
target CIDR. A relay gateway is automatically excluded from the dynamic
pool and from fixed reservations. Relayed requests are accepted through their
configured `giaddr` mapping even when they arrive on an interface that has no
direct DHCP subnet; only non-relayed traffic is restricted to configured
direct interfaces. Duplicate subnet IDs, server identifiers, overlapping
CIDRs, ambiguous interface/scope mappings and invalid options are rejected
before startup.

Validate without touching the network or store:

```sh
dhxtool config-check
```

`dhxtool preflight` additionally probes io_uring, opens and replays the store, checks
storage capabilities and state integrity, verifies each direct interface and
confirms each server identifier is assigned to its interface. It exits
non-zero when not ready. Run it while the server is stopped because it takes
the exclusive store lock.

`dhxpro` runs the same readiness checks itself before opening the store for
service or binding port 67: configuration, io_uring loopback exchange,
exclusive store access/capabilities, state integrity, direct interfaces and
server identifiers. It then repeats the post-replay integrity check; cursor
initialization or reset only happens after that check passes. A failure is
fatal.

`dhxtool smoke-test` performs the persistent put/get/flush/reopen check and
the io_uring loopback exchange. It also takes the exclusive store lock, so run
it while the server is stopped. It is the recommended post-deployment test:

```sh
dhxtool preflight
dhxtool smoke-test
```

`dhxtool mac <address>` is a pure utility (no configuration or store needed):
it prints the address in colon-separated form and the reservation and lease
keys derived from it.

```sh
dhxtool mac AA-BB-CC-DD-EE-FF
```

## Running

```sh
sudo dhxpro --config /etc/dhxpro.yaml
```

`dhxpro` takes no commands. The former `dhxpro ... serve`, `preflight`,
`smoke-test`, `config-check` and `reservation` invocations are rejected with a
pointer to `dhxtool`.

Port 67 requires root or `CAP_NET_BIND_SERVICE`. The control socket is created
with mode `0600` after the DHCP socket is bound, so only the service account
can administer a running server. The server logs diagnostics to stderr and
exits non-zero on startup failure, including validation, readiness,
storage-lock, integrity, io_uring probe, bind and control-socket failures.
SIGINT/SIGTERM trigger a bounded cancellation and drain of pending ring
operations and stop the control thread.

### Luckfox / Buildroot deployment

1. Install the static binaries at `/usr/sbin/dhxpro` and `/usr/sbin/dhxtool`.
2. Install `config/dhxpro.example.yaml` as `/etc/dhxpro.yaml` and edit it.
3. Create the storage directory with permissions for the service account,
   for example `mkdir -p /var/lib/dhxpro && chmod 750 /var/lib/dhxpro`.
4. Install `packaging/init.d/S99dhxpro` as `/etc/init.d/S99dhxpro` and make it
   executable. It logs to `/var/log/dhxpro.log`, uses `/var/run/dhxpro.pid`
   and runs an explicit `dhxtool preflight` before starting `dhxpro` (which
   also runs its own readiness checks). If `/usr/sbin/dhxtool` is missing the
   explicit preflight is skipped with a note in the log; set `TOOL=` to use
   another path or `PREFLIGHT=0` to disable it.
5. Ensure the kernel exposes `io_uring` (`CONFIG_IO_URING=y`) and that no
   other DHCP server is active on the configured interfaces.
6. Run `dhxtool --config /etc/dhxpro.yaml preflight` and `smoke-test`, then
   start the service.

## Reservations

`dhxtool reservation` works both ways. When `dhxpro` is running it connects to
the control socket and the daemon applies the change through its single-writer
coordinator; no restart is needed. When the service is stopped, the tool opens
the store directly and takes the exclusive lock. `dhxtool status` shows the
running service's PID, storage health and state counts.

```sh
dhxtool reservation list
dhxtool reservation add \
    --mac aa:bb:cc:dd:ee:ff --subnet lan --ip 192.168.1.50 --hostname printer
dhxtool reservation update \
    --mac aabbccddeeff --subnet lan --ip 192.168.1.51
dhxtool reservation disable \
    --mac aabbccddeeff --subnet lan
dhxtool reservation enable \
    --mac aabbccddeeff --subnet lan
dhxtool reservation remove \
    --mac aabbccddeeff --subnet lan
dhxtool status
```

MAC input accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`,
`aabb.ccdd.eeff` or `aabbccddeeff`. Addresses must be usable hosts inside the
subnet CIDR and must not be the server identifier, a relay gateway, an
exclusion, another reservation or a live dynamic lease. Disabled reservations
remain stored but do not claim their address and are never allocated.

### Reservation bump (`reservation_bump`)

The optional top-level `reservation_bump: on` setting (default `off`; see
Configuration above) makes reservation administration also rectify the
MAC's existing DHCP binding. The decision lives in `lease_bump_ops` in
`src/admin.rs`, shared by the online control path and the offline
`dhxtool` path. Both paths first validate the subnet, the reservation
address, and (on `add` and on address changes) that the new address is
available under the `Reject` binding policy; a validation failure aborts
before any journal write.

Only two operations consider a bump: `reservation add` (the new entry is
always enabled) and `reservation update` when the existing entry is
enabled **and** the address actually changes. `enable`, `disable` and
`remove` never bump, and neither do hostname-only or same-address
updates or updates to a disabled reservation. When a bump fires, its
operations join the reservation change in a single journal intent (see
the journal protocol under Storage model), so a crash before retirement
leaves the whole intent to be replayed at startup.

```mermaid
flowchart TD
    A["dhxtool reservation add / update<br/>online via control socket, or offline under the store lock"]
    B["admin::add / admin::update<br/>validate subnet, reservation IP, availability"]
    C{"add (new enabled entry)?<br/>or update of an enabled reservation<br/>with a changed IP?"}
    A --> B --> C
    C -- "No" --> N1["No bump considered<br/>reservation write only;<br/>existing Lease/Offer owner preserved"]
    C -- "Yes" --> D["lease_bump_ops (src/admin.rs)"]
    D --> E{"reservation_bump: on?"}
    E -- "No" --> N2["Empty bump_ops<br/>lease left exactly as it is"]
    E -- "Yes" --> F{"Lease entry exists for<br/>this MAC in this subnet?"}
    F -- "No" --> N2
    F -- "Yes" --> G{"Entry IP != new IP, not Declined,<br/>and not expired (blocks_at now)?"}
    G -- "No" --> N2
    G -- "Yes" --> H["Rectify the entry in memory<br/>ip := new IP, generation += 1, updated_at := now<br/>state, start, expiry, client_id, hostname kept"]
    H --> I["Put lease record<br/>Put ip-owner at new IP:<br/>Lease/Offer role, new generation, original expiry"]
    I --> J{"Old-IP owner absent, or same MAC+subnet<br/>Reservation owner, or<br/>same MAC+subnet Lease/Offer at old generation?"}
    J -- "Yes" --> K["Put ip-owner at old IP:<br/>BumpHold role, old generation, original expiry"]
    J -- "No" --> L["Leave the unrelated old owner untouched<br/>no BumpHold is written"]
    K --> M["Skip the separate Reservation owner at the new IP<br/>the bumped Lease/Offer owner supplies the claim"]
    L --> M
    N1 --> O
    N2 --> N["Empty bump_ops: caller writes the normal<br/>Reservation owner at the new IP<br/>(unless a live Lease/Offer owner is preserved)"]
    N --> O["One coordinator.apply journal intent:<br/>reservation put (+ old Reservation-owner delete on enabled update)<br/>+ any bump operations"]
    M --> O
```

What a bump changes, and what happens afterwards:

- **The binding itself** keeps its state (`Active` or `Offered`), start
  time, expiry, client ID and hostname. Only `ip`, `generation`
  (saturating `+1`) and `updated_at` change. A `Declined` entry is never
  moved — its quarantine belongs to the old address — and an expired
  entry does not block anything, so neither is rectified.
- **The old address** keeps a separate `BumpHold` IP-owner entry
  (`OwnerRole::BumpHold` in `src/model.rs`) carrying the pre-bump
  generation and the original expiry, unless that entry would replace an
  unrelated owner. The allocator treats a `BumpHold` as blocking the
  address for everyone, and the periodic `expire_state` scan in
  `src/alloc.rs` deletes only that owner entry at the original expiry —
  independently of the bumped binding, so renewing or releasing the
  moved lease at the new address neither extends nor clears the hold.
  The integrity check treats `BumpHold`, like `Decline`, as a hold that
  is independent of the current lease entry.
- **The new address** is owned by the bumped binding as a `Lease` or
  `Offer` owner, not as a permanent `Reservation` owner, for as long as
  that binding lives. When it expires or is released, owner cleanup
  restores the permanent `Reservation` owner (generation `+1`, no
  expiry) if the enabled reservation still points at that address, and
  deletes the owner entry otherwise.
- **When no bump fires** (`reservation_bump: off`, no lease entry in the
  subnet, the lease already at the reserved address, or a declined or
  expired entry), the lease is left untouched and the caller writes the
  normal `Reservation` owner at the new address. The reservation command
  itself sends no DHCP packet; it only changes stored state, which the
  client picks up on its next DISCOVER, REQUEST or renewal.

For example, with `reservation_bump: on`, a MAC holding an active lease
at `192.168.1.120` (generation 1, expiring at `T`) that is given a
reservation at `192.168.1.111` ends up with its lease entry at
`192.168.1.111`, generation 2, still expiring at `T`; an `ip-owner` entry
for `192.168.1.111` in the `Lease` role, and a `BumpHold` entry for
`192.168.1.120` that frees that address at `T`.

Reservation and lease listings stream records over Unix sockets using
io_uring. The client can cancel a stream, and `dhxtool` renders records
incrementally for online and offline backends. MAC columns and command
confirmations use lowercase colon-separated octets; storage keys and control
frames keep the compact 12-hex form.

|Layer / File(s)|Summary|
|:---|:---|
|**io_uring transport and requirements** <br> `src/uring.rs`, `src/net.rs`, `ARCHITECTURE.md`|Adds cancellable socket I/O with `RECV`, `SEND`, `TIMEOUT` and `ASYNC_CANCEL` support checks. Updates the architecture description of the streams and kernel requirements.|
|**Control protocol streaming** <br> `src/error.rs`, `src/control.rs`, `tests/cli.rs`|Adds server-side frame sending and callback-based client streams for reservations and leases. Reservation snapshots are sorted; lease pages stream in store key order without sorting. Handles cancellation, frame validation, remote errors and premature closure. Covers both record kinds with cancellation, multi-frame and multi-page tests.|
|**Incremental listing output** <br> `src/tool/reservation.rs`, `src/tool/lease.rs`, `src/tool/listing.rs`, `src/tool/format.rs`, `src/tool/main.rs`, `Cargo.toml`|Online and offline backends pass records to a shared incremental renderer. The CLI writes and flushes rows as they arrive, prints `no reservations` or `no leases` for an empty listing, and maps cancellation to exit code 130. Lease listing streams bounded pages without sorting. MAC columns and confirmation messages render as lowercase colon-separated octets while keys stay compact. The package version changes to `0.1.3`.|

### Sequence Diagram(s)

```mermaid
sequenceDiagram
  participant dhxtool
  participant ControlClient
  participant ControlSocketUring
  participant Daemon
  dhxtool->>ControlClient: Request reservation or lease stream
  ControlClient->>ControlSocketUring: Receive record frames
  Daemon->>ControlSocketUring: Send chunks and end marker
  ControlClient->>dhxtool: Deliver each complete record
```

## Leases

`dhxtool lease list` is read-only: leases are created, renewed, released and
expired by the DHCP state machine, never by the tool. The command uses the
running service's control socket when available and otherwise opens the store
with the same exclusive lock as the other offline commands. Both paths stream
records in bounded pages in store key order and render one row per subnet entry.

Leases are not sorted and the listing is not a point-in-time snapshot. Online,
the daemon fetches one page under the state lock, releases it, sends the page,
and then fetches the next page. The offline path performs the same bounded scan
while holding the store lock. This keeps time-to-first-row and peak memory low
even when the store contains many leases.

```sh
dhxtool lease list
```

The columns are MAC (lowercase colon-separated octets), subnet, IP, lease
state (`offered`, `active` or `declined`), the time at which that entry stops
blocking the address, hostname and last update time. State is shown exactly as
stored; the periodic maintenance scan removes entries once their offer, lease
or quarantine window expires.

The change adds bounded lease scans to storage and lease-list streaming to the control protocol. `dhxtool lease list` reads from the running service or directly from the store. Reservation and lease listings use shared incremental rendering and cancellation support.

|Layer / File(s)|Summary|
|:---|:---|
|**Bounded lease scans** <br> `src/storage/repo.rs`, `src/storage/coordinator.rs`, `src/storage/mod.rs`|The repository and coordinator expose paged lease scans in store-key order. The existing lease lookup and paged scans share record decoding and validation.|
|**Lease control stream** <br> `src/control.rs`|The control protocol adds lease-list request and response variants. The daemon serves lease pages, and the client adds buffered, callback-based, and cancellable lease-stream methods.|
|**Shared listing output** <br> `src/tool/listing.rs`, `src/tool/reservation.rs`, `src/admin.rs`|A shared renderer handles incremental output and cancellation. Reservation listing delegates rendering to it, and the admin listing function is renamed to `list_reservations`.|
|**Lease CLI and release updates** <br> `src/tool/lease.rs`, `src/tool/main.rs`, `tests/cli.rs`, `ARCHITECTURE.md`, `CHANGELOG.md`, `Cargo.toml`, `plans/project.md`|The CLI adds `lease list` with service and offline store paths. Tests cover its output and both paths. The package version, changelog, architecture documentation, and verification snapshot are updated.|

### Sequence Diagram(s)

```mermaid
sequenceDiagram
  participant LeaseCommand as lease::run
  participant Client as ControlClient
  participant Server as serve_lease_listing
  participant Coordinator as StateCoordinator
  participant Renderer as listing::render
  LeaseCommand->>Client: Request cancellable lease stream
  Client->>Server: Send ListLeases
  Server->>Coordinator: Fetch lease page
  Coordinator-->>Server: Return lease records
  Server-->>Client: Send lease chunks and stream end
  Client-->>LeaseCommand: Deliver lease records
  LeaseCommand->>Renderer: Render formatted rows
```

## Recovery and backup

- On startup, incomplete journal intents are replayed before DHCP is served.
- Expired offers, leases and declines are scanned every 10 seconds. Cleanup
  checks the lease generation before deleting an owner entry. If the address
  still has an enabled fixed reservation, cleanup restores that reservation as
  the permanent owner instead of deleting it.
- Storage health is checked on every mutation. A failure stops new offers and
  ACKs until replay recovery succeeds. A failed startup replay or an
  inconsistent post-replay state is fatal rather than a warning.
- Stop the service before copying the FeOxDB file and its `.lock`/journal
  state. A backup taken while the service is running is not guaranteed
  consistent. Restore the entire storage directory, not individual keys.
- The store file is preallocated to `file_size_mib`; size it for the expected
  reservation/lease count before deployment.

## Test status

Host validation currently covers 201 tests: 162 library unit tests (raw DHCP
wire validation, the in-tree DHCP codec, DHCP state machine, relay routing,
allocation, reservations, lease listing and paged streaming, quarantine
restoration, journal crash boundaries, replay, storage locking, configuration
validation, control framing, stale/live socket handling, control-server
reservation management and lease streaming, io_uring loopback/cancellation and
preflight), 25 unit tests inside the two binaries (argument parsing, the
service-only contract, reservation and lease listing formats, MAC formatting,
lock-contention messages, status rendering) and 14 black-box tests in
`tests/cli.rs` that run both executables against a temporary store (reservation
lifecycle across separate processes, online management through a control
server, offline and online lease listing, validation failures, lock contention,
stale-socket fallback, config-check, smoke-test, `status`, `mac`, help and
version output).
`cargo clippy --all-targets -- -D warnings` is clean.

The `validator/` package adds a pnpm-driven DHCPv4 end-to-end suite that boots
the real release binaries on an isolated veth/network namespace and exchanges
packets on UDP ports 67 and 68. It covers direct and relayed DORA, reservations,
authoritative NAKs, RELEASE, DECLINE quarantine, INFORM, renewal, option 82 and
restart persistence. No npm runtime dependencies are required.

```sh
cd validator
pnpm install
pnpm test
```

The runner builds `target/release/dhxpro` and `target/release/dhxtool` first
(the tool seeds reservations while the server is stopped) and enters its own
network namespace. It works without host root when unprivileged user namespaces are
enabled; otherwise run it as root. See `validator/README.md` for environment
overrides and current limitations.

The ARM cross-build and ABI check pass locally and the ELF is a static
`ELF32` ARM executable with no `INTERP` or `NEEDED` entries. Running on the
actual Luckfox kernel/filesystem, power-loss durability and measured target
RSS are still required before claiming production readiness. See `plans/project.md` for the
remaining target milestones.
