# dhxpro performance plan: energy, memory, storage

Development environment: Arch Linux.

Evidence tags used throughout:

- **[M]** measured by me
- **[D]** derived from measurements
- **[C]** read from code, not yet measured
- **[E]** estimate

**Measurement caveat.** Numbers come from an x86_64 sandbox VM (Linux 6.18, 1 vCPU, glibc dynamic build, rustc 1.89) using the repo's own release profile. This is not ARMv7 musl and not real flash.

- Counts such as wakeups/s, threads, FDs, and fsyncs or syscalls per lease are architecture-independent.
- CPU ticks, wall times and RSS in bytes will differ on the Luckfox.
- The setup reproduced your numbers exactly: 10 FDs, 2 of them sockets.

---

## 1. Summary

Four things explain almost everything you are seeing.

1. **FeOxDB's io_uring runs in SQPOLL mode.** A kernel thread (`iou-sqp-*`) busy-polls for 1 s after every disk submission. It consumed 394 of 414 CPU ticks (95%) in a 100-lease run [M]. Your 0.7-2% CPU is consistent with about 25-70 journaled mutations per hour, each causing roughly 1 s of one core spinning [D]. This is a hypothesis to confirm on the target (see the Appendix script). Removing SQPOLL cut CPU for 200 leases from 679 to 51 ticks and wall time from 4.9 s to 0.95 s [M].
2. **About 23 idle wakeups per second, 86% of them from two polling loops.** The control thread polls `accept` every 100 ms. FeOxDB's periodic flush thread sleeps 100 ms in a loop. Neither is needed.
3. **Every lease write is hugely amplified.** One DORA exchange costs about 30 `fsync`s and about 160-178 KiB of device writes [M]. FeOxDB stores each record in at least one 4 KiB block, and the redo journal flushes 3 times per mutation, with about 5 fsyncs inside each FeOxDB flush [M].
4. **Several full-store scans.** Every DISCOVER from a new client scans and decodes all owner and reservation records. A scan of all owners also runs every 10 s [C].

Smaller items: `hash_bits: 16` makes RSS grow about 4.5x faster per lease, the store is opened 2-3 times at boot, an interface-name lookup costs a socket round-trip per packet, and logging issues about 16 `write(2)` calls per line.

### Projected outcomes

| Metric | Now | After Phase 1 | After Phase 2 | After Phase 3 (end state) |
|---|---|---|---|---|
| Idle wakeups/s | ~23 [M] | ~1.3 [M] | main thread 0 [M]; only `iou-wrk` 0.2 remains | ~0 |
| Threads | 6 [M] | 4 [M] | 4 [M] (3 only if P2-4 is done) | 1 [E] |
| FDs | 10 [M] | 10 [M] | 11 [M] (+signalfd) | 7-8 [E] |
| CPU, 200 leases (host ticks) | 679 [M] | 53 [M] | see 3,000-lease row | lower still [E] |
| 3,000 leases, total time / main-thread CPU | n/a | 141 s / 7,661 ticks [M] | 4.5 s / 153 ticks [M] | lower still [E] |
| fsync per new lease | 30 [M] | 30 [M] | ~15 [D] | 1 [E] |
| Device writes per new lease | ~160-178 KiB [M] | ~158 KiB [M] | ~80-90 KiB [D] | under 1 KiB [E] |
| RSS growth per lease | 10.5 KB [M] | 2.3 KB [M] (with `hash_bits: 10`) | ~2 KB | ~0.2 KB [E] |
| On-disk per lease | 8 KiB [M] | same | same | ~100 B [E] |
| Store file | 64 MiB sparse | 8-16 MiB | same | ~1 MiB [E] |

---

## 2. Baseline evidence

### 2.1 File descriptors (matches your 10 and 2)

| FD | What |
|---|---|
| 0, 1, 2 | stdio (log file via init script) |
| 3 | `state.feox.lock` |
| 4, 5 | store file, plus a `try_clone` duplicate inside FeOxDB |
| 6, 7 | two io_uring instances (DHCP ring and FeOxDB disk ring) |
| 8, 9 | UDP socket and control Unix listener (the 2 sockets) |

### 2.2 Threads and idle wakeups (10 s idle) [M]

| Thread | Wakeups/s | Source |
|---|---|---|
| `dhxpro-control` | 10 | `ACCEPT_POLL` 100 ms loop, `src/control.rs:61`, `:415-424` |
| FeOxDB periodic flush | 10 | `thread::sleep(100ms)`, `patches/feoxdb/src/storage/write_buffer.rs:397-401` |
| FeOxDB write worker | 2 | `recv_timeout(500ms)`, `write_buffer.rs:534` |
| main thread | 1 | 1 s `TIMEOUT` tick, `src/net.rs` (`TIMER_INTERVAL_SECONDS`) |
| `iou-wrk` | 0.2 | io-wq worker |
| `iou-sqp` | 0 idle, 100% for 1 s after each submit | SQPOLL, `patches/feoxdb/src/storage/io.rs:270-273` |

`strace` over 10 s idle also showed 110 failed `accept4` calls and 176 `sched_yield` calls.

### 2.3 CPU: SQPOLL experiment [M]

| Build | CPU ticks, 200 leases | Wall, 200 leases | Startup CPU |
|---|---|---|---|
| As-is | 679 | 4.89 s | ~100 ticks (1 s) |
| `setup_sqpoll` removed | 51 | 0.95 s | 1 tick |

FeOxDB already calls `submit_and_wait` on each batch, so SQPOLL adds nothing there. On a single core the spinning thread also competes with the real work.

### 2.4 Storage cost per new lease (one DORA = 2 journaled mutations) [M]

- Syscalls: 30 fsync, 26 pwrite64, 27.5 pread64.
- Device writes: about 37-42 requests, about 157-178 KiB.
- One offline `reservation add` (1 mutation) traced to 14 fsyncs and 12 extra 4 KiB metadata writes (two superblock copies, allocation-journal slots, `\0DELETED` markers). Record data comes on top of that.
- On disk: 1,636 KiB after 200 leases, about 8 KiB per lease (lease plus owner, one 4 KiB block each). `sectors_needed = data.len().div_ceil(FEOX_BLOCK_SIZE)`.
- The journal protocol flushes 3 times per mutation (`src/storage/coordinator.rs:260, 276, 283`).

Illustration [D]: 50 clients on 1 h leases make about 2,400 renewals per day. At roughly half a DORA's cost per renewal, that is about 0.2 GB/day, or about 75 GB/year, of flash writes for state that is a few tens of KB.

### 2.5 Memory [M unless noted]

- Idle RSS 4.1 MB (3.0 MB file-backed, 1.0 MB anon). Startup peak (`VmHWM`) is about 8.0 MB, about double steady state. This is consistent with the store being opened for preflight, closed, then reopened [C].
- Growth over 200 leases, in anonymous memory:

| `hash_bits` | Growth | Per lease |
|---|---|---|
| 16 (the example config) | +2.1 MB | 10.5 KB |
| 10 | +0.46 MB | 2.3 KB |
| 8 | +0.43 MB | 2.2 KB |

- `max_memory_mib` 64 vs 4 made no difference at this scale.
- The hash-bits effect is consistent with the presized table faulting in a page per distinct bucket. Confirm with `smaps`.
- Hot-path heap churn [C]:
  - `select_subnet(...).cloned()` clones the whole `SubnetConfig` per packet (`src/server.rs:224`).
  - `parse_ingress` copies the payload to a `Vec`.
  - `SendOp` uses 5 separate `Box` allocations plus a payload clone, stored in a `HashMap`.
  - A fresh `Vec` of completions is built every loop iteration.
- Syscall waste per lease [M]:
  - 2 `socket`+`ioctl`+`close` triples, from `if_indextoname` on each packet.
  - About 32 `write(2)` calls from unbuffered `eprintln!`.
  - The log grows 133 B per lease with no rotation in the init script.

### 2.6 Binary and dependencies

- ARM release binaries are 1,088,312 B (`dhxpro`) and 1,047,360 B (`dhxtool`), per `ARCHITECTURE.md`.
- `.text` by crate (host build) [M]:

| Crate | .text |
|---|---|
| std | 306 KiB |
| dhxpro | 269 KiB |
| clap_builder | 118 KiB (13%) |
| feoxdb | 101 KiB (11%) |
| yaml (libyaml_rs + yaml_serde) | 51 KiB |

- The dependency graph has 73 unique crates, 45 of them in FeOxDB's closure.
- Untouched file-backed pages do not count toward RSS, so binary trimming mostly helps flash, and only slightly helps RAM.

---

## 3. Targets

| Area | Target |
|---|---|
| Energy | Idle wakeups <= 1/s after Phase 1 and ~0 after Phase 2; no busy-polling thread anywhere; CPU per lease dominated by syscalls, not spin |
| Memory | Steady-state anon RSS <= baseline minus 1 MB; growth <= 0.5 KB per lease; startup peak ~ steady state; no allocations in the steady-state packet path |
| Storage | <= 1 `fdatasync` per committed lease; <= 1 KiB written per lease; state file sized to the pool (about 1 MiB) rather than 64 MiB; no unbounded log growth |

**Constraints from the repo:** keep `PROTOCOL_VERSION = 1` (`AGENTS.md` forbids bumping it). Keep the guarantee that an ACK is sent only after state is durable. Keep "no silent fallback backend" for DHCP I/O. Anything that changes the storage engine needs an explicit `ARCHITECTURE.md` update.

---

## 4. The plan

### Phase 0: Measurement harness (do first, about 1 day)

**P0-1. Reproducible counters, not timings.** The Appendix script reports per-thread wakeups/s, CPU ticks/s, FDs and RSS. Add a second script that starts the daemon in the veth/netns rig, runs N DORAs and prints fsync, pwrite and write counts per lease from `strace -f -c`, plus sectors written from `/sys/block/<dev>/stat`. These counters are deterministic, so they can gate CI, unlike CPU time. (`measurement/load.sh` and `client.py` in the zip are a starting point.)

**P0-2. Arch tooling.** Verify the names with `pacman -Ss`:

```sh
sudo pacman -S --needed rustup base-devel clang lld perf strace ltrace valgrind heaptrack \
  bpftrace sysstat iproute2 kea hyperfine powertop pnpm
rustup toolchain install stable nightly && rustup target add armv7-unknown-linux-musleabihf
cargo install cargo-bloat cargo-flamegraph cargo-llvm-lines
```

- `perfdhcp` (from `kea`) generates DHCP storms. Check `man perfdhcp` for flags.
- `pidstat -w -t -p $(pidof dhxpro) 1` shows per-thread context switches.
- Keep the repo's `scripts/bootstrap-arm-musl.sh` for the cross toolchain.
- I believe QEMU user-mode does not emulate io_uring, so `dhxpro` cannot run under it (verify). Use host x86_64 builds plus the existing `validator/` suite for the development loop, and the real Luckfox (or `qemu-system-arm` with an io_uring kernel) for final ARM numbers.

**P0-3. Record the on-device baseline** with the Appendix script, including `iou-sqp-*` stime, to confirm the SQPOLL hypothesis.

---

### Phase 1: Quick wins (patches and config, roughly 1-3 days)

Items P1-1, P1-2, P1-3, P1-6 and P1-7 are implemented in `phase1-experiment.patch` (36 lines added, 39 removed across 5 files) and measured; all 201 existing tests passed on the patched copy.

**P1-1. Remove SQPOLL.** [M: -92% CPU]

```diff
 // patches/feoxdb/src/storage/io.rs:270
 let ring: Option<IoUring> = IoUring::builder()
-    .setup_sqpoll(IOURING_SQPOLL_IDLE_MS)
     .build(IOURING_QUEUE_SIZE)
     .ok();
```

Also drop the queue size from 256 to about 16 and record the change in `patches/feoxdb/PATCH.md`. Remove the now-unused `IOURING_SQPOLL_IDLE_MS`.

**P1-2. Remove the FeOxDB periodic flush thread and the worker's 500 ms timeout.** [M: idle wakeups 23 -> ~1.3/s together with P1-3]
- Every dhxpro write goes through the journal protocol with explicit `flush()` calls (`coordinator.rs:255-316`), so the timed flush is redundant. Add a builder flag such as `.periodic_flush(false)` and skip spawning the thread.
- Replace the worker's `recv_timeout(500ms)` with a blocking `recv()`, and wake it at shutdown by sending a sentinel `FlushRequest` after setting the shutdown flag (done in `finish_shutdown`).
- Also give the remaining threads a small stack via `thread::Builder::stack_size` (virtual memory only).

**P1-3. Stop polling `accept`.** [M]
- In `src/control.rs`, make the listener blocking and wake it at shutdown with `libc::shutdown(fd, SHUT_RDWR)` on the listening socket. This worked on the host kernel (shutdown took 0.01 s); verify on the target kernel, with a self-connect as a fallback.
- Keep the 250 ms read timeout only on accepted connections.
- Remove the now-dead `WouldBlock` arm and `ACCEPT_POLL`.

**P1-4. Open the store once at boot.** [C]
- `main.rs` runs `preflight::run`, which opens and closes the store, then `DhcpServer::new` opens it again. The init script runs a third open via `dhxtool preflight`. Each open spawns threads and (before P1-1) triggers an SQPOLL spin.
- Run the integrity checks on the already-open coordinator.
- Make the init script's preflight opt-in or run it only after upgrades. `dhxtool` offline commands keep working.

**P1-5. Right-size the config defaults.** [M]
- `hash_bits`: derive `ceil(log2(2 x expected_leases))` clamped to 8-12. Use 10 in the example config instead of 16.
- `max_memory_mib`: 64 -> 4-8.
- `file_size_mib`: at 8 KiB per live lease, 64 MiB holds about 8,000 leases before CoW and fragmentation headroom. Size it to the pool and have `dhxtool config-check` print the estimate.

**P1-6. Cache ifindex -> name.** [M: per-lease `socket`/`ioctl`/`close` 2 -> 0]
`interface_name()` in `src/net.rs` calls `if_indextoname`, which creates a socket each time. Keep a small array of `(ifindex, name)` and drop an entry on a lookup miss (the experiment cache never invalidates).

**P1-7. Fix logging.** [M: `write(2)` per lease 32 -> 2]
- Format each line into one buffer and issue a single `write_all`. The experiment shadows `eprintln!` in `server.rs`; production code should use a real `log_line()` helper.
- Make per-packet lines opt-in; keep errors and startup lines.
- In `packaging/init.d/S99dhxpro`, point logs at tmpfs or rotate and cap them.

**P1-8. Build-profile experiments.** [E, measure each]
- Compare `opt-level = "s"` against `"z"`.
- Try `-C target-cpu=cortex-a7` (confirm the SoC and NEON/VFP flags first).
- Keep `lto=fat`, `codegen-units=1`, `panic=abort` and `strip` as they are.

**Measured Phase 1 result (P1-1, 2, 3, 6, 7 together) [M]:**

| Metric | Before | After |
|---|---|---|
| Idle wakeups/s | ~23.2 | ~1.3 (main 1.1, `iou-wrk` 0.2) |
| Threads | 6 | 4 |
| CPU, 200 leases | 679 ticks | 53 ticks |
| Wall, 200 leases | 4.89 s | 0.97 s |
| Startup CPU | ~100 ticks | 0 ticks |
| `write(2)` per lease | 32 | 2 |
| `socket`+`ioctl`+`close` per lease | 2 each | 0 |
| fsync / pwrite64 / pread64 per lease | 30 / 26 / 27.5 | unchanged |
| FDs, sockets | 10, 2 | 10, 2 |
| Shutdown time | n/a | 0.01 s |

**Gate for Phase 1:** `iou-sqp` absent; idle wakeups <= 2/s; 200-lease CPU <= ~60 ticks on the reference host; `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, `validator` e2e, `dhxtool preflight` and `smoke-test` all green. (Clippy was not run on the experiment patch.)

---

### Phase 2: Event loop, allocator and write reduction (about 1-2 weeks)

**Status:** P2-1, P2-2 and P2-3 are implemented in `phase2-experiment.patch` (incremental on Phase 1; 449 insertions, 115 deletions across 7 files) and measured. P2-4 to P2-9 are not started. All 202 tests pass (the 201 existing plus one new index-consistency test).

**Measured Phase 2 results [M]:**

| Test | Phase 1 only | Phase 1 + P2-1/2/3 |
|---|---|---|
| 3,000 new leases, /20 pool, time per 500-lease chunk | 4.5 s growing to 35 s (linear in leases held) | 0.70-0.84 s, flat |
| 3,000 leases total wall time | 141 s | 4.5 s |
| Main-thread CPU for 3,000 leases | 7,661 ticks | 153 ticks |
| Idle, no leases: main-thread wakeups/s | 1.1 | 0.0 |
| SIGTERM to exit | 0.01 s | 0.04 s |
| FDs | 10 | 11 |
| 20 leases at 60 s, left alone | n/a | all 20 cleaned at expiry (`leases: 0`, `ip owners: 0`) |

The fsync and write counts per lease are unchanged; they belong to Phase 3.

**P2-1. In-memory state index.** [M, implemented]
- Today `load_blocked()` (`src/alloc.rs`, ~line 75) scans and decodes all owners and reservations for each new DISCOVER, and `expire_state()` (~line 781) does it again every 10 s. That is O(N) per DISCOVER and O(N^2) in a post-outage storm.
- At boot, load once into `HashMap<Ipv4Addr, IpOwner>` and a reservation-by-IP index. Update both write-through inside `StateCoordinator::apply`. The store stays the durable source of truth.
- Implemented as `src/storage/index.rs` (`StateIndex`): owners by IP, a `BTreeSet<(expires_at, ip)>` for expiry order, reservations by key, and an enabled-reservation-by-IP map. It loads lazily on first use, is updated in `apply_op` after each successful store write, and is dropped (and rebuilt on demand) after any failed journal run or index decode error.
- `Blocked`/`load_blocked` are gone. The allocator now asks the index per candidate address (`eligible()`, `live_owner()`), because holding a borrow of the index across `commit_offer` (which needs `&mut` coordinator) does not compile.
- `expire_state` now walks only the expired range of the expiry set, earliest first. The previous order was store key order, so tests that depend on cleanup order are the thing to watch.

**P2-2. Deadline-driven timer.** [M, implemented]
- Keep a min-heap of `(expires_at, ip, generation)` with lazy invalidation. Arm one `IORING_OP_TIMEOUT` for the head only.
- Idle with no leases means no timer. Add a safety wake every 5 minutes for wall-clock jumps. Keep the 5 s retry only while storage is unhealthy.
- This replaces the 1 Hz tick and the 10 s scan.
- Implemented: `DhcpServer::next_timer_delay()` returns the seconds to the earliest expiry (at least 1, at most 300), or 5 s while storage is unhealthy. `tick()` scans only when something has expired, and retries entries that cannot be cleaned yet at most every 10 s, so a stuck entry cannot cause a busy loop.
- In `net.rs` the timer is armed for that delay. After handling a receive, if a new offer would expire earlier than the armed timer, the loop submits `IORING_OP_TIMEOUT_REMOVE` and re-arms. This path was exercised by the 60 s lease test above (timer armed at 300 s, then pulled in to about 10 s).

**P2-3. Signal handling without a timer.** [M, implemented] Block SIGINT/SIGTERM, create a `signalfd`, and read it with `IORING_OP_READ` on the main ring. This costs +1 FD and removes the need for the 1 s tick to notice shutdown.
- `block_shutdown_signals()` must run before any thread is spawned, so `serve()` calls it first, ahead of preflight and store open. The old handler plus `SHUTDOWN` flag approach would not wake a main thread blocked in the ring if the kernel delivered the signal to another thread.
- Startup consequence: a SIGTERM during the first moments of startup stays pending until the signalfd read is armed.
- `IORING_OP_READ` and `IORING_OP_TIMEOUT_REMOVE` were added to the startup opcode probe. Verify both on the target kernel.

**P2-4. (Optional) Move the control channel onto the main ring.**
- Use `IORING_OP_ACCEPT`/`RECV`/`SEND` with link timeouts. This removes the control thread, the `Arc<Mutex<DhcpServer>>` and the thread stack.
- It is the largest refactor in this phase. With P1-3 done, the energy benefit is already captured, so do this only for the simplicity and memory gain.

**P2-5. Zero-allocation packet path.** [C]
- Preallocate a TX slab of about 8 slots (each ~640 B) in one `Box`. Use `user_data` as the slot index with a free bitmap. This replaces `HashMap<u64, SendOp>` and its 5 boxes per send.
- Borrow the RX slice instead of copying to `Vec`.
- Use `Arc<SubnetConfig>` or an index instead of `.cloned()`.
- Use a fixed array instead of the per-iteration completions `Vec`.
- Reducing heap churn matters more on musl, whose allocator fragments more easily.

**P2-6. Group commit.** After draining a batch of CQEs, apply all mutations, issue one durable flush, then submit all replies. A storm of N clients then costs one flush, not N.

**P2-7. Keep OFFERs in RAM only.** [D: halves mutations per DORA, about -50% bytes and fsyncs per lease]
- An offer is a 60 s hold. Losing it in a crash is harmless if REQUEST in SELECTING state can implicitly allocate a free address.
- The current test `offered_lease_is_revalidated_before_ack` assumes a stored offer, so this needs a deliberate semantics change plus tests.

**P2-8. Renewal write avoidance ("persist-ahead").** [E]
- Persist an upper-bound `blocks_until = now + k x lease` and skip writes while the in-memory expiry stays below it. After a crash the bound can only hold an address longer, never release it early.
- With k=3 and renewals at T1 (50%), about 1 write per 5 renewals [D].
- `dhxtool lease list` should show both the real and persisted expiry. This is similar in spirit to Kea's lease caching.

**P2-9. Non-durable garbage collection.** Expired entries are already treated as expired on read, so cleanup deletes need no flush. RELEASE can also be non-durable, since losing it errs in the safe direction.

**Gate for Phase 2:** idle main-thread wakeups 0 with no leases (met for P2-1/2/3); `perfdhcp` storm of 500+ clients with flat memory and sub-linear CPU; zero heap allocations per packet in the steady state (check with `heaptrack` or `ltrace -e malloc`).

---

### Phase 3: Storage engine

**P3a. Interim: deferred retirement, 3 flushes -> 1.** [D: ~6x fewer fsyncs and bytes per mutation]

```
apply():      put_intent; flush            // the one durable decision
              apply ops (no flush); pending.push(seq)
checkpoint(): flush; delete intents in strict seq order; flush
              (when pending >= 32, one-shot idle timer after the last mutation, or at shutdown)
```

- Replay is idempotent only if intents are retired as a prefix. Retiring #9 while #5 survives would resurrect stale state. Add a test for exactly that case.
- Durability is unchanged: the ACK still follows a durable intent, and replay at boot reconstructs state.
- Estimated from the measured per-flush cost (~5 fsyncs and ~27-30 KiB per flush).

**P3b. End state: replace FeOxDB with a purpose-built WAL plus snapshot.** [E]

- **Why.** The data is a few tens of KB. FeOxDB adds 4 threads, 4 of the 10 FDs, 45 crates, ~9,000 lines of vendored and patched code, and the 4 KiB-per-record layout.
- **Layout.**
  - Log of small checksummed groups: `len:u16 | type:u8 | seq:u32 | postcard payload | crc32c:u32`.
  - Pad each commit group to 512 B and call `fdatasync` once per group.
  - Replay stops at the first bad CRC (torn tail).
  - Compact into `state.snap` (write temp, `fdatasync`, `rename`, fsync the directory) when the log exceeds about 256 KiB. Also compact at clean shutdown.
  - Flock the data file itself, which removes the separate `.lock` file.
- **In-memory.** Compact lease and reservation structs with an IP-indexed owner table. This is the P2-1 index, now the primary store.
- **Tooling.** Offline `dhxtool` opens the file under the same lock. The control protocol stays at version 1.
- **Migration.** Add a feature-gated `dhxtool migrate-feox` that reads the old `.feox` once, and remove it after a release.
- **Expected.** 1 fdatasync and under 1 KiB per lease; file about 1 MiB; threads 1; FDs 7-8; the `iou-wrk` thread and FeOxDB's ring disappear.
- **Risk.** High, because it is correctness-critical code. It requires the crash testing in section 5.

I recommend doing P3a as a bridge now and P3b as the planned replacement, rather than deep-patching FeOxDB's metadata and allocation-journal machinery to cut its own fsyncs.

---

### Phase 4: Flash footprint of the binaries

**P4-1. Drop `clap` from `dhxpro`.** It only accepts `--config`. Hand-parsing saves about 118 KiB of `.text`, 13% on host [M]. Keep or slim `clap` in `dhxtool`.

**P4-2. Multicall binary.** Ship one executable that dispatches on `argv[0]`, with `dhxtool` as a symlink. This saves roughly 0.8 MB of flash [E]. Both CLIs and the "`dhxpro` takes no commands" contract stay intact.

**P4-3. Optional, after P3b:** evaluate a smaller YAML path (about 51 KiB today) and a nightly `-Zbuild-std` size build. Check the exact flag names against your nightly, since they have changed recently.

---

### Phase 5: Deployment on Buildroot

- Put logs on tmpfs and keep the control socket on `/run` (already the default). Mount the state partition `noatime`.
- Set an `oom_score_adj` for the daemon.
- Verify the kernel's cpufreq governor on the device; this is not something I measured.
- Check the Luckfox SDK kernel version. If it is 5.10-based, keep all new io_uring usage to opcodes available there (`ACCEPT`, `RECV`, `SEND`, `READ`, `TIMEOUT`, `LINK_TIMEOUT`, `ASYNC_CANCEL`).

---

## 5. Validation and guardrails

- **Per-phase gates:** `cargo fmt`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test`, `cargo doc --no-deps`, `scripts/check-static-arm.sh`, and `cd validator && pnpm test`.
- **CI counters (deterministic):** fail the build if idle wakeups/s, thread count, FD count, or fsync/write bytes per lease exceed budget. Wall-clock timings are not reliable gates.
- **Crash consistency (required for P2-7, P2-8, P3a, P3b):**
  - Extend the existing `Fault` injection.
  - Add a property test that truncates and corrupts the log at every byte boundary and asserts the state equals a valid prefix.
  - Optionally add a `dm-flakey` run on Arch.
  - Include the out-of-order retirement case from P3a.
- **Load:** `perfdhcp` against the veth rig, with and without relay (`validator/` already covers relay and option 82).
- **Final numbers:** run the Appendix script on the Luckfox. Use a USB power meter or INA219 for real energy; wakeups/s and CPU-ms/s are only proxies.

## 6. Risks

- **Semantics changes** (P2-7, P2-8, P2-9) need explicit design review and tests. Safe-direction crash behavior (addresses held longer, never released early) is the rule to enforce.
- **Vendored FeOxDB patches** (P1-1, P1-2) must be recorded in `patches/feoxdb/PATCH.md`.
- **P3b** is a storage-engine rewrite. Gate it on the crash suite, ship migration, and document the decision in `ARCHITECTURE.md`.
- **Single-threading** (P2-4, P3b) removes the lock contention path, but long control-stream requests must be paged and cancellable so they cannot delay DHCP replies.

## 7. Suggested order

1. P0-1, P0-3, then P1-1 through P1-4 as one small PR, since these give most of the energy gain.
2. P1-5 through P1-8.
3. P2-1, P2-2, P2-3 and P2-5.
4. P3a.
5. P2-6 through P2-9.
6. P3b with migration.
7. Phase 4.

---

## Appendix: on-device measurement script (tested under plain `sh`)

It reports per-thread wakeups and CPU, FDs and memory. On the host (before the Phase 1 patch) it produced: control thread 10 wakeups/s, FeOxDB flush thread 10, worker 2, main 1, `iou-wrk` 0.2; 10 FDs, 2 sockets; RSS 4.1 MB.

```sh
#!/bin/sh
# usage: dhx-snap.sh [seconds]
PID=${PID:-$(pidof dhxpro 2>/dev/null || pgrep -x dhxpro)}; N=${1:-10}
snap() { for t in /proc/$PID/task/*; do
  printf '%s %s %s %s\n' "$(tr ' ' _ < $t/comm)" \
    "$(awk '/^voluntary_ctxt/{print $2}' $t/status)" \
    "$(awk '{print $14+$15}' $t/stat)" "${t##*/}"; done; }
snap > /tmp/s1; sleep "$N"; snap > /tmp/s2
paste /tmp/s1 /tmp/s2 | awk -v n="$N" '{printf "%-18s wakeups/s=%5.1f cpu_ticks/s=%5.2f\n",$1,($6-$2)/n,($7-$3)/n}'
echo "fds: $(ls /proc/$PID/fd | wc -l)  sockets: $(ls -l /proc/$PID/fd | grep -c 'socket:')"
grep -E 'VmRSS|VmHWM|RssAnon' /proc/$PID/status
```

Run it idle, then again right after a lease burst. A large `iou-sqp-*` CPU figure after the burst confirms the SQPOLL diagnosis on your hardware.

## Not done in this pass

- Nothing was run on ARM or real flash.
- P1-4, P1-5 beyond the `hash_bits` result and P1-8 are unmeasured, as are P2-4 to P2-9 and Phases 3-5.
- The `iou-wrk` thread still wakes about 0.2 times per second; it should disappear only when FeOxDB is replaced (P3b) or runs without its ring.
- clippy was not run on the Phase 1 or Phase 2 patches.
- The hash-table page-touch explanation for the memory growth is unconfirmed.
- Package names and `perfdhcp` flags above are from memory and need checking on Arch.
- The Phase 1 experiment patch has not been run through `cargo clippy -D warnings`.
