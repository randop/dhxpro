//! Typed `FeOxDB` access.
//!
//! `FeOxDB` provides atomic single-key operations but no multi-key transaction.
//! The coordinator in [`super::coordinator`] layers an idempotent redo journal
//! on top of the raw repository so that lease, IP-owner and cursor updates
//! recover as one logical mutation.

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use feoxdb::FeoxStore;

use crate::storage::wal::WalStore;

use crate::config::StorageConfig;
use crate::error::{Error, Result};
use crate::keys;
use crate::mac::MacAddr;
use crate::model::{
    decode_record, encode_record, IpOwner, JournalIntent, LeaseRecord, ReservationRecord,
    SubnetMeta,
};

/// Page size used for prefix scans. `range_query` requires a finite limit, so
/// scans are paginated to avoid silently truncating large collections.
const SCAN_PAGE: usize = 4096;
/// Hard cap protecting the embedded target from unbounded memory growth if the
/// store is unexpectedly large.
const SCAN_MAX_RECORDS: usize = 1_000_000;
/// Records fetched per lease streaming page. Small pages keep first-row latency
/// and peak memory low; the cursor continues in key order without sorting.
pub const LEASE_SCAN_PAGE: usize = 64;

/// Cursor for streaming lease records in store key order.
///
/// The cursor owns only the next key bound, not the records themselves, so a
/// caller can release the server state lock between pages.
#[derive(Debug)]
pub struct LeaseScan {
    start: Vec<u8>,
    end: Vec<u8>,
    done: bool,
}

impl LeaseScan {
    /// Creates a cursor over the whole lease keyspace.
    pub fn new() -> Self {
        let (start, end) = keys::prefix_bounds(keys::LEASE_PREFIX);
        Self {
            start,
            end,
            done: false,
        }
    }

    /// True when the cursor has reached the end of the keyspace.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

impl Default for LeaseScan {
    fn default() -> Self {
        Self::new()
    }
}

/// Parameters for opening a `FeoxStore`.
#[derive(Debug, Clone)]
pub struct StoreOptions {
    /// `None` selects an in-memory store (tests and read-only tooling only).
    pub path: Option<PathBuf>,
    /// Size of one store file, in bytes.
    pub file_size_bytes: u64,
    /// In-memory cache budget, in bytes.
    pub max_memory_bytes: usize,
    /// Hash bits of the store index.
    pub hash_bits: u32,
    /// Retire journal intents after this many mutations. `1` retires every
    /// intent immediately (3 flushes per mutation); larger values defer
    /// retirement to a batched checkpoint (about 1 flush per mutation).
    pub checkpoint_every: usize,
}

/// Default number of mutations between checkpoints for file-backed stores.
pub const DEFAULT_CHECKPOINT_EVERY: usize = 64;

impl StoreOptions {
    /// Derives the options from the validated storage configuration.
    pub fn from_config(storage: &StorageConfig) -> Self {
        Self {
            path: Some(storage.path.clone()),
            file_size_bytes: storage.file_size_bytes(),
            max_memory_bytes: storage.max_memory_bytes(),
            hash_bits: storage.hash_bits,
            checkpoint_every: DEFAULT_CHECKPOINT_EVERY,
        }
    }

    /// True when the path selects the write-ahead-log engine (`*.wal`).
    pub fn uses_wal(&self) -> bool {
        self.path
            .as_deref()
            .and_then(Path::extension)
            .is_some_and(|extension| extension == "wal")
    }

    /// Options for an in-memory store.
    pub fn memory() -> Self {
        Self {
            path: None,
            file_size_bytes: 0,
            max_memory_bytes: 0,
            hash_bits: 0,
            checkpoint_every: 1,
        }
    }
}

/// Exclusive advisory lock guarding the single-writer invariant.
///
/// `FeOxDB` itself does not lock the device file, so `dhxpro` creates a sibling
/// `.lock` file and takes a non-blocking `flock`. The lock is released when
/// the process exits, even after a crash.
#[derive(Debug)]
pub struct StoreLock {
    file: File,
    path: PathBuf,
}

impl StoreLock {
    /// Takes the exclusive advisory lock next to `store_path`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::StoreLocked`] when another process holds the lock and
    /// an I/O error for every other failure.
    pub fn acquire(store_path: &Path) -> Result<Self> {
        let mut lock_name = store_path.as_os_str().to_os_string();
        lock_name.push(".lock");
        let path = PathBuf::from(lock_name);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        // SAFETY: `file` is an open descriptor owned by this function; flock
        // only acts on that descriptor during the call.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EWOULDBLOCK | libc::EAGAIN) {
                return Err(Error::StoreLocked(path));
            }
            return Err(Error::Io(error));
        }

        // Best-effort PID record for operators. The lock itself is what
        // enforces exclusivity.
        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());

        Ok(Self { file, path })
    }

    /// Path of the lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // SAFETY: `self.file` is the descriptor owned by this lock and is
        // dropped right after; the unlock happens exactly once.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Storage engine behind a [`Repo`].
enum Backend {
    Feox(FeoxStore),
    Wal(WalStore),
}

impl Backend {
    fn flush(&self) -> Result<()> {
        match self {
            Self::Feox(store) => Ok(store.flush()?),
            Self::Wal(store) => store.flush(),
        }
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Feox(store) => match store.get(key) {
                Ok(value) => Ok(Some(value)),
                Err(feoxdb::FeoxError::KeyNotFound) => Ok(None),
                Err(error) => Err(error.into()),
            },
            Self::Wal(store) => store.get(key),
        }
    }

    fn insert(&self, key: &[u8], value: &[u8]) -> Result<()> {
        match self {
            Self::Feox(store) => {
                store.insert(key, value)?;
                Ok(())
            }
            Self::Wal(store) => store.insert(key, value),
        }
    }

    fn compare_and_swap(&self, key: &[u8], expected: &[u8], new: &[u8]) -> Result<bool> {
        match self {
            Self::Feox(store) => Ok(store.compare_and_swap(key, expected, new)?),
            Self::Wal(store) => {
                if store.get(key)?.as_deref() == Some(expected) {
                    store.insert(key, new)?;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        match self {
            Self::Feox(store) => match store.delete(key) {
                Ok(()) | Err(feoxdb::FeoxError::KeyNotFound) => Ok(()),
                Err(error) => Err(error.into()),
            },
            Self::Wal(store) => store.delete(key),
        }
    }

    fn range_query(&self, start: &[u8], end: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        match self {
            Self::Feox(store) => Ok(store.range_query(start, end, limit)?),
            Self::Wal(store) => store.range_query(start, end, limit),
        }
    }
}

/// Thin, typed wrapper over the configured storage engine.
pub struct Repo {
    backend: Backend,
    lock: Option<StoreLock>,
    path: Option<PathBuf>,
}

impl std::fmt::Debug for Repo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Repo")
            .field("path", &self.path)
            .field("lock", &self.lock)
            .finish_non_exhaustive()
    }
}

impl Repo {
    /// Opens the store described by `options`.
    ///
    /// # Errors
    ///
    /// Returns an error when the advisory lock cannot be taken, the store
    /// cannot be opened, or the path is not valid UTF-8.
    pub fn open(options: &StoreOptions) -> Result<Self> {
        let lock = match &options.path {
            Some(path) => Some(StoreLock::acquire(path)?),
            None => None,
        };

        let backend = match &options.path {
            Some(path) if options.uses_wal() => Backend::Wal(WalStore::open(Some(path))?),
            Some(path) => {
                let path = path.to_str().ok_or_else(|| {
                    Error::State(format!(
                        "storage path {} is not valid UTF-8",
                        path.display()
                    ))
                })?;
                let file_size = if options.file_size_bytes == 0 {
                    64 * 1024 * 1024
                } else {
                    options.file_size_bytes
                };
                let max_memory = if options.max_memory_bytes == 0 {
                    64 * 1024 * 1024
                } else {
                    options.max_memory_bytes
                };
                let hash_bits = if options.hash_bits == 0 {
                    16
                } else {
                    options.hash_bits
                };
                Backend::Feox(
                    FeoxStore::builder()
                        .device_path(path)
                        .file_size(file_size)
                        .max_memory(max_memory)
                        .hash_bits(hash_bits)
                        .enable_ttl(false)
                        .build()?,
                )
            }
            None => Backend::Feox(FeoxStore::new(None)?),
        };

        Ok(Self {
            backend,
            lock,
            path: options.path.clone(),
        })
    }

    /// The store path, or `None` for an in-memory store.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Path of the advisory lock file, or `None` for an in-memory store.
    pub fn lock_path(&self) -> Option<&Path> {
        self.lock.as_ref().map(StoreLock::path)
    }

    /// True when one `flush` commits every buffered write atomically, so the
    /// redo journal is unnecessary.
    pub fn is_atomic_batch(&self) -> bool {
        matches!(self.backend, Backend::Wal(_))
    }

    /// Discard unflushed writes and re-read durable state (no-op for FeOxDB,
    /// which recovers through the redo journal).
    ///
    /// # Errors
    ///
    /// Returns an error when the log cannot be re-read.
    pub fn reload(&self) -> Result<()> {
        match &self.backend {
            Backend::Wal(store) => store.reload(),
            Backend::Feox(_) => Ok(()),
        }
    }

    /// True when the store is backed by a file.
    pub fn is_persistent(&self) -> bool {
        self.path.is_some()
    }

    /// Flushes the store to disk.
    ///
    /// # Errors
    ///
    /// Returns an error when the flush fails.
    pub fn flush(&self) -> Result<()> {
        self.backend.flush()
    }

    /// Raw value of `key`.
    ///
    /// # Errors
    ///
    /// Returns an error when the store read fails.
    pub fn get_raw(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.backend.get(key)
    }

    /// Stores a raw value.
    ///
    /// # Errors
    ///
    /// Returns an error when the store write fails.
    pub fn put_raw(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.backend.insert(key, value)
    }

    /// Idempotent delete: a missing key is treated as already deleted.
    ///
    /// # Errors
    ///
    /// Returns an error when the store delete fails.
    pub fn delete_raw(&self, key: &[u8]) -> Result<()> {
        self.backend.delete(key)
    }

    /// Scan every key sharing `prefix`, paginating through `range_query`.
    ///
    /// # Errors
    ///
    /// Returns an error when a store read fails or the scan exceeds its
    /// record cap.
    pub fn scan_prefix(&self, prefix: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let (mut start, end) = keys::prefix_bounds(prefix);
        let mut out = Vec::new();
        loop {
            let page = self.backend.range_query(&start, &end, SCAN_PAGE)?;
            let page_len = page.len();
            if let Some((last_key, _)) = page.last() {
                start.clone_from(last_key);
                start.push(0);
            }
            out.extend(page);
            if out.len() > SCAN_MAX_RECORDS {
                return Err(Error::State(format!(
                    "prefix scan for {prefix:?} exceeded {SCAN_MAX_RECORDS} records"
                )));
            }
            if page_len < SCAN_PAGE {
                break;
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // Reservations
    // ------------------------------------------------------------------

    /// The reservation record keyed by `mac`.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is malformed or inconsistent with
    /// its key.
    pub fn reservation(&self, mac: MacAddr) -> Result<Option<ReservationRecord>> {
        let key = keys::reservation_key(mac);
        let Some(raw) = self.get_raw(key.as_bytes())? else {
            return Ok(None);
        };
        let record: ReservationRecord = decode_record(&raw)?;
        validate_reservation(&record, mac, &key)?;
        Ok(Some(record))
    }

    /// Stores a reservation record.
    ///
    /// # Errors
    ///
    /// Returns an error when the record fails validation or the store write
    /// fails.
    pub fn put_reservation(&self, record: &ReservationRecord) -> Result<()> {
        let key = keys::reservation_key(record.mac);
        validate_reservation(record, record.mac, &key)?;
        self.put_raw(key.as_bytes(), &encode_record(record)?)
    }

    /// Deletes the reservation record keyed by `mac`.
    ///
    /// # Errors
    ///
    /// Returns an error when the store delete fails.
    pub fn delete_reservation(&self, mac: MacAddr) -> Result<()> {
        let key = keys::reservation_key(mac);
        self.delete_raw(key.as_bytes())
    }

    /// Every reservation record, in key order.
    ///
    /// # Errors
    ///
    /// Returns an error when a record is malformed or inconsistent with its
    /// key.
    pub fn reservations(&self) -> Result<Vec<ReservationRecord>> {
        self.scan_prefix(keys::RESERVATION_PREFIX)?
            .into_iter()
            .map(|(key, raw)| {
                let record: ReservationRecord = decode_record(&raw)?;
                let mac = mac_from_key(&key, keys::RESERVATION_PREFIX)?;
                validate_reservation(&record, mac, &String::from_utf8_lossy(&key))?;
                Ok(record)
            })
            .collect()
    }

    // ------------------------------------------------------------------
    // Leases
    // ------------------------------------------------------------------

    /// The lease record keyed by `mac`.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is malformed or inconsistent with
    /// its key.
    pub fn lease(&self, mac: MacAddr) -> Result<Option<LeaseRecord>> {
        let key = keys::lease_key(mac);
        let Some(raw) = self.get_raw(key.as_bytes())? else {
            return Ok(None);
        };
        decode_lease(key.as_bytes(), &raw).map(Some)
    }

    /// Stores a lease record.
    ///
    /// # Errors
    ///
    /// Returns an error when the record fails validation or the store write
    /// fails.
    pub fn put_lease(&self, record: &LeaseRecord) -> Result<()> {
        let key = keys::lease_key(record.mac);
        validate_lease(record, record.mac, &key)?;
        self.put_raw(key.as_bytes(), &encode_record(record)?)
    }

    /// Deletes the lease record keyed by `mac`.
    ///
    /// # Errors
    ///
    /// Returns an error when the store delete fails.
    pub fn delete_lease(&self, mac: MacAddr) -> Result<()> {
        let key = keys::lease_key(mac);
        self.delete_raw(key.as_bytes())
    }

    /// Every lease record, in key order.
    ///
    /// # Errors
    ///
    /// Returns an error when a record is malformed or inconsistent with its
    /// key.
    pub fn leases(&self) -> Result<Vec<LeaseRecord>> {
        let mut records = Vec::new();
        self.for_each_lease(|record| {
            records.push(record);
            Ok(())
        })?;
        Ok(records)
    }

    /// Stream leases in store key order, decoding one bounded page at a time.
    /// No sort is applied; callers receive records as the store yields them.
    ///
    /// # Errors
    ///
    /// Returns the first error from `visit` or from the store.
    pub fn for_each_lease(&self, mut visit: impl FnMut(LeaseRecord) -> Result<()>) -> Result<()> {
        let mut scan = self.lease_scan();
        loop {
            let page = self.lease_page(&mut scan, LEASE_SCAN_PAGE)?;
            if page.is_empty() {
                break;
            }
            for record in page {
                visit(record)?;
            }
            if scan.is_done() {
                break;
            }
        }
        Ok(())
    }

    /// Creates a fresh lease streaming cursor.
    pub fn lease_scan(&self) -> LeaseScan {
        LeaseScan::new()
    }

    /// Fetch up to `limit` leases from `scan`, advancing the cursor. The caller
    /// can hold a state lock only for this call and stream the returned page
    /// after releasing it.
    ///
    /// # Errors
    ///
    /// Returns an error when a store read fails or a record is malformed.
    pub fn lease_page(&self, scan: &mut LeaseScan, limit: usize) -> Result<Vec<LeaseRecord>> {
        if scan.done || limit == 0 {
            return Ok(Vec::new());
        }
        let page = self.backend.range_query(&scan.start, &scan.end, limit)?;
        let page_len = page.len();
        if page_len < limit {
            scan.done = true;
        } else if let Some((last_key, _)) = page.last() {
            // range_query is inclusive; skip the last key on the next page.
            scan.start.clone_from(last_key);
            scan.start.push(0);
        }
        page.into_iter()
            .map(|(key, raw)| decode_lease(&key, &raw))
            .collect()
    }

    // ------------------------------------------------------------------
    // IP owner index
    // ------------------------------------------------------------------

    /// The IP-owner record for `ip`.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is malformed or inconsistent with
    /// its key.
    pub fn owner(&self, ip: Ipv4Addr) -> Result<Option<IpOwner>> {
        let key = keys::ip_owner_key(ip);
        let Some(raw) = self.get_raw(key.as_bytes())? else {
            return Ok(None);
        };
        let owner: IpOwner = decode_record(&raw)?;
        if owner.ip != ip {
            return Err(Error::State(format!(
                "IP owner record at {key} claims address {}",
                owner.ip
            )));
        }
        Ok(Some(owner))
    }

    /// Stores an IP-owner record.
    ///
    /// # Errors
    ///
    /// Returns an error when the record fails validation or the store write
    /// fails.
    pub fn put_owner(&self, owner: &IpOwner) -> Result<()> {
        if owner.subnet_id.is_empty() || owner.subnet_id.len() > 64 {
            return Err(Error::State(
                "IP owner has an invalid subnet id".to_string(),
            ));
        }
        let key = keys::ip_owner_key(owner.ip);
        self.put_raw(key.as_bytes(), &encode_record(owner)?)
    }

    /// Deletes the IP-owner record for `ip`.
    ///
    /// # Errors
    ///
    /// Returns an error when the store delete fails.
    pub fn delete_owner(&self, ip: Ipv4Addr) -> Result<()> {
        let key = keys::ip_owner_key(ip);
        self.delete_raw(key.as_bytes())
    }

    /// Every IP-owner record, in key order.
    ///
    /// # Errors
    ///
    /// Returns an error when a record is malformed or inconsistent with its
    /// key.
    pub fn owners(&self) -> Result<Vec<IpOwner>> {
        self.scan_prefix(keys::IP_OWNER_PREFIX)?
            .into_iter()
            .map(|(key, raw)| {
                let owner: IpOwner = decode_record(&raw)?;
                let ip = ip_from_key(&key, keys::IP_OWNER_PREFIX)?;
                if owner.ip != ip {
                    return Err(Error::State(format!(
                        "IP owner record for {ip} claims address {}",
                        owner.ip
                    )));
                }
                Ok(owner)
            })
            .collect()
    }

    // ------------------------------------------------------------------
    // Subnet metadata
    // ------------------------------------------------------------------

    /// The allocator metadata for `subnet_id`.
    ///
    /// # Errors
    ///
    /// Returns an error when the record is malformed or inconsistent with
    /// its key.
    pub fn subnet_meta(&self, subnet_id: &str) -> Result<Option<SubnetMeta>> {
        let key = keys::subnet_key(subnet_id);
        let Some(raw) = self.get_raw(key.as_bytes())? else {
            return Ok(None);
        };
        let meta: SubnetMeta = decode_record(&raw)?;
        if meta.subnet_id != subnet_id {
            return Err(Error::State(format!(
                "subnet metadata at {key} claims subnet {:?}",
                meta.subnet_id
            )));
        }
        Ok(Some(meta))
    }

    /// Stores the allocator metadata for a subnet.
    ///
    /// # Errors
    ///
    /// Returns an error when the record fails validation or the store write
    /// fails.
    pub fn put_subnet_meta(&self, meta: &SubnetMeta) -> Result<()> {
        if meta.subnet_id.is_empty() || meta.subnet_id.len() > 64 {
            return Err(Error::State(
                "subnet metadata has an invalid subnet id".to_string(),
            ));
        }
        let key = keys::subnet_key(&meta.subnet_id);
        self.put_raw(key.as_bytes(), &encode_record(meta)?)
    }

    // ------------------------------------------------------------------
    // Journal intents
    // ------------------------------------------------------------------

    /// Every journal intent, ordered by sequence.
    ///
    /// # Errors
    ///
    /// Returns an error when a record is malformed, inconsistent with its
    /// key, or fails validation.
    pub fn intents(&self) -> Result<Vec<JournalIntent>> {
        let mut intents: Vec<JournalIntent> = self
            .scan_prefix(keys::TXN_PREFIX)?
            .into_iter()
            .map(|(key, raw)| {
                let intent: JournalIntent = decode_record(&raw)?;
                let sequence = keys::txn_sequence(&key).ok_or_else(|| {
                    Error::State(format!(
                        "journal key {:?} has no valid sequence",
                        String::from_utf8_lossy(&key)
                    ))
                })?;
                if intent.sequence != sequence {
                    return Err(Error::State(format!(
                        "journal record sequence {} does not match key {}",
                        intent.sequence, sequence
                    )));
                }
                intent.validate()?;
                Ok(intent)
            })
            .collect::<Result<Vec<_>>>()?;
        intents.sort_by_key(|intent| intent.sequence);
        Ok(intents)
    }

    /// Stores a journal intent.
    ///
    /// # Errors
    ///
    /// Returns an error when the intent fails validation or the store write
    /// fails.
    pub fn put_intent(&self, intent: &JournalIntent) -> Result<()> {
        intent.validate()?;
        let key = keys::txn_key(intent.sequence);
        self.put_raw(key.as_bytes(), &encode_record(intent)?)
    }

    /// Deletes the journal intent with the given sequence.
    ///
    /// # Errors
    ///
    /// Returns an error when the store delete fails.
    pub fn delete_intent(&self, sequence: u64) -> Result<()> {
        let key = keys::txn_key(sequence);
        self.delete_raw(key.as_bytes())
    }

    /// Verify the `FeOxDB` capabilities `dhxpro` relies on: exact-key
    /// put/get, prefix iteration, CAS, delete and durable flush. The probe
    /// key is removed before returning; a failure leaves a clear diagnostic.
    ///
    /// # Errors
    ///
    /// Returns an error when any probe step fails.
    pub fn verify_capabilities(&self) -> Result<()> {
        let probe_key = "dhxpro:probe:v1:storage-check";
        let key = probe_key.as_bytes();
        self.delete_raw(key)?;
        self.put_raw(key, b"dhxpro-probe-value-v1")?;
        let value = self
            .get_raw(key)?
            .ok_or_else(|| Error::State("FeOxDB probe put/get failed".to_string()))?;
        if value != b"dhxpro-probe-value-v1" {
            return Err(Error::State(
                "FeOxDB probe returned a wrong value".to_string(),
            ));
        }
        let swapped = self.backend.compare_and_swap(
            key,
            b"dhxpro-probe-value-v1",
            b"dhxpro-probe-value-v2",
        )?;
        if !swapped {
            return Err(Error::State(
                "FeOxDB compare_and_swap did not apply the expected update".to_string(),
            ));
        }
        let found = self.scan_prefix("dhxpro:probe:v1:")?;
        if !found.iter().any(|(found_key, _)| found_key == key) {
            return Err(Error::State(
                "FeOxDB prefix iteration did not return the probe key".to_string(),
            ));
        }
        self.delete_raw(key)?;
        self.flush()?;
        Ok(())
    }
}

fn mac_from_key(key: &[u8], prefix: &str) -> Result<MacAddr> {
    let suffix = key
        .strip_prefix(prefix.as_bytes())
        .ok_or_else(|| Error::State(format!("key {key:?} does not start with {prefix:?}")))?;
    let text = std::str::from_utf8(suffix)
        .map_err(|_| Error::State(format!("MAC key suffix for {prefix:?} is not UTF-8")))?;
    MacAddr::parse(text)
}

fn decode_lease(key: &[u8], raw: &[u8]) -> Result<LeaseRecord> {
    let record: LeaseRecord = decode_record(raw)?;
    let mac = mac_from_key(key, keys::LEASE_PREFIX)?;
    validate_lease(&record, mac, &String::from_utf8_lossy(key))?;
    Ok(record)
}

fn ip_from_key(key: &[u8], prefix: &str) -> Result<Ipv4Addr> {
    let suffix = key
        .strip_prefix(prefix.as_bytes())
        .ok_or_else(|| Error::State(format!("key {key:?} does not start with {prefix:?}")))?;
    let text = std::str::from_utf8(suffix)
        .map_err(|_| Error::State(format!("IP key suffix for {prefix:?} is not UTF-8")))?;
    text.parse()
        .map_err(|_| Error::State(format!("invalid IPv4 address {text:?} in key")))
}

fn validate_reservation(
    record: &ReservationRecord,
    expected_mac: MacAddr,
    key: &str,
) -> Result<()> {
    if record.mac != expected_mac {
        return Err(Error::State(format!(
            "reservation record at {key} belongs to {} but the key names {}",
            record.mac, expected_mac
        )));
    }
    for (subnet_id, entry) in &record.entries_by_subnet {
        if entry.subnet_id != *subnet_id {
            return Err(Error::State(format!(
                "reservation entry for subnet {subnet_id:?} claims subnet {:?}",
                entry.subnet_id
            )));
        }
        if entry.subnet_id.is_empty() || entry.subnet_id.len() > 64 {
            return Err(Error::State(format!(
                "reservation record at {key} has an invalid subnet id"
            )));
        }
    }
    Ok(())
}

fn validate_lease(record: &LeaseRecord, expected_mac: MacAddr, key: &str) -> Result<()> {
    if record.mac != expected_mac {
        return Err(Error::State(format!(
            "lease record at {key} belongs to {} but the key names {}",
            record.mac, expected_mac
        )));
    }
    for (subnet_id, entry) in &record.entries_by_subnet {
        if entry.subnet_id != *subnet_id {
            return Err(Error::State(format!(
                "lease entry for subnet {subnet_id:?} claims subnet {:?}",
                entry.subnet_id
            )));
        }
        if entry.subnet_id.is_empty() || entry.subnet_id.len() > 64 {
            return Err(Error::State(format!(
                "lease record at {key} has an invalid subnet id"
            )));
        }
    }
    Ok(())
}
