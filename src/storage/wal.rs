//! Append-only write-ahead log used as a small persistent key-value store.
//!
//! The whole dataset (a DHCP server's leases, owners and reservations: tens
//! of KB) lives in memory in an ordered map. Durability comes from an
//! append-only log of checksummed, atomic batches:
//!
//! * `insert` / `delete` change the in-memory map and buffer an encoded op;
//! * `flush` appends the buffered ops as ONE frame and calls `fdatasync` once,
//!   so a flush is all-or-nothing and costs one append plus one sync;
//! * opening replays the log; a torn final frame is truncated, while a bad
//!   frame followed by intact data is reported as corruption instead of being
//!   silently discarded;
//! * when the log grows far beyond the live data it is compacted by writing a
//!   fresh log and atomically renaming it over the old one.
//!
//! File layout: `DHXWAL01` magic, `u32` version, `u32` reserved, then frames
//! `[0xD7 0xB1][len: u32 LE][crc32: u32 LE][payload]`. A payload is a
//! sequence of ops: put `[1][klen: u16][vlen: u32][key][value]` and delete
//! `[2][klen: u16][key]`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use crate::error::{Error, Result};

const FILE_MAGIC: &[u8; 8] = b"DHXWAL01";
const FORMAT_VERSION: u32 = 1;
const HEADER_LEN: usize = 16;
const FRAME_MAGIC: [u8; 2] = [0xD7, 0xB1];
const FRAME_HEADER_LEN: usize = 10;
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;
const OP_PUT: u8 = 1;
const OP_DELETE: u8 = 2;
const COMPACT_MIN_LOG_BYTES: u64 = 256 * 1024;
const COMPACT_CHUNK: usize = 32 * 1024;

#[allow(clippy::as_conversions, clippy::indexing_slicing)]
const CRC_TABLE: [u32; 256] = {
    let mut table = [0_u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// CRC-32 (IEEE) of `data`.
#[allow(clippy::as_conversions, clippy::indexing_slicing)]
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0_u32;
    for byte in data {
        crc = CRC_TABLE[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn corrupt(message: impl Into<String>) -> Error {
    Error::State(format!("write-ahead log: {}", message.into()))
}

fn header() -> [u8; HEADER_LEN] {
    let mut out = [0_u8; HEADER_LEN];
    out[..8].copy_from_slice(FILE_MAGIC);
    out[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    out
}

fn build_frame(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(payload.len()).map_err(|_| corrupt("batch exceeds 4 GiB"))?;
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&crc32(payload).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Parse one valid frame at `pos`; returns its payload and the next offset.
fn parse_frame(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let head = bytes.get(pos..pos.checked_add(FRAME_HEADER_LEN)?)?;
    if head.get(..2)? != FRAME_MAGIC {
        return None;
    }
    let len = usize::try_from(u32::from_le_bytes(head.get(2..6)?.try_into().ok()?)).ok()?;
    let crc = u32::from_le_bytes(head.get(6..10)?.try_into().ok()?);
    if len == 0 || len > MAX_PAYLOAD {
        return None;
    }
    let start = pos + FRAME_HEADER_LEN;
    let end = start.checked_add(len)?;
    let payload = bytes.get(start..end)?;
    (crc32(payload) == crc).then_some((payload, end))
}

fn valid_frame_after(bytes: &[u8], from: usize) -> bool {
    let mut index = from;
    while index + FRAME_HEADER_LEN <= bytes.len() {
        if bytes.get(index..index + 2) == Some(&FRAME_MAGIC) && parse_frame(bytes, index).is_some()
        {
            return true;
        }
        index += 1;
    }
    false
}

fn encode_put(out: &mut Vec<u8>, key: &[u8], value: &[u8]) -> Result<()> {
    let klen = u16::try_from(key.len()).map_err(|_| corrupt("key longer than 65535 bytes"))?;
    let vlen = u32::try_from(value.len()).map_err(|_| corrupt("value longer than 4 GiB"))?;
    out.push(OP_PUT);
    out.extend_from_slice(&klen.to_le_bytes());
    out.extend_from_slice(&vlen.to_le_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(value);
    Ok(())
}

fn encode_delete(out: &mut Vec<u8>, key: &[u8]) -> Result<()> {
    let klen = u16::try_from(key.len()).map_err(|_| corrupt("key longer than 65535 bytes"))?;
    out.push(OP_DELETE);
    out.extend_from_slice(&klen.to_le_bytes());
    out.extend_from_slice(key);
    Ok(())
}

/// Apply the ops in a checksummed payload to `map`.
fn apply_payload(map: &mut BTreeMap<Vec<u8>, Vec<u8>>, payload: &[u8]) -> Result<()> {
    let mut rest = payload;
    while let Some((&op, tail)) = rest.split_first() {
        let klen_bytes = tail.get(..2).ok_or_else(|| corrupt("truncated op"))?;
        let klen = usize::from(u16::from_le_bytes([klen_bytes[0], klen_bytes[1]]));
        match op {
            OP_PUT => {
                let vlen_bytes = tail.get(2..6).ok_or_else(|| corrupt("truncated put"))?;
                let vlen = usize::try_from(u32::from_le_bytes([
                    vlen_bytes[0],
                    vlen_bytes[1],
                    vlen_bytes[2],
                    vlen_bytes[3],
                ]))
                .map_err(|_| corrupt("oversized value"))?;
                let key = tail
                    .get(6..6 + klen)
                    .ok_or_else(|| corrupt("truncated key"))?;
                let value = tail
                    .get(6 + klen..6 + klen + vlen)
                    .ok_or_else(|| corrupt("truncated value"))?;
                map.insert(key.to_vec(), value.to_vec());
                rest = &tail[6 + klen + vlen..];
            }
            OP_DELETE => {
                let key = tail
                    .get(2..2 + klen)
                    .ok_or_else(|| corrupt("truncated key"))?;
                map.remove(key);
                rest = &tail[2 + klen..];
            }
            other => return Err(corrupt(format!("unknown op {other}"))),
        }
    }
    Ok(())
}

/// Replay `bytes` into `map`; returns the offset just past the last valid frame.
fn replay(bytes: &[u8], map: &mut BTreeMap<Vec<u8>, Vec<u8>>) -> Result<usize> {
    if bytes.get(..8) != Some(FILE_MAGIC.as_slice()) {
        return Err(corrupt("bad magic; not a dhxpro log"));
    }
    let version = bytes
        .get(8..12)
        .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
    if version != Some(FORMAT_VERSION) {
        return Err(corrupt(format!("unsupported format version {version:?}")));
    }
    let mut pos = HEADER_LEN;
    while pos < bytes.len() {
        if let Some((payload, next)) = parse_frame(bytes, pos) {
            apply_payload(map, payload)?;
            pos = next;
        } else if valid_frame_after(bytes, pos + 1) {
            return Err(corrupt(format!(
                "corrupt frame at offset {pos} with intact data after it; refusing to truncate"
            )));
        } else {
            break; // torn tail
        }
    }
    Ok(pos)
}

fn fsync_parent(path: &Path) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    File::open(parent.unwrap_or_else(|| Path::new(".")))?.sync_all()?;
    Ok(())
}

fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

struct Inner {
    path: Option<PathBuf>,
    file: Option<File>,
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    pending: Vec<u8>,
    log_len: u64,
    live_bytes: u64,
    poisoned: bool,
}

fn entry_cost(key: &[u8], value: &[u8]) -> u64 {
    u64::try_from(key.len() + value.len() + 7).unwrap_or(u64::MAX)
}

impl Inner {
    fn load(&mut self) -> Result<()> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        self.map.clear();
        self.pending.clear();
        self.poisoned = false;
        self.file = None;
        let _ = fs::remove_file(temp_path(&path));

        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error.into()),
        };
        let fresh = if bytes.len() < HEADER_LEN {
            // Empty, or a crash while the header was being written.
            if bytes.iter().zip(header()).any(|(a, b)| *a != b && *a != 0) {
                return Err(corrupt("unrecognised file contents"));
            }
            true
        } else {
            false
        };
        let valid_end = if fresh {
            0
        } else {
            replay(&bytes, &mut self.map)?
        };

        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;
        if fresh {
            file.set_len(0)?;
            file.write_all(&header())?;
            file.sync_data()?;
            fsync_parent(&path)?;
            self.log_len = u64::try_from(HEADER_LEN).unwrap_or(16);
        } else {
            let valid = u64::try_from(valid_end).unwrap_or(u64::MAX);
            if file.metadata()?.len() > valid {
                file.set_len(valid)?;
                file.sync_data()?;
            }
            self.log_len = valid;
        }
        self.live_bytes = self.map.iter().map(|(k, v)| entry_cost(k, v)).sum();
        self.file = Some(file);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if self.poisoned {
            return Err(corrupt("a previous write failed; reload required"));
        }
        let Some(file) = self.file.as_mut() else {
            self.pending.clear();
            return Ok(());
        };
        if !self.pending.is_empty() {
            let frame = build_frame(&self.pending)?;
            if let Err(error) = file.write_all(&frame) {
                self.poisoned = true;
                let _ = file.set_len(self.log_len);
                return Err(error.into());
            }
            self.log_len += u64::try_from(frame.len()).unwrap_or(u64::MAX);
            self.pending.clear();
        }
        if let Err(error) = file.sync_data() {
            self.poisoned = true;
            return Err(error.into());
        }
        if self.log_len > COMPACT_MIN_LOG_BYTES && self.log_len > self.live_bytes.saturating_mul(4)
        {
            // Best effort: the old log stays valid when compaction fails.
            let _ = self.compact();
        }
        Ok(())
    }

    fn compact(&mut self) -> Result<()> {
        let Some(path) = self.path.clone() else {
            return Ok(());
        };
        let tmp = temp_path(&path);
        let written = (|| -> Result<()> {
            let mut out = File::create(&tmp)?;
            out.write_all(&header())?;
            let mut payload = Vec::new();
            for (key, value) in &self.map {
                encode_put(&mut payload, key, value)?;
                if payload.len() >= COMPACT_CHUNK {
                    out.write_all(&build_frame(&payload)?)?;
                    payload.clear();
                }
            }
            if !payload.is_empty() {
                out.write_all(&build_frame(&payload)?)?;
            }
            out.sync_data()?;
            Ok(())
        })();
        if let Err(error) = written {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }
        // From here the old handle is stale: any failure must force a reload.
        let swapped = (|| -> Result<()> {
            fs::rename(&tmp, &path)?;
            fsync_parent(&path)?;
            let file = OpenOptions::new().read(true).append(true).open(&path)?;
            self.log_len = file.metadata()?.len();
            self.file = Some(file);
            Ok(())
        })();
        if swapped.is_err() {
            self.poisoned = true;
        }
        swapped
    }
}

/// Persistent (or in-memory) ordered key-value store backed by a WAL.
pub struct WalStore {
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for WalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalStore").finish_non_exhaustive()
    }
}

impl WalStore {
    /// Open the log at `path`, or an in-memory store when `path` is `None`.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read, is corrupt, or cannot
    /// be created.
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let mut inner = Inner {
            path: path.map(Path::to_path_buf),
            file: None,
            map: BTreeMap::new(),
            pending: Vec::new(),
            log_len: 0,
            live_bytes: 0,
            poisoned: false,
        };
        inner.load()?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>> {
        self.inner
            .lock()
            .map_err(|_| corrupt("store lock is poisoned"))
    }

    /// Value of `key`.
    ///
    /// # Errors
    ///
    /// Returns an error when the internal lock is poisoned.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.lock()?.map.get(key).cloned())
    }

    /// Buffer an insert; durable after the next [`Self::flush`].
    ///
    /// # Errors
    ///
    /// Returns an error when the key or value is too large to encode.
    pub fn insert(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let mut inner = self.lock()?;
        if inner.file.is_some() {
            let mut encoded = Vec::new();
            encode_put(&mut encoded, key, value)?;
            inner.pending.extend_from_slice(&encoded);
        }
        let cost = entry_cost(key, value);
        if let Some(old) = inner.map.insert(key.to_vec(), value.to_vec()) {
            inner.live_bytes = inner.live_bytes.saturating_sub(entry_cost(key, &old));
        }
        inner.live_bytes += cost;
        Ok(())
    }

    /// Buffer a delete; a missing key is a no-op.
    ///
    /// # Errors
    ///
    /// Returns an error when the key is too large to encode.
    pub fn delete(&self, key: &[u8]) -> Result<()> {
        let mut inner = self.lock()?;
        if let Some(old) = inner.map.remove(key) {
            inner.live_bytes = inner.live_bytes.saturating_sub(entry_cost(key, &old));
            if inner.file.is_some() {
                let mut encoded = Vec::new();
                encode_delete(&mut encoded, key)?;
                inner.pending.extend_from_slice(&encoded);
            }
        }
        Ok(())
    }

    /// Up to `limit` pairs with `start <= key <= end`, in key order.
    ///
    /// # Errors
    ///
    /// Returns an error when the internal lock is poisoned.
    pub fn range_query(
        &self,
        start: &[u8],
        end: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if start > end {
            return Ok(Vec::new());
        }
        let inner = self.lock()?;
        Ok(inner
            .map
            .range::<[u8], _>((Bound::Included(start), Bound::Included(end)))
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    /// Append every buffered change as one atomic frame and `fdatasync`.
    ///
    /// # Errors
    ///
    /// Returns an error when the append or sync fails; the store then refuses
    /// further flushes until [`Self::reload`].
    pub fn flush(&self) -> Result<()> {
        self.lock()?.flush()
    }

    /// Discard unflushed changes and re-read the log from disk.
    ///
    /// # Errors
    ///
    /// Returns an error when the log cannot be read or is corrupt.
    pub fn reload(&self) -> Result<()> {
        self.lock()?.load()
    }

    /// Current log length in bytes (0 for in-memory stores).
    pub fn log_len(&self) -> u64 {
        self.lock().map_or(0, |inner| inner.log_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &tempfile::TempDir) -> WalStore {
        WalStore::open(Some(&dir.path().join("state.wal"))).unwrap()
    }

    #[test]
    fn flushed_changes_survive_reopen_and_unflushed_ones_do_not() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = open(&dir);
            store.insert(b"a", b"1").unwrap();
            store.insert(b"b", b"2").unwrap();
            store.delete(b"a").unwrap();
            store.flush().unwrap();
            store.insert(b"c", b"3").unwrap(); // never flushed
        }
        let store = open(&dir);
        assert_eq!(store.get(b"a").unwrap(), None);
        assert_eq!(store.get(b"b").unwrap(), Some(b"2".to_vec()));
        assert_eq!(store.get(b"c").unwrap(), None);
    }

    #[test]
    fn range_query_is_ordered_and_inclusive() {
        let store = WalStore::open(None).unwrap();
        for key in ["p:1", "p:2", "p:3", "q:1"] {
            store.insert(key.as_bytes(), b"v").unwrap();
        }
        let page = store.range_query(b"p:", b"p:2", 10).unwrap();
        let keys: Vec<_> = page.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys, vec![b"p:1".to_vec(), b"p:2".to_vec()]);
        assert_eq!(store.range_query(b"p:", b"p:~", 2).unwrap().len(), 2);
        assert!(store.range_query(b"z", b"a", 5).unwrap().is_empty());
    }

    #[test]
    fn a_torn_final_frame_is_dropped_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.wal");
        {
            let store = open(&dir);
            store.insert(b"keep", b"1").unwrap();
            store.flush().unwrap();
            // One atomic batch with two ops.
            store.insert(b"x", b"1").unwrap();
            store.insert(b"y", b"2").unwrap();
            store.flush().unwrap();
        }
        let len = fs::metadata(&path).unwrap().len();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len - 1)
            .unwrap();
        let store = open(&dir);
        assert_eq!(store.get(b"keep").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get(b"x").unwrap(), None);
        assert_eq!(store.get(b"y").unwrap(), None);
        // The torn bytes are gone, so new appends stay readable.
        store.insert(b"z", b"9").unwrap();
        store.flush().unwrap();
        drop(store);
        assert_eq!(open(&dir).get(b"z").unwrap(), Some(b"9".to_vec()));
    }

    #[test]
    fn corruption_followed_by_intact_data_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.wal");
        {
            let store = open(&dir);
            store.insert(b"first", b"1").unwrap();
            store.flush().unwrap();
            store.insert(b"second", b"2").unwrap();
            store.flush().unwrap();
        }
        let mut bytes = fs::read(&path).unwrap();
        bytes[HEADER_LEN + FRAME_HEADER_LEN + 2] ^= 0xff; // inside the first payload
        fs::write(&path, bytes).unwrap();
        let error = WalStore::open(Some(&path)).unwrap_err().to_string();
        assert!(error.contains("corrupt"), "{error}");
    }

    #[test]
    fn compaction_shrinks_the_log_and_preserves_data() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let value = vec![7_u8; 200];
        for round in 0..40_u8 {
            for n in 0..20_u8 {
                let mut v = value.clone();
                v[0] = round;
                store.insert(&[b'k', n], &v).unwrap();
            }
            store.flush().unwrap();
        }
        // 40 rounds of rewriting 20 keys would be ~170 KiB uncompacted; push
        // past the threshold and confirm the log was rewritten.
        for round in 0..200_u8 {
            for n in 0..20_u8 {
                let mut v = value.clone();
                v[0] = round;
                store.insert(&[b'k', n], &v).unwrap();
            }
            store.flush().unwrap();
        }
        // ~1 MB was appended in total; compaction keeps the log under its threshold.
        assert!(
            store.log_len() <= COMPACT_MIN_LOG_BYTES + 8 * 1024,
            "log is {}",
            store.log_len()
        );
        drop(store);
        let store = open(&dir);
        for n in 0..20_u8 {
            assert_eq!(store.get(&[b'k', n]).unwrap().unwrap()[0], 199);
        }
        assert!(!temp_path(&dir.path().join("state.wal")).exists());
    }

    #[test]
    fn reload_discards_unflushed_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        store.insert(b"a", b"1").unwrap();
        store.flush().unwrap();
        store.insert(b"b", b"2").unwrap();
        store.reload().unwrap();
        assert_eq!(store.get(b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get(b"b").unwrap(), None);
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    /// Power-loss model: whatever prefix of the log reached the disk, reopening
    /// must yield exactly the state after some whole number of batches.
    #[test]
    fn every_truncation_point_yields_a_whole_batch_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.wal");
        let mut expected: Vec<BTreeMap<Vec<u8>, Vec<u8>>> = vec![BTreeMap::new()];
        let mut ends = vec![HEADER_LEN as u64];
        {
            let store = WalStore::open(Some(&path)).unwrap();
            let mut model = BTreeMap::new();
            for round in 0..6_u8 {
                for n in 0..3_u8 {
                    let key = vec![b'k', (round + n) % 4];
                    let value = vec![round; usize::from(n) + 1];
                    store.insert(&key, &value).unwrap();
                    model.insert(key, value);
                }
                let gone = vec![b'k', round % 4];
                store.delete(&gone).unwrap();
                model.remove(&gone);
                store.flush().unwrap();
                expected.push(model.clone());
                ends.push(store.log_len());
            }
        }
        let full = fs::read(&path).unwrap();
        for cut in HEADER_LEN..=full.len() {
            fs::write(&path, &full[..cut]).unwrap();
            let store = WalStore::open(Some(&path)).unwrap();
            let batches = ends.iter().filter(|end| **end <= cut as u64).count() - 1;
            let state = store.range_query(&[0], &[0xff; 4], usize::MAX).unwrap();
            let want: Vec<_> = expected[batches]
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(state, want, "cut at {cut} of {}", full.len());
        }
    }

    #[test]
    fn a_flipped_bit_in_the_final_frame_drops_only_that_frame() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.wal");
        let first_end;
        {
            let store = WalStore::open(Some(&path)).unwrap();
            store.insert(b"a", b"1").unwrap();
            store.flush().unwrap();
            first_end = usize::try_from(store.log_len()).unwrap();
            store.insert(b"b", b"2").unwrap();
            store.flush().unwrap();
        }
        let full = fs::read(&path).unwrap();
        for index in first_end..full.len() {
            let mut bytes = full.clone();
            bytes[index] ^= 0x40;
            fs::write(&path, &bytes).unwrap();
            let store = WalStore::open(Some(&path)).unwrap();
            assert_eq!(store.get(b"a").unwrap(), Some(b"1".to_vec()), "flip at {index}");
            assert_eq!(store.get(b"b").unwrap(), None, "flip at {index}");
        }
    }
}
