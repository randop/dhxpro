//! In-memory, write-through index over IP-owner and reservation records.
//!
//! The store remains the durable source of truth. The index is loaded once
//! (lazily) and then updated by the coordinator after every successful store
//! write, so the allocator and expiry logic never rescan or re-decode the
//! whole store.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;

use crate::error::{Error, Result};
use crate::keys;
use crate::mac::MacAddr;
use crate::model::{decode_record, IpOwner, ReservationRecord};

/// Write-through index of owners and reservations.
#[derive(Debug, Default)]
pub struct StateIndex {
    owners: HashMap<Ipv4Addr, IpOwner>,
    /// `(expires_at, ip)` for every owner that can expire.
    expiry: BTreeSet<(u64, Ipv4Addr)>,
    reservations: BTreeMap<Vec<u8>, ReservationRecord>,
    /// Enabled reservation entries by address: `(mac, subnet_id)`.
    reserved_by_ip: HashMap<Ipv4Addr, Vec<(MacAddr, String)>>,
}

fn tracks_expiry(owner: &IpOwner) -> bool {
    !owner.role.is_permanent() && owner.expires_at != 0
}

fn ip_from_suffix(suffix: &[u8]) -> Result<Ipv4Addr> {
    std::str::from_utf8(suffix)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or_else(|| Error::state("IP owner key does not hold a valid IPv4 address"))
}

impl StateIndex {
    /// Build the index from scanned records.
    pub fn build(owners: Vec<IpOwner>, reservations: Vec<ReservationRecord>) -> Self {
        let mut index = Self::default();
        for owner in owners {
            index.insert_owner(owner);
        }
        for record in reservations {
            let key = keys::reservation_key(record.mac).into_bytes();
            index.insert_reservation(key, record);
        }
        index
    }

    /// The owner record for `ip`, if any.
    pub fn owner(&self, ip: Ipv4Addr) -> Option<&IpOwner> {
        self.owners.get(&ip)
    }

    /// Number of owner records.
    pub fn owner_count(&self) -> usize {
        self.owners.len()
    }

    /// Number of reservation records.
    pub fn reservation_count(&self) -> usize {
        self.reservations.len()
    }

    /// True when an enabled reservation in `subnet_id` pins `ip` to a MAC
    /// other than `requester`.
    pub fn reserved_for_other(&self, subnet_id: &str, ip: Ipv4Addr, requester: MacAddr) -> bool {
        self.reserved_by_ip.get(&ip).is_some_and(|holders| {
            holders
                .iter()
                .any(|(mac, subnet)| subnet == subnet_id && *mac != requester)
        })
    }

    /// Earliest expiry among owners that can expire.
    pub fn first_expiry(&self) -> Option<u64> {
        self.expiry.first().map(|(at, _)| *at)
    }

    /// Up to `limit` owners already expired at `now`, earliest first.
    pub fn expired(&self, now: u64, limit: usize) -> Vec<IpOwner> {
        self.expiry
            .range(..=(now, Ipv4Addr::BROADCAST))
            .filter_map(|(_, ip)| self.owners.get(ip).cloned())
            .take(limit)
            .collect()
    }

    /// Mirror a successful store `put`.
    ///
    /// # Errors
    ///
    /// Returns an error when an owner or reservation value cannot be decoded.
    pub fn apply_put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        if let Some(suffix) = key.strip_prefix(keys::IP_OWNER_PREFIX.as_bytes()) {
            let owner: IpOwner = decode_record(value)?;
            if owner.ip != ip_from_suffix(suffix)? {
                return Err(Error::state("IP owner record does not match its key"));
            }
            self.insert_owner(owner);
        } else if key.starts_with(keys::RESERVATION_PREFIX.as_bytes()) {
            let record: ReservationRecord = decode_record(value)?;
            self.insert_reservation(key.to_vec(), record);
        }
        Ok(())
    }

    /// Mirror a successful store `delete`.
    ///
    /// # Errors
    ///
    /// Returns an error when an owner key does not hold an IPv4 address.
    pub fn apply_delete(&mut self, key: &[u8]) -> Result<()> {
        if let Some(suffix) = key.strip_prefix(keys::IP_OWNER_PREFIX.as_bytes()) {
            self.remove_owner(ip_from_suffix(suffix)?);
        } else if key.starts_with(keys::RESERVATION_PREFIX.as_bytes()) {
            self.remove_reservation(key);
        }
        Ok(())
    }

    fn insert_owner(&mut self, owner: IpOwner) {
        self.remove_owner(owner.ip);
        if tracks_expiry(&owner) {
            self.expiry.insert((owner.expires_at, owner.ip));
        }
        self.owners.insert(owner.ip, owner);
    }

    fn remove_owner(&mut self, ip: Ipv4Addr) {
        if let Some(old) = self.owners.remove(&ip) {
            if tracks_expiry(&old) {
                self.expiry.remove(&(old.expires_at, ip));
            }
        }
    }

    fn insert_reservation(&mut self, key: Vec<u8>, record: ReservationRecord) {
        self.remove_reservation(&key);
        for entry in record.entries_by_subnet.values() {
            if entry.enabled {
                self.reserved_by_ip
                    .entry(entry.ip)
                    .or_default()
                    .push((record.mac, entry.subnet_id.clone()));
            }
        }
        self.reservations.insert(key, record);
    }

    fn remove_reservation(&mut self, key: &[u8]) {
        let Some(old) = self.reservations.remove(key) else {
            return;
        };
        for entry in old.entries_by_subnet.values() {
            if !entry.enabled {
                continue;
            }
            if let Some(holders) = self.reserved_by_ip.get_mut(&entry.ip) {
                holders.retain(|(mac, subnet)| !(*mac == old.mac && *subnet == entry.subnet_id));
                if holders.is_empty() {
                    self.reserved_by_ip.remove(&entry.ip);
                }
            }
        }
    }
}
