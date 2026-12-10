//! MAC reservation administration and lease inspection.
//!
//! This is the domain logic behind `dhxtool reservation`. The running `dhxpro`
//! service calls it through its control channel; `dhxtool` calls it directly
//! when the service is stopped. All mutations use the same durable redo journal
//! as the DHCP server. The offline path acquires the exclusive store lock, so
//! it only runs while no service owns the store.
//!
//! Leases are written by the DHCP state machine, with one exception: when
//! `reservation_bump` is enabled, adding or changing a reservation also
//! rectifies the MAC's live lease in that subnet to the reserved address.
//! `dhxtool` streams leases directly from the storage coordinator in
//! bounded pages, without sorting or buffering the complete listing.

use std::net::Ipv4Addr;

use crate::config::Config;
use crate::error::{Error, Result};
use crate::keys;
use crate::mac::MacAddr;
use crate::model::{
    encode_record, IpOwner, JournalOp, LeaseState, OwnerRole, ReservationEntry, ReservationRecord,
};
use crate::storage::StateCoordinator;

/// Add an enabled reservation. Fails if the MAC already has an entry for the
/// subnet, or if the address is not safe to reserve.
///
/// When `reservation_bump` is enabled, the MAC's live lease in the subnet is
/// rectified to the reserved address in the same journal mutation.
///
/// # Errors
///
/// Returns an error when the store fails or the input fails validation.
pub fn add(
    coordinator: &mut StateCoordinator,
    config: &Config,
    mac: MacAddr,
    subnet_id: &str,
    ip: Ipv4Addr,
    hostname: Option<&str>,
    now: u64,
) -> Result<ReservationRecord> {
    let subnet = config.subnet_by_id(subnet_id)?;
    validate_reservation_ip(subnet, ip)?;
    ensure_available(coordinator, subnet, mac, ip, now, BindingPolicy::Reject)?;

    let mut record = coordinator.reservation(mac)?.unwrap_or(ReservationRecord {
        mac,
        ..Default::default()
    });
    if let Some(existing) = record.entries_by_subnet.get(subnet_id) {
        return Err(Error::Other(format!(
            "{mac} already has a{} reservation for subnet {subnet_id:?} at {}; \
             use `update` or `enable` instead",
            if existing.enabled { "n" } else { " disabled" },
            existing.ip
        )));
    }

    let entry = ReservationEntry {
        subnet_id: subnet_id.to_string(),
        ip,
        enabled: true,
        hostname: hostname.map(str::to_string),
        client_id: None,
        created_at: now,
        updated_at: now,
    };
    record
        .entries_by_subnet
        .insert(subnet_id.to_string(), entry);
    let bump_ops = lease_bump_ops(coordinator, config, mac, subnet_id, ip, now)?;
    let mut ops = vec![JournalOp::put(
        keys::reservation_key(mac),
        encode_record(&record)?,
    )];
    if bump_ops.is_empty() {
        // Without a bumped lease the permanent reservation owns the address.
        // A bumped lease instead supplies its own Lease/Offer owner below.
        ops.push(JournalOp::put(
            keys::ip_owner_key(ip),
            encode_record(&reservation_owner(mac, subnet_id, ip, 1, now))?,
        ));
    }
    ops.extend(bump_ops);

    coordinator.apply(ops, now)?;
    Ok(record)
}

/// Change the address (and optionally the hostname) of an existing
/// reservation. The enabled/disabled state is preserved.
///
/// When `reservation_bump` is enabled and the reservation stays enabled,
/// changing the address also rectifies the MAC's live lease in the subnet
/// to the new address in the same journal mutation.
///
/// # Errors
///
/// Returns an error when the store fails or the input fails validation.
pub fn update(
    coordinator: &mut StateCoordinator,
    config: &Config,
    mac: MacAddr,
    subnet_id: &str,
    ip: Ipv4Addr,
    hostname: Option<Option<String>>,
    now: u64,
) -> Result<ReservationRecord> {
    let subnet = config.subnet_by_id(subnet_id)?;
    validate_reservation_ip(subnet, ip)?;

    let mut record = coordinator
        .reservation(mac)?
        .ok_or_else(|| Error::Other(format!("{mac} has no reservation record")))?;
    let existing = record.entries_by_subnet.remove(subnet_id).ok_or_else(|| {
        Error::Other(format!("{mac} has no reservation for subnet {subnet_id:?}"))
    })?;

    let owner = if existing.ip != ip {
        ensure_available(coordinator, subnet, mac, ip, now, BindingPolicy::Reject)?
    } else if existing.enabled {
        let owner = coordinator.owner(ip)?;
        if let Some(owner) = &owner {
            if owner.mac != mac
                || owner.subnet_id != subnet_id
                || !matches!(
                    owner.role,
                    OwnerRole::Reservation | OwnerRole::Lease | OwnerRole::Offer
                )
            {
                return Err(Error::Other(format!(
                    "{ip} is currently owned by {} ({:?}) and cannot be reserved for {mac}",
                    owner.mac, owner.role
                )));
            }
        }
        owner
    } else {
        None
    };

    let bump_ops = if existing.enabled && existing.ip != ip {
        lease_bump_ops(coordinator, config, mac, subnet_id, ip, now)?
    } else {
        Vec::new()
    };

    let mut ops = Vec::new();
    if existing.ip != ip && existing.enabled {
        if let Some(owner) = coordinator.owner(existing.ip)? {
            if owner.mac == mac
                && owner.subnet_id == subnet_id
                && owner.role == OwnerRole::Reservation
            {
                ops.push(JournalOp::delete(keys::ip_owner_key(existing.ip)));
            }
        }
    }

    let entry = ReservationEntry {
        subnet_id: subnet_id.to_string(),
        ip,
        enabled: existing.enabled,
        hostname: match hostname {
            Some(value) => value,
            None => existing.hostname,
        },
        client_id: existing.client_id,
        created_at: existing.created_at,
        updated_at: now,
    };
    let enabled = entry.enabled;
    record
        .entries_by_subnet
        .insert(subnet_id.to_string(), entry);

    if enabled && bump_ops.is_empty() {
        ops.extend(reservation_owner_op(
            owner.as_ref(),
            mac,
            subnet_id,
            ip,
            now,
        )?);
    }
    ops.push(JournalOp::put(
        keys::reservation_key(mac),
        encode_record(&record)?,
    ));
    ops.extend(bump_ops);

    coordinator.apply(ops, now)?;
    Ok(record)
}

/// Re-enable a disabled reservation after re-validating its address.
///
/// # Errors
///
/// Returns an error when the store fails or the input fails validation.
pub fn enable(
    coordinator: &mut StateCoordinator,
    config: &Config,
    mac: MacAddr,
    subnet_id: &str,
    now: u64,
) -> Result<ReservationRecord> {
    let subnet = config.subnet_by_id(subnet_id)?;
    let mut record = coordinator
        .reservation(mac)?
        .ok_or_else(|| Error::Other(format!("{mac} has no reservation record")))?;
    let existing = record.entries_by_subnet.remove(subnet_id).ok_or_else(|| {
        Error::Other(format!("{mac} has no reservation for subnet {subnet_id:?}"))
    })?;
    if existing.enabled {
        return Err(Error::Other(format!(
            "reservation for {mac} in subnet {subnet_id:?} is already enabled"
        )));
    }
    validate_reservation_ip(subnet, existing.ip)?;
    let owner = ensure_available(
        coordinator,
        subnet,
        mac,
        existing.ip,
        now,
        BindingPolicy::Preserve,
    )?;

    let ip = existing.ip;
    let entry = ReservationEntry {
        enabled: true,
        updated_at: now,
        ..existing
    };
    record
        .entries_by_subnet
        .insert(subnet_id.to_string(), entry);

    let mut ops = vec![JournalOp::put(
        keys::reservation_key(mac),
        encode_record(&record)?,
    )];
    ops.extend(reservation_owner_op(
        owner.as_ref(),
        mac,
        subnet_id,
        ip,
        now,
    )?);
    coordinator.apply(ops, now)?;
    Ok(record)
}

/// Disable a reservation without deleting it. A permanent reservation owner
/// is removed; a live lease or offer still holds the address.
///
/// # Errors
///
/// Returns an error when the store fails or the input fails validation.
pub fn disable(
    coordinator: &mut StateCoordinator,
    mac: MacAddr,
    subnet_id: &str,
    now: u64,
) -> Result<ReservationRecord> {
    let mut record = coordinator
        .reservation(mac)?
        .ok_or_else(|| Error::Other(format!("{mac} has no reservation record")))?;
    let existing = record.entries_by_subnet.remove(subnet_id).ok_or_else(|| {
        Error::Other(format!("{mac} has no reservation for subnet {subnet_id:?}"))
    })?;
    if !existing.enabled {
        return Err(Error::Other(format!(
            "reservation for {mac} in subnet {subnet_id:?} is already disabled"
        )));
    }

    let ip = existing.ip;
    let entry = ReservationEntry {
        enabled: false,
        updated_at: now,
        ..existing
    };
    record
        .entries_by_subnet
        .insert(subnet_id.to_string(), entry);

    let mut ops = vec![JournalOp::put(
        keys::reservation_key(mac),
        encode_record(&record)?,
    )];
    if let Some(owner) = coordinator.owner(ip)? {
        if owner.mac == mac && owner.subnet_id == subnet_id && owner.role == OwnerRole::Reservation
        {
            ops.push(JournalOp::delete(keys::ip_owner_key(ip)));
        }
    }
    coordinator.apply(ops, now)?;
    Ok(record)
}

/// Remove a reservation entry entirely.
///
/// # Errors
///
/// Returns an error when the store fails or the input fails validation.
pub fn remove(
    coordinator: &mut StateCoordinator,
    mac: MacAddr,
    subnet_id: &str,
    now: u64,
) -> Result<ReservationRecord> {
    let mut record = coordinator
        .reservation(mac)?
        .ok_or_else(|| Error::Other(format!("{mac} has no reservation record")))?;
    let existing = record.entries_by_subnet.remove(subnet_id).ok_or_else(|| {
        Error::Other(format!("{mac} has no reservation for subnet {subnet_id:?}"))
    })?;

    let mut ops = Vec::new();
    if record.entries_by_subnet.is_empty() {
        ops.push(JournalOp::delete(keys::reservation_key(mac)));
    } else {
        ops.push(JournalOp::put(
            keys::reservation_key(mac),
            encode_record(&record)?,
        ));
    }
    if let Some(owner) = coordinator.owner(existing.ip)? {
        if owner.mac == mac && owner.subnet_id == subnet_id && owner.role == OwnerRole::Reservation
        {
            ops.push(JournalOp::delete(keys::ip_owner_key(existing.ip)));
        }
    }
    coordinator.apply(ops, now)?;
    Ok(record)
}

/// All reservation records, sorted by MAC for stable CLI output.
///
/// # Errors
///
/// Returns an error when the store fails or the input fails validation.
pub fn list_reservations(coordinator: &StateCoordinator) -> Result<Vec<ReservationRecord>> {
    let mut records = coordinator.reservations()?;
    records.sort_by_key(|record| record.mac);
    Ok(records)
}

fn validate_reservation_ip(subnet: &crate::config::SubnetConfig, ip: Ipv4Addr) -> Result<()> {
    if !subnet.is_valid_reservation_ip(ip) {
        return Err(Error::Other(format!(
            "{ip} is not a valid reservation address in subnet {:?} ({}): it must be an \
             address inside the CIDR that is not the network, broadcast, server identifier \
             or an excluded address",
            subnet.id, subnet.cidr
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum BindingPolicy {
    Reject,
    Preserve,
}

/// Check both the authoritative owner index and the lease/reservation records
/// so a stale or missing index entry cannot produce a duplicate assignment.
fn ensure_available(
    coordinator: &StateCoordinator,
    subnet: &crate::config::SubnetConfig,
    mac: MacAddr,
    ip: Ipv4Addr,
    now: u64,
    policy: BindingPolicy,
) -> Result<Option<IpOwner>> {
    let owner = coordinator.owner(ip)?;
    let mut preserve_binding = false;
    if let Some(owner) = &owner {
        let matching_scope = owner.mac == mac && owner.subnet_id == subnet.id;
        preserve_binding = matching_scope
            && matches!(policy, BindingPolicy::Preserve)
            && matches!(owner.role, OwnerRole::Lease | OwnerRole::Offer)
            && coordinator.lease(mac)?.is_some_and(|record| {
                record
                    .entries_by_subnet
                    .get(&subnet.id)
                    .is_some_and(|entry| {
                        entry.ip == ip
                            && entry.generation == owner.generation
                            && entry.blocking_until() == owner.expires_at
                            && match owner.role {
                                OwnerRole::Lease => entry.is_active_at(now),
                                OwnerRole::Offer => entry.is_offered_at(now),
                                _ => false,
                            }
                    })
            });
        if !(preserve_binding || matching_scope && owner.role == OwnerRole::Reservation) {
            return Err(Error::Other(format!(
                "{ip} is already owned by {} in subnet {:?} ({:?})",
                owner.mac, owner.subnet_id, owner.role
            )));
        }
    }

    for record in coordinator.leases()? {
        for entry in record.entries_by_subnet.values() {
            if entry.ip == ip
                && entry.subnet_id == subnet.id
                && entry.blocks_at(now)
                && !(preserve_binding && record.mac == mac)
            {
                return Err(Error::Other(format!(
                    "{ip} is held by an active lease/offer/decline for {} in subnet {:?} \
                     until {}",
                    record.mac,
                    subnet.id,
                    entry.blocking_until()
                )));
            }
        }
    }

    for record in coordinator.reservations()? {
        if record.mac == mac {
            continue;
        }
        if let Some(entry) = record.entries_by_subnet.get(&subnet.id) {
            if entry.enabled && entry.ip == ip {
                return Err(Error::Other(format!(
                    "{ip} is already reserved for {} in subnet {:?}",
                    record.mac, subnet.id
                )));
            }
        }
    }
    Ok(owner)
}

/// Journal operations that rectify the MAC's live lease in `subnet_id` to
/// `new_ip`, for use when `reservation_bump` is enabled. Returns no
/// operations when the setting is off, when the MAC has no lease entry in
/// the subnet, when the entry already uses `new_ip`, or when the entry is
/// declined or expired (a decline quarantine belongs to the old address
/// and must not move). A rectified entry keeps its state, timestamps and
/// expiry; only its address, generation and `updated_at` change, and the
/// IP-owner index follows it to `new_ip` as a Lease/Offer owner. The old
/// address keeps a separate hold until the original expiry. The
/// caller applies these operations in the same journal mutation as the
/// reservation change, and skips its own reservation-owner entry at
/// `new_ip` when this returns a non-empty list.
///
/// # Errors
///
/// Returns an error when the store cannot be read or a record cannot be
/// encoded.
fn lease_bump_ops(
    coordinator: &StateCoordinator,
    config: &Config,
    mac: MacAddr,
    subnet_id: &str,
    new_ip: Ipv4Addr,
    now: u64,
) -> Result<Vec<JournalOp>> {
    if !config.reservation_bump {
        return Ok(Vec::new());
    }
    let Some(mut record) = coordinator.lease(mac)? else {
        return Ok(Vec::new());
    };
    let Some(existing) = record.entries_by_subnet.get(subnet_id).cloned() else {
        return Ok(Vec::new());
    };
    if existing.ip == new_ip || existing.state == LeaseState::Declined || !existing.blocks_at(now) {
        return Ok(Vec::new());
    }
    let (role, expires_at) = match existing.state {
        LeaseState::Active => (OwnerRole::Lease, existing.lease_expires_at),
        LeaseState::Offered => (OwnerRole::Offer, existing.offer_expires_at),
        // Declined entries never reach here; they were filtered out above.
        LeaseState::Declined => return Ok(Vec::new()),
    };

    let mut entry = existing.clone();
    entry.ip = new_ip;
    entry.generation = existing.generation.saturating_add(1);
    entry.updated_at = now;
    record
        .entries_by_subnet
        .insert(subnet_id.to_string(), entry.clone());

    let mut ops = vec![
        JournalOp::put(keys::lease_key(mac), encode_record(&record)?),
        JournalOp::put(
            keys::ip_owner_key(new_ip),
            encode_record(&IpOwner {
                ip: new_ip,
                subnet_id: subnet_id.to_string(),
                mac,
                role,
                generation: entry.generation,
                expires_at,
                updated_at: now,
            })?,
        ),
    ];
    // Keep the old address blocked even if the moved binding is renewed
    // or released. Never replace an unrelated owner.
    let old_owner = coordinator.owner(existing.ip)?;
    if old_owner.is_none_or(|owner| {
        owner.mac == mac
            && owner.subnet_id == subnet_id
            && (owner.role == OwnerRole::Reservation
                || (owner.generation == existing.generation && owner.role == role))
    }) {
        ops.push(JournalOp::put(
            keys::ip_owner_key(existing.ip),
            encode_record(&IpOwner {
                ip: existing.ip,
                subnet_id: subnet_id.to_string(),
                mac,
                role: OwnerRole::BumpHold,
                generation: existing.generation,
                expires_at,
                updated_at: now,
            })?,
        ));
    }
    Ok(ops)
}

fn reservation_owner(
    mac: MacAddr,
    subnet_id: &str,
    ip: Ipv4Addr,
    generation: u64,
    now: u64,
) -> IpOwner {
    IpOwner {
        ip,
        subnet_id: subnet_id.to_string(),
        mac,
        role: OwnerRole::Reservation,
        generation,
        expires_at: 0,
        updated_at: now,
    }
}

// A same-address lease or offer continues to own the address until expiry.
fn reservation_owner_op(
    owner: Option<&IpOwner>,
    mac: MacAddr,
    subnet_id: &str,
    ip: Ipv4Addr,
    now: u64,
) -> Result<Option<JournalOp>> {
    if owner.is_some_and(|owner| matches!(owner.role, OwnerRole::Lease | OwnerRole::Offer)) {
        return Ok(None);
    }
    let generation = owner.map_or(1, |owner| owner.generation.saturating_add(1));
    Ok(Some(JournalOp::put(
        keys::ip_owner_key(ip),
        encode_record(&reservation_owner(mac, subnet_id, ip, generation, now))?,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::model::LeaseState;

    fn setup() -> (Config, StateCoordinator, MacAddr, Ipv4Addr) {
        let config = Config::parse_str(crate::config::example_config()).unwrap();
        let mut coordinator = StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&config, 1000).unwrap();
        let mac = MacAddr::parse("aabbccddee01").unwrap();
        let ip = Ipv4Addr::new(192, 168, 1, 111);
        (config, coordinator, mac, ip)
    }

    #[test]
    fn add_list_update_disable_enable_remove() {
        let (config, mut coordinator, mac, ip) = setup();
        let now = 1000;

        add(
            &mut coordinator,
            &config,
            mac,
            "lan",
            ip,
            Some("printer"),
            now,
        )
        .unwrap();
        let records = list_reservations(&coordinator).unwrap();
        assert_eq!(records.len(), 1);
        let entry = &records[0].entries_by_subnet["lan"];
        assert_eq!(entry.ip, ip);
        assert!(entry.enabled);
        assert_eq!(entry.hostname.as_deref(), Some("printer"));
        assert_eq!(
            coordinator.owner(ip).unwrap().unwrap().role,
            OwnerRole::Reservation
        );

        // A duplicate reservation is rejected.
        let error = add(&mut coordinator, &config, mac, "lan", ip, None, now)
            .unwrap_err()
            .to_string();
        assert!(error.contains("already has"), "{error}");

        // A second subnet for the same MAC uses one record with two entries.
        let guest_ip = Ipv4Addr::new(10, 20, 0, 110);
        add(&mut coordinator, &config, mac, "guest", guest_ip, None, now).unwrap();
        let record = coordinator.reservation(mac).unwrap().unwrap();
        assert_eq!(record.entries_by_subnet.len(), 2);

        // Updating the hostname preserves the address.
        update(
            &mut coordinator,
            &config,
            mac,
            "lan",
            ip,
            Some(Some("printer-2".to_string())),
            now + 1,
        )
        .unwrap();
        assert_eq!(
            coordinator
                .reservation(mac)
                .unwrap()
                .unwrap()
                .entries_by_subnet["lan"]
                .hostname
                .as_deref(),
            Some("printer-2")
        );

        // Changing the address moves the IP-owner entry.
        let new_ip = Ipv4Addr::new(192, 168, 1, 112);
        update(&mut coordinator, &config, mac, "lan", new_ip, None, now + 2).unwrap();
        assert!(coordinator.owner(ip).unwrap().is_none());
        assert_eq!(
            coordinator.owner(new_ip).unwrap().unwrap().role,
            OwnerRole::Reservation
        );

        disable(&mut coordinator, mac, "lan", now + 3).unwrap();
        assert!(coordinator.owner(new_ip).unwrap().is_none());
        assert!(
            !coordinator
                .reservation(mac)
                .unwrap()
                .unwrap()
                .entries_by_subnet["lan"]
                .enabled
        );

        enable(&mut coordinator, &config, mac, "lan", now + 4).unwrap();
        assert_eq!(
            coordinator.owner(new_ip).unwrap().unwrap().role,
            OwnerRole::Reservation
        );

        remove(&mut coordinator, mac, "lan", now + 5).unwrap();
        assert!(coordinator.owner(new_ip).unwrap().is_none());
        assert_eq!(
            coordinator
                .reservation(mac)
                .unwrap()
                .unwrap()
                .entries_by_subnet
                .len(),
            1
        );

        remove(&mut coordinator, mac, "guest", now + 6).unwrap();
        assert!(coordinator.reservation(mac).unwrap().is_none());
    }

    #[test]
    fn invalid_addresses_are_rejected() {
        let (config, mut coordinator, mac, _) = setup();
        for ip in [
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(192, 168, 1, 255),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 150),
            Ipv4Addr::new(192, 168, 2, 10),
        ] {
            assert!(
                add(&mut coordinator, &config, mac, "lan", ip, None, 1000).is_err(),
                "{ip} should be rejected"
            );
        }
    }

    #[test]
    fn conflicting_owner_is_rejected() {
        let (config, mut coordinator, mac, ip) = setup();
        let now = 1000;
        let other = MacAddr::parse("aabbccddee02").unwrap();

        // Create an active lease for the other MAC at ip.
        let mut lease = crate::model::LeaseRecord {
            mac: other,
            ..Default::default()
        };
        lease.entries_by_subnet.insert(
            "lan".to_string(),
            crate::model::LeaseEntry {
                subnet_id: "lan".to_string(),
                ip,
                client_id: None,
                hostname: None,
                state: LeaseState::Active,
                lease_started_at: now,
                lease_expires_at: now + 3600,
                offer_expires_at: 0,
                declined_until: 0,
                generation: 1,
                updated_at: now,
            },
        );
        coordinator
            .apply(
                vec![
                    JournalOp::put(keys::lease_key(other), encode_record(&lease).unwrap()),
                    JournalOp::put(
                        keys::ip_owner_key(ip),
                        encode_record(&IpOwner {
                            ip,
                            subnet_id: "lan".to_string(),
                            mac: other,
                            role: OwnerRole::Lease,
                            generation: 1,
                            expires_at: now + 3600,
                            updated_at: now,
                        })
                        .unwrap(),
                    ),
                ],
                now,
            )
            .unwrap();

        let error = add(&mut coordinator, &config, mac, "lan", ip, None, now)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("owned by") || error.contains("held by"),
            "{error}"
        );
    }

    #[test]
    fn foreign_reservation_is_rejected() {
        let (config, mut coordinator, mac, ip) = setup();
        let other = MacAddr::parse("aabbccddee02").unwrap();
        add(&mut coordinator, &config, other, "lan", ip, None, 1000).unwrap();
        let error = add(&mut coordinator, &config, mac, "lan", ip, None, 1000)
            .unwrap_err()
            .to_string();
        assert!(error.contains("owned by"), "{error}");
    }

    #[test]
    fn disabled_reservation_can_be_enabled_only_when_free() {
        let (config, mut coordinator, mac, ip) = setup();
        let now = 1000;
        add(&mut coordinator, &config, mac, "lan", ip, None, now).unwrap();
        disable(&mut coordinator, mac, "lan", now + 1).unwrap();

        // Simulate a dynamic lease taking the disabled reservation's address.
        let other = MacAddr::parse("aabbccddee02").unwrap();
        coordinator
            .apply(
                vec![JournalOp::put(
                    keys::ip_owner_key(ip),
                    encode_record(&IpOwner {
                        ip,
                        subnet_id: "lan".to_string(),
                        mac: other,
                        role: OwnerRole::Lease,
                        generation: 1,
                        expires_at: now + 3600,
                        updated_at: now,
                    })
                    .unwrap(),
                )],
                now + 2,
            )
            .unwrap();
        let error = enable(&mut coordinator, &config, mac, "lan", now + 3)
            .unwrap_err()
            .to_string();
        assert!(error.contains("owned by"), "{error}");
    }

    #[test]
    fn idempotent_state_errors_are_clear() {
        let (_, mut coordinator, mac, _) = setup();
        let error = disable(&mut coordinator, mac, "lan", 1000)
            .unwrap_err()
            .to_string();
        assert!(error.contains("no reservation record"), "{error}");
    }

    fn config_with_reservation_bump(value: &str) -> Config {
        let yaml = crate::config::example_config().replacen(
            "authoritative: true",
            &format!("authoritative: true\nreservation_bump: {value}"),
            1,
        );
        Config::parse_str(&yaml).unwrap()
    }

    /// Write one lease binding for `mac` in subnet `lan`, with the matching
    /// IP-owner entry, exactly as the DHCP state machine would leave it.
    fn seed_lease(
        coordinator: &mut StateCoordinator,
        mac: MacAddr,
        ip: Ipv4Addr,
        state: LeaseState,
        now: u64,
    ) -> crate::model::LeaseEntry {
        let (
            lease_started_at,
            lease_expires_at,
            offer_expires_at,
            declined_until,
            role,
            expires_at,
        ) = match state {
            LeaseState::Active => (now, now + 3600, 0, 0, OwnerRole::Lease, now + 3600),
            LeaseState::Offered => (0, 0, now + 60, 0, OwnerRole::Offer, now + 60),
            LeaseState::Declined => (now, 0, 0, now + 3600, OwnerRole::Decline, now + 3600),
        };
        let entry = crate::model::LeaseEntry {
            subnet_id: "lan".to_string(),
            ip,
            client_id: None,
            hostname: None,
            state,
            lease_started_at,
            lease_expires_at,
            offer_expires_at,
            declined_until,
            generation: 1,
            updated_at: now,
        };
        let mut lease = crate::model::LeaseRecord {
            mac,
            ..Default::default()
        };
        lease
            .entries_by_subnet
            .insert("lan".to_string(), entry.clone());
        coordinator
            .apply(
                vec![
                    JournalOp::put(keys::lease_key(mac), encode_record(&lease).unwrap()),
                    JournalOp::put(
                        keys::ip_owner_key(ip),
                        encode_record(&IpOwner {
                            ip,
                            subnet_id: "lan".to_string(),
                            mac,
                            role,
                            generation: entry.generation,
                            expires_at,
                            updated_at: now,
                        })
                        .unwrap(),
                    ),
                ],
                now,
            )
            .unwrap();
        entry
    }

    #[test]
    fn reservation_bump_off_leaves_existing_lease_alone() {
        let (config, mut coordinator, mac, ip) = setup();
        assert!(!config.reservation_bump);
        let now = 1000;
        let old_ip = Ipv4Addr::new(192, 168, 1, 120);
        seed_lease(&mut coordinator, mac, old_ip, LeaseState::Active, now);

        add(&mut coordinator, &config, mac, "lan", ip, None, now).unwrap();

        let lease = coordinator.lease(mac).unwrap().unwrap();
        let entry = &lease.entries_by_subnet["lan"];
        assert_eq!(entry.ip, old_ip);
        assert_eq!(entry.generation, 1);
        assert_eq!(
            coordinator.owner(old_ip).unwrap().unwrap().role,
            OwnerRole::Lease
        );
        assert_eq!(
            coordinator.owner(ip).unwrap().unwrap().role,
            OwnerRole::Reservation
        );
        let problems = coordinator.integrity_report(&config, now).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn hostname_update_and_reenable_preserve_live_owner() {
        for state in [LeaseState::Active, LeaseState::Offered] {
            let (config, mut coordinator, mac, ip) = setup();
            add(&mut coordinator, &config, mac, "lan", ip, None, 1000).unwrap();
            seed_lease(&mut coordinator, mac, ip, state, 1001);
            let owner = coordinator.owner(ip).unwrap();

            let updated = update(
                &mut coordinator,
                &config,
                mac,
                "lan",
                ip,
                Some(Some("printer".to_string())),
                1002,
            )
            .unwrap();
            assert_eq!(
                updated.entries_by_subnet["lan"].hostname.as_deref(),
                Some("printer")
            );
            assert_eq!(coordinator.owner(ip).unwrap(), owner);

            disable(&mut coordinator, mac, "lan", 1003).unwrap();
            let enabled = enable(&mut coordinator, &config, mac, "lan", 1004).unwrap();
            assert!(enabled.entries_by_subnet["lan"].enabled);
            assert_eq!(coordinator.owner(ip).unwrap(), owner);
        }
    }

    #[test]
    fn bumped_live_lease_blocks_other_clients_until_original_expiry() {
        let mut config = config_with_reservation_bump("on");
        let old_ip = Ipv4Addr::new(192, 168, 1, 120);
        // Make the old address the only possible dynamic offer.
        config.subnets[0].range_start = old_ip;
        config.subnets[0].range_end = old_ip;
        let subnet = config.subnet_by_id("lan").unwrap();
        let mut coordinator = StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&config, 1000).unwrap();
        let mac = MacAddr::parse("aabbccddee01").unwrap();
        let other = MacAddr::parse("aabbccddee02").unwrap();
        let new_ip = Ipv4Addr::new(192, 168, 1, 111);
        let lease = seed_lease(&mut coordinator, mac, old_ip, LeaseState::Active, 1000);
        add(&mut coordinator, &config, mac, "lan", new_ip, None, 1100).unwrap();
        let renewed =
            crate::alloc::commit_lease(&mut coordinator, subnet, mac, new_ip, None, None, 1200)
                .unwrap();
        let expiry = lease.lease_expires_at;
        assert!(renewed.lease_expires_at > expiry);
        let mut rng = rand::rng();
        crate::alloc::expire_state(&mut coordinator, expiry - 1, 32).unwrap();
        assert!(crate::alloc::offer_address(
            &mut coordinator,
            subnet,
            other,
            None,
            None,
            expiry - 1,
            &mut rng,
        )
        .unwrap()
        .is_none());

        crate::alloc::expire_state(&mut coordinator, expiry, 32).unwrap();
        assert!(coordinator.owner(old_ip).unwrap().is_none());
        assert_eq!(
            coordinator.lease(mac).unwrap().unwrap().entries_by_subnet["lan"],
            renewed
        );
        let offer = crate::alloc::offer_address(
            &mut coordinator,
            subnet,
            other,
            None,
            None,
            expiry,
            &mut rng,
        )
        .unwrap()
        .unwrap();
        assert_eq!(offer.entry.ip, old_ip);
    }

    #[test]
    fn reservation_bump_on_add_rectifies_active_lease() {
        let config = config_with_reservation_bump("on");
        let mut coordinator = StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&config, 1000).unwrap();
        let mac = MacAddr::parse("aabbccddee01").unwrap();
        let ip = Ipv4Addr::new(192, 168, 1, 111);
        let old_ip = Ipv4Addr::new(192, 168, 1, 120);
        let seeded = seed_lease(&mut coordinator, mac, old_ip, LeaseState::Active, 1000);

        add(&mut coordinator, &config, mac, "lan", ip, None, 1100).unwrap();

        let lease = coordinator.lease(mac).unwrap().unwrap();
        let entry = &lease.entries_by_subnet["lan"];
        assert_eq!(entry.ip, ip);
        assert_eq!(entry.state, LeaseState::Active);
        assert_eq!(entry.generation, seeded.generation + 1);
        assert_eq!(entry.lease_started_at, seeded.lease_started_at);
        assert_eq!(entry.lease_expires_at, seeded.lease_expires_at);
        assert_eq!(entry.updated_at, 1100);
        let owner = coordinator.owner(ip).unwrap().unwrap();
        assert_eq!(owner.role, OwnerRole::Lease);
        assert_eq!(owner.generation, entry.generation);
        assert_eq!(owner.expires_at, entry.lease_expires_at);
        let hold = coordinator.owner(old_ip).unwrap().unwrap();
        assert_eq!(hold.role, OwnerRole::BumpHold);
        assert_eq!(hold.mac, mac);
        assert_eq!(hold.generation, entry.generation - 1);
        assert_eq!(hold.expires_at, seeded.lease_expires_at);
        let problems = coordinator.integrity_report(&config, 1100).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn reservation_bump_on_update_rectifies_active_lease() {
        let off = config_with_reservation_bump("off");
        let on = config_with_reservation_bump("on");
        let mut coordinator = StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&off, 1000).unwrap();
        let mac = MacAddr::parse("aabbccddee01").unwrap();
        let first_ip = Ipv4Addr::new(192, 168, 1, 111);
        let second_ip = Ipv4Addr::new(192, 168, 1, 113);
        let old_ip = Ipv4Addr::new(192, 168, 1, 120);
        seed_lease(&mut coordinator, mac, old_ip, LeaseState::Active, 1000);
        // Reserve another address first while the bump is off: the lease
        // stays on its dynamic address.
        add(&mut coordinator, &off, mac, "lan", first_ip, None, 1000).unwrap();
        assert_eq!(
            coordinator.lease(mac).unwrap().unwrap().entries_by_subnet["lan"].ip,
            old_ip
        );

        update(&mut coordinator, &on, mac, "lan", second_ip, None, 1100).unwrap();

        let entry = &coordinator.lease(mac).unwrap().unwrap().entries_by_subnet["lan"];
        assert_eq!(entry.ip, second_ip);
        assert_eq!(entry.generation, 2, "{entry:?}");
        assert_eq!(
            coordinator.owner(second_ip).unwrap().unwrap().role,
            OwnerRole::Lease
        );
        assert!(coordinator.owner(first_ip).unwrap().is_none());
        let hold = coordinator.owner(old_ip).unwrap().unwrap();
        assert_eq!(hold.role, OwnerRole::BumpHold);
        assert_eq!(hold.mac, mac);
        assert_eq!(hold.generation, entry.generation - 1);
        assert_eq!(hold.expires_at, entry.lease_expires_at);
        let problems = coordinator.integrity_report(&on, 1100).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn reservation_bump_on_rectifies_offered_lease() {
        let config = config_with_reservation_bump("on");
        let mut coordinator = StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&config, 1000).unwrap();
        let mac = MacAddr::parse("aabbccddee01").unwrap();
        let ip = Ipv4Addr::new(192, 168, 1, 111);
        let old_ip = Ipv4Addr::new(192, 168, 1, 120);
        let seeded = seed_lease(&mut coordinator, mac, old_ip, LeaseState::Offered, 1000);

        add(&mut coordinator, &config, mac, "lan", ip, None, 1010).unwrap();

        let lease = coordinator.lease(mac).unwrap().unwrap();
        let entry = &lease.entries_by_subnet["lan"];
        assert_eq!(entry.ip, ip);
        assert_eq!(entry.state, LeaseState::Offered);
        assert_eq!(entry.offer_expires_at, seeded.offer_expires_at);
        let owner = coordinator.owner(ip).unwrap().unwrap();
        assert_eq!(owner.role, OwnerRole::Offer);
        assert_eq!(owner.generation, entry.generation);
        assert_eq!(owner.expires_at, entry.offer_expires_at);
        let hold = coordinator.owner(old_ip).unwrap().unwrap();
        assert_eq!(hold.role, OwnerRole::BumpHold);
        assert_eq!(hold.mac, mac);
        assert_eq!(hold.generation, entry.generation - 1);
        assert_eq!(hold.expires_at, seeded.offer_expires_at);
        let problems = coordinator.integrity_report(&config, 1010).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn reservation_bump_on_skips_declined_lease() {
        let config = config_with_reservation_bump("on");
        let mut coordinator = StateCoordinator::open_memory().unwrap();
        coordinator.prepare_subnets(&config, 1000).unwrap();
        let mac = MacAddr::parse("aabbccddee01").unwrap();
        let ip = Ipv4Addr::new(192, 168, 1, 111);
        let old_ip = Ipv4Addr::new(192, 168, 1, 120);
        seed_lease(&mut coordinator, mac, old_ip, LeaseState::Declined, 1000);

        add(&mut coordinator, &config, mac, "lan", ip, None, 1010).unwrap();

        let lease = coordinator.lease(mac).unwrap().unwrap();
        let entry = &lease.entries_by_subnet["lan"];
        assert_eq!(entry.ip, old_ip);
        assert_eq!(entry.state, LeaseState::Declined);
        assert_eq!(entry.generation, 1);
        assert_eq!(
            coordinator.owner(old_ip).unwrap().unwrap().role,
            OwnerRole::Decline
        );
        assert_eq!(
            coordinator.owner(ip).unwrap().unwrap().role,
            OwnerRole::Reservation
        );
        let problems = coordinator.integrity_report(&config, 1010).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }
}
