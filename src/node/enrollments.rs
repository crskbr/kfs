// SPDX-License-Identifier: MPL-2.0
//! Local enrollment guard (`enrollments-v2.bin`) and automatic renewal after pool
//! key changes. The signed log itself records renewal lineage (`RenewEnrollment`),
//! so the local file only stores `user -> current grant hash`.
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use iroh::{EndpointId, SecretKey};

use crate::config::write_durable;
use crate::members::{Log, Ring, Role, View};

pub(crate) const ENROLLMENTS_V2_FILE: &str = "enrollments-v2.bin";
pub(crate) const ENROLLMENTS_LEGACY_FILE: &str = "enrollments.bin";
const ENROLLMENTS_MAGIC: &[u8] = b"puddle-enrollments-v2\0";
const MAX_ENROLLMENTS_BYTES: u64 = 4 << 20;

pub(crate) type Grants = BTreeMap<EndpointId, [u8; 32]>;

fn path_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).context("cannot read local enrollment permissions"),
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).context("cannot read local enrollment permissions")?;
    ensure!(!meta.file_type().is_symlink() && meta.is_file(), "cannot read local enrollment permissions");
    let file = std::fs::File::open(path).context("cannot read local enrollment permissions")?;
    let mut bytes = Vec::new();
    file.take(MAX_ENROLLMENTS_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("cannot read local enrollment permissions")?;
    ensure!(bytes.len() as u64 <= MAX_ENROLLMENTS_BYTES, "local enrollment permissions file too large");
    Ok(bytes)
}

fn decode_v2(bytes: &[u8]) -> Result<Grants> {
    ensure!(bytes.len() >= ENROLLMENTS_MAGIC.len() + 32, "damaged local enrollment permissions");
    let (body, digest) = bytes.split_at(bytes.len() - 32);
    ensure!(blake3::hash(body).as_bytes() == digest, "damaged local enrollment permissions");
    let payload = body.strip_prefix(ENROLLMENTS_MAGIC).context("unknown local enrollment permissions format")?;
    let (grants, rest): (Grants, _) =
        postcard::take_from_bytes(payload).context("damaged local enrollment permissions")?;
    ensure!(rest.is_empty(), "damaged local enrollment permissions");
    Ok(grants)
}

fn read_legacy(path: &Path) -> Result<Grants> {
    let bytes = read_bounded(path)?;
    let (grants, rest): (Grants, _) =
        postcard::take_from_bytes(&bytes).context("cannot read local enrollment permissions")?;
    ensure!(rest.is_empty(), "cannot read local enrollment permissions");
    Ok(grants)
}

pub(crate) fn load_grants(home: &Path) -> Result<Grants> {
    let v2 = home.join(ENROLLMENTS_V2_FILE);
    if path_exists(&v2)? {
        return decode_v2(&read_bounded(&v2)?);
    }
    let legacy = home.join(ENROLLMENTS_LEGACY_FILE);
    if path_exists(&legacy)? {
        return read_legacy(&legacy);
    }
    Ok(Grants::new())
}

pub(crate) fn save_grants(home: &Path, grants: &Grants) -> Result<()> {
    let mut bytes = Vec::with_capacity(ENROLLMENTS_MAGIC.len() + 64);
    bytes.extend_from_slice(ENROLLMENTS_MAGIC);
    bytes.extend_from_slice(&postcard::to_stdvec(grants)?);
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    write_durable(&home.join(ENROLLMENTS_V2_FILE), &bytes)?;
    // Remove the legacy file once v2 is durable so a downgrade to an older puddle
    // sees no enrollments.bin and fails closed.
    let legacy = home.join(ENROLLMENTS_LEGACY_FILE);
    match std::fs::remove_file(&legacy) {
        Ok(()) => std::fs::File::open(home)?.sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("removing legacy enrollments.bin"),
    }
    Ok(())
}

/// True when only the legacy `enrollments.bin` is present and needs one-time migration
/// to `enrollments-v2.bin`.
fn needs_migration(home: &Path) -> Result<bool> {
    Ok(!path_exists(&home.join(ENROLLMENTS_V2_FILE))? && path_exists(&home.join(ENROLLMENTS_LEGACY_FILE))?)
}

/// Migrate legacy `enrollments.bin` to `enrollments-v2.bin`, keeping ONLY entries
/// whose permission is usable right now under the current key and dropping the rest.
fn migrate_legacy(home: &Path, view: &View, admin: EndpointId) -> Result<()> {
    let mut grants = read_legacy(&home.join(ENROLLMENTS_LEGACY_FILE))?;
    grants.retain(|&user, &mut grant| view.enrollment(admin, user).is_some_and(|(cur, _)| cur == grant));
    save_grants(home, &grants)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn human_set_enrollment(
    home: &Path,
    log: &mut Log,
    key: &SecretKey,
    ring: &Ring,
    user: EndpointId,
    role: Option<Role>,
    replace: bool,
    reset: bool,
    now: u64,
) -> Result<usize> {
    let me = key.public();
    let view = log.view();
    ensure!(view.role(&me) == Some(Role::Admin), "only an admin can change enrollment");
    ensure!(role != Some(Role::Storage), "storage devices require an invite");
    if role.is_some() {
        ensure!(view.epoch().is_some_and(|(_, id)| ring.contains_key(&id)), "missing pool key");
    }
    // Load existing entries. On `--reset-devices`, a damaged local file must never
    // block revoking a compromised identity: start empty (failing closed on others).
    // When migrating from legacy enrollments.bin, keep only grants usable right now.
    let from_legacy = needs_migration(home).unwrap_or(false);
    let mut grants = match load_grants(home) {
        Ok(mut g) => {
            if from_legacy {
                g.retain(|&u, &mut grant| view.enrollment(me, u).is_some_and(|(cur, _)| cur == grant));
            }
            g
        }
        Err(_) if reset => Grants::new(),
        Err(e) => return Err(e),
    };
    let count = if reset {
        log.revoke_enrollment(key, user, ring, now)?
    } else if role.is_some() && view.has_competing_revocation(user) {
        ensure!(!view.needs_rotation(), "wait for the pool key to change");
        // Start a fresh epoch strictly above any competing equal-number revocation so
        // this deliberate human approval is not immediately caught by pending_removals.
        log.rotate(key, ring, now)?;
        0
    } else {
        if replace && view.enrollment(me, user).is_some() {
            log.set_enrollment(key, user, None, now)?;
        }
        0
    };
    log.set_enrollment(key, user, role, now)?;
    if role.is_some() {
        let (grant, _) = log.view().enrollment(me, user).context("permission not recorded")?;
        grants.insert(user, grant);
    } else {
        grants.remove(&user);
    }
    // Persist before publishing the signed operation, under the member writer lock.
    save_grants(home, &grants)?;
    Ok(count)
}

/// Fast check run by `keys_loop`. Does cheap in-memory view checks first, disk I/O
/// only if migration or renewal is plausible, and `near_cap()` last.
pub(crate) fn has_pending_renewal(
    home: &Path,
    log: &Log,
    view: &View,
    admin: EndpointId,
    ring: &Ring,
) -> Result<bool> {
    let Some((_, current)) = view.epoch() else { return Ok(false) };
    if !view.may_rotate(&admin)
        || !ring.contains_key(&current)
        || view.needs_rotation()
        || !view.revocation_targets(admin).is_empty()
    {
        return Ok(false);
    }
    if needs_migration(home)? {
        return Ok(true);
    }
    if !view.has_renewable_enrollment(admin) {
        return Ok(false);
    }
    let v2 = home.join(ENROLLMENTS_V2_FILE);
    if !path_exists(&v2)? {
        return Ok(false);
    }
    let grants = decode_v2(&read_bounded(&v2)?)?;
    if !grants.iter().any(|(&user, &grant)| {
        view.renewable_enrollment(admin, user).is_some_and(|(head, _)| head == grant)
    }) {
        return Ok(false);
    }
    Ok(!log.near_cap())
}

/// Migrate a legacy `enrollments.bin` if present, or renew all eligible enabled
/// permissions in `enrollments-v2.bin` under the current pool key. Durably saves
/// `enrollments-v2.bin` before returning `Ok(true)` so the caller publishes `members.bin`.
pub(crate) fn renew_enrollments(
    home: &Path,
    log: &mut Log,
    key: &SecretKey,
    ring: &Ring,
    now: u64,
) -> Result<bool> {
    let me = key.public();
    let view = log.view();
    let Some((_, current)) = view.epoch() else { return Ok(false) };
    if !view.may_rotate(&me)
        || !ring.contains_key(&current)
        || view.needs_rotation()
        || !view.revocation_targets(me).is_empty()
    {
        return Ok(false);
    }
    if needs_migration(home)? {
        migrate_legacy(home, &view, me)?;
        return Ok(false);
    }
    if !view.has_renewable_enrollment(me) {
        return Ok(false);
    }
    let v2 = home.join(ENROLLMENTS_V2_FILE);
    if !path_exists(&v2)? {
        return Ok(false);
    }
    let mut grants = decode_v2(&read_bounded(&v2)?)?;
    let candidates: Vec<_> = grants
        .iter()
        .filter_map(|(&user, &grant)| {
            view.renewable_enrollment(me, user)
                .is_some_and(|(head, _)| head == grant)
                .then_some((user, grant))
        })
        .collect();
    if candidates.is_empty() || log.near_cap() {
        return Ok(false);
    }
    let mut renewed = false;
    for (user, expected) in candidates {
        if log.near_cap() {
            break;
        }
        let new_grant = log.renew_enrollment(key, user, expected, now)?;
        grants.insert(user, new_grant);
        renewed = true;
    }
    if renewed {
        save_grants(home, &grants)?;
    }
    Ok(renewed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SealKey;
    use crate::members::{Device, enrollment_message, key_id};

    const NOW: u64 = 1_000_000_000;
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("puddle-enroll-test-{:016x}", rand::random::<u64>()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Who {
        key: SecretKey,
        seal: SealKey,
        device: Device,
    }

    fn who(name: &str) -> Who {
        let key = SecretKey::generate();
        let seal = SealKey::generate();
        let device = Device { id: key.public(), seal: seal.public(), name: name.into() };
        Who { key, seal, device }
    }

    fn pool() -> (SecretKey, Who, Log) {
        let root = SecretKey::generate();
        let creator = who("creator");
        let (log, _) = Log::create(&root, creator.device.clone(), NOW).unwrap();
        (root, creator, log)
    }

    fn ring_of(log: &Log, w: &Who) -> Ring {
        log.view().unlock(&w.device.id, &w.seal)
    }

    fn join(log: &mut Log, admin: &Who, role: Role, name: &str) -> Who {
        let seed = log.invite(&admin.key, role, 1, NOW + DAY_MS, NOW).unwrap();
        let joiner = who(name);
        let mut jl = Log::new(log.view().pool);
        jl.merge(log.ops());
        let op = jl.join(&joiner.key, &seed, joiner.device.clone(), NOW).unwrap();
        log.view().check_join(&op, &joiner.device.id, NOW).unwrap();
        assert!(log.merge(vec![op]));
        if role.trusted() {
            let ring = ring_of(log, admin);
            log.grant(&admin.key, joiner.device.id, &ring, NOW).unwrap();
        }
        joiner
    }

    fn enroll_person(home: &Path, log: &mut Log, admin: &Who, user: &Who, name: &str) -> Who {
        let d = who(name);
        let issuer = admin.device.id;
        let view = log.view();
        let (grant, role) = view.enrollment(issuer, user.device.id).expect("permission active in view");
        let local = load_grants(home).unwrap();
        assert_eq!(local.get(&user.device.id), Some(&grant), "local guard must match");
        let msg = enrollment_message(view.pool, issuer, &d.device, Some(grant)).unwrap();
        let proof = user.key.sign(&msg).to_bytes().to_vec();
        log.add_enrolled(&admin.key, d.device.clone(), role, user.device.id, grant, proof, NOW).unwrap();
        let ring = ring_of(log, admin);
        log.grant(&admin.key, d.device.id, &ring, NOW).unwrap();
        d
    }

    /// Runs one full keys_loop maintenance pass (finish_revocations, rotate, renew/migrate).
    fn maintain(home: &Path, log: &mut Log, admin: &Who) -> bool {
        let mut changed = false;
        let ring = ring_of(log, admin);
        if !log.view().revocation_targets(admin.device.id).is_empty() {
            log.finish_revocations(&admin.key, &ring, NOW).unwrap();
            changed = true;
        }
        let ring = ring_of(log, admin);
        if log.view().needs_rotation() && log.view().may_rotate(&admin.device.id) {
            log.rotate(&admin.key, &ring, NOW).unwrap();
            changed = true;
        }
        let ring = ring_of(log, admin);
        if has_pending_renewal(home, log, &log.view(), admin.device.id, &ring).unwrap()
            && renew_enrollments(home, log, &admin.key, &ring, NOW).unwrap()
        {
            changed = true;
        }
        changed
    }

    #[test]
    fn revocation_before_renewal_prevents_renewal_and_keeps_innocent_person() {
        let dir_a = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");
        let bob = who("bob");

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        let bob_dev = enroll_person(&dir_a.0, &mut log, &admin_a, &bob, "bob_dev");

        // Admin B revokes Alice (rotates to epoch 2 + RevokeEnrollment(alice)).
        let rb = ring_of(&log, &admin_b);
        assert_eq!(log.revoke_enrollment(&admin_b.key, alice.device.id, &rb, NOW).unwrap(), 0);

        maintain(&dir_a.0, &mut log, &admin_a);

        let view = log.view();
        assert!(view.enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!view.has_renewable_enrollment(admin_a.device.id));
        // Innocent Bob and Bob's device stay active and renewed!
        assert!(view.members.contains_key(&bob_dev.device.id));
        assert!(!view.withheld(&bob_dev.device.id, NOW));
        assert_eq!(view.enrollment(admin_a.device.id, bob.device.id).map(|(_, r)| r), Some(Role::Reader));
    }

    #[test]
    fn multi_step_renewal_chain_preserves_first_origin_and_innocent_person_stays() {
        let dir_a = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");
        let bob = who("bob");

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        let base = log.ops();

        // Side B revokes Alice at epoch 2.
        let mut lb = Log::new(log.view().pool);
        lb.merge(base.clone());
        let rb = ring_of(&lb, &admin_b);
        log::revoke(&mut lb, &admin_b, alice.device.id);
        let _ = rb;

        // Side A rotates 3 times (epochs 2, 3, 4), renewing Alice and Bob each time!
        let mut la = Log::new(log.view().pool);
        la.merge(base);
        for _ in 0..3 {
            let ra = ring_of(&la, &admin_a);
            la.rotate(&admin_a.key, &ra, NOW).unwrap();
            assert!(maintain(&dir_a.0, &mut la, &admin_a));
        }
        assert_eq!(la.view().epoch().unwrap().0, 4);
        let d_alice = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d_alice");
        let d_bob = enroll_person(&dir_a.0, &mut la, &admin_a, &bob, "d_bob");

        // Merge: Alice's grant and d_alice trace back to origin epoch 1 < revocation epoch 2!
        la.merge(lb.ops());
        let view = la.view();
        assert!(view.enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(view.withheld(&d_alice.device.id, NOW));
        assert!(!view.withheld(&d_bob.device.id, NOW));
        assert_eq!(view.enrollment(admin_a.device.id, bob.device.id).map(|(_, r)| r), Some(Role::Reader));

        while maintain(&dir_a.0, &mut la, &admin_a) {}
        let after = la.view();
        assert!(after.removed.contains(&d_alice.device.id));
        assert!(after.members.contains_key(&d_bob.device.id));
        assert_eq!(after.enrollment(admin_a.device.id, bob.device.id).map(|(_, r)| r), Some(Role::Reader));
        assert!(!ring_of(&la, &d_alice).contains_key(&after.epoch().unwrap().1));
        assert!(ring_of(&la, &d_bob).contains_key(&after.epoch().unwrap().1));
    }

    mod log {
        use super::*;
        pub(super) fn revoke(log: &mut Log, admin: &Who, user: EndpointId) -> usize {
            let r = ring_of(log, admin);
            log.revoke_enrollment(&admin.key, user, &r, NOW).unwrap()
        }
    }

    #[test]
    fn finding1_role_change_or_disable_after_renewal_still_removes_device_on_revocation() {
        for disable in [false, true] {
            let dir_a = Dir::new();
            let (_, admin_a, mut log) = pool();
            let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
            let alice = who("alice");

            let ra = ring_of(&log, &admin_a);
            human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
            let base = log.ops();

            let mut lb = Log::new(log.view().pool);
            lb.merge(base.clone());
            log::revoke(&mut lb, &admin_b, alice.device.id);

            // Side A rotates twice (epochs 2, 3), renews Alice each time, admits D at epoch 3,
            // and THEN disables or changes Alice's role BEFORE seeing Admin B's revocation!
            let mut la = Log::new(log.view().pool);
            la.merge(base);
            for _ in 0..2 {
                let ra = ring_of(&la, &admin_a);
                la.rotate(&admin_a.key, &ra, NOW).unwrap();
                maintain(&dir_a.0, &mut la, &admin_a);
            }
            let d = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d");
            let ra = ring_of(&la, &admin_a);
            if disable {
                human_set_enrollment(&dir_a.0, &mut la, &admin_a.key, &ra, alice.device.id, None, false, false, NOW).unwrap();
            } else {
                human_set_enrollment(&dir_a.0, &mut la, &admin_a.key, &ra, alice.device.id, Some(Role::Reader), true, false, NOW).unwrap();
            }

            // Merge: D's admission origin is epoch 1 < revocation epoch 2, so D is withheld and removed!
            la.merge(lb.ops());
            assert!(la.view().withheld(&d.device.id, NOW), "disable={disable}: D must be withheld");
            while maintain(&dir_a.0, &mut la, &admin_a) {}
            assert!(la.view().removed.contains(&d.device.id), "disable={disable}: D must be removed");
        }
    }

    #[test]
    fn finding2_longer_branch_with_issuer_removed_or_gone_is_cleaned_up_by_other_admin() {
        let dir_a = Dir::new();
        let (root, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let base = log.ops();

        let mut lb = Log::new(log.view().pool);
        lb.merge(base.clone());
        log::revoke(&mut lb, &admin_b, alice.device.id);

        let mut la = Log::new(log.view().pool);
        la.merge(base);
        for _ in 0..2 {
            let ra = ring_of(&la, &admin_a);
            la.rotate(&admin_a.key, &ra, NOW).unwrap();
            maintain(&dir_a.0, &mut la, &admin_a);
        }
        let d = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d");

        // Admin A never returns and is removed by root. Admin B alone sees D's origin epoch 1 and removes D!
        lb.merge(la.ops());
        let root_ring = lb.view().unlock(&root.public(), &crate::members::root_seal(&root));
        lb.remove(&root, admin_a.device.id, &root_ring, NOW).unwrap();

        assert!(lb.view().withheld(&d.device.id, NOW), "other admin must withhold key from D");
        assert_eq!(lb.view().revocation_targets(admin_b.device.id), vec![d.device.id]);
        let rb = ring_of(&lb, &admin_b);
        lb.finish_revocations(&admin_b.key, &rb, NOW).unwrap();
        assert!(lb.view().removed.contains(&d.device.id));
        assert!(!ring_of(&lb, &d).contains_key(&lb.view().epoch().unwrap().1));
    }

    #[test]
    fn finding3_damaged_local_file_never_blocks_revoke_or_reset() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let alice = who("alice");
        let bob = who("bob");
        let carol = who("carol");
        let r = ring_of(&log, &admin);
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, carol.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        let d_alice = enroll_person(&dir.0, &mut log, &admin, &alice, "d_alice");
        let d_bob = enroll_person(&dir.0, &mut log, &admin, &bob, "d_bob");

        // Corrupt the local enrollment file!
        std::fs::write(dir.0.join(ENROLLMENTS_V2_FILE), b"corrupt").unwrap();
        assert!(load_grants(&dir.0).is_err());

        // Plain revoke never reads the local file and MUST succeed!
        assert_eq!(log::revoke(&mut log, &admin, alice.device.id), 1);
        assert!(log.view().removed.contains(&d_alice.device.id));
        assert!(log.view().enrollment(admin.device.id, alice.device.id).is_none());

        // --reset-devices MUST also succeed despite the damaged file, without widening Carol!
        let r = ring_of(&log, &admin);
        assert_eq!(human_set_enrollment(&dir.0, &mut log, &admin.key, &r, bob.device.id, Some(Role::Reader), true, true, NOW).unwrap(), 1);
        assert!(log.view().removed.contains(&d_bob.device.id));
        assert_eq!(log.view().enrollment(admin.device.id, bob.device.id).map(|(_, role)| role), Some(Role::Reader));
        assert!(!load_grants(&dir.0).unwrap().contains_key(&carol.device.id), "Carol must not be widened");
        assert!(!load_grants(&dir.0).unwrap().contains_key(&alice.device.id));
    }

    #[test]
    fn finding6_legacy_upgrade_drops_expired_grants_and_handles_pending_rotation() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let expired_user = who("expired");
        let active_user = who("active");

        // On old puddle: allow expired_user on epoch 1, rotate to epoch 2, allow active_user on epoch 2.
        // Old puddle left BOTH hashes in enrollments.bin even though expired_user ended at epoch 2.
        log.set_enrollment(&admin.key, expired_user.device.id, Some(Role::Editor), NOW).unwrap();
        let g_expired = log.view().enrollment(admin.device.id, expired_user.device.id).unwrap().0;
        let r = ring_of(&log, &admin);
        log.rotate(&admin.key, &r, NOW).unwrap();
        log.set_enrollment(&admin.key, active_user.device.id, Some(Role::Reader), NOW).unwrap();
        let g_active = log.view().enrollment(admin.device.id, active_user.device.id).unwrap().0;
        let legacy = BTreeMap::from([(expired_user.device.id, g_expired), (active_user.device.id, g_active)]);
        write_durable(&dir.0.join(ENROLLMENTS_LEGACY_FILE), &postcard::to_stdvec(&legacy).unwrap()).unwrap();

        // While a rotation is pending (needs_rotation() == true), migration must NOT run yet.
        let leaving = join(&mut log, &admin, Role::Reader, "leaving");
        let lr = ring_of(&log, &leaving);
        log.remove(&leaving.key, leaving.device.id, &lr, NOW).unwrap();
        assert!(log.view().needs_rotation());
        let r = ring_of(&log, &admin);
        assert!(!has_pending_renewal(&dir.0, &log, &log.view(), admin.device.id, &r).unwrap());
        assert!(!dir.0.join(ENROLLMENTS_V2_FILE).exists());

        // Set up a fresh settled pool on epoch 2 (no pending rotation):
        // migration drops expired_user, keeps active_user, removes enrollments.bin (downgrade fails closed!),
        // and on the NEXT key change active_user renews while expired_user stays gone.
        let dir2 = Dir::new();
        let (_, admin2, mut log2) = pool();
        log2.set_enrollment(&admin2.key, expired_user.device.id, Some(Role::Editor), NOW).unwrap();
        let g_exp2 = log2.view().enrollment(admin2.device.id, expired_user.device.id).unwrap().0;
        let r = ring_of(&log2, &admin2);
        log2.rotate(&admin2.key, &r, NOW).unwrap();
        log2.set_enrollment(&admin2.key, active_user.device.id, Some(Role::Reader), NOW).unwrap();
        let g_act2 = log2.view().enrollment(admin2.device.id, active_user.device.id).unwrap().0;
        let legacy2 = BTreeMap::from([(expired_user.device.id, g_exp2), (active_user.device.id, g_act2)]);
        write_durable(&dir2.0.join(ENROLLMENTS_LEGACY_FILE), &postcard::to_stdvec(&legacy2).unwrap()).unwrap();

        // First maintain migrates legacy -> v2 without resurrecting expired_user.
        maintain(&dir2.0, &mut log2, &admin2);
        assert!(dir2.0.join(ENROLLMENTS_V2_FILE).exists());
        assert!(!dir2.0.join(ENROLLMENTS_LEGACY_FILE).exists(), "downgrade sees no enrollments.bin and fails closed");
        let migrated = load_grants(&dir2.0).unwrap();
        assert!(!migrated.contains_key(&expired_user.device.id), "expired legacy grant must be dropped");
        assert_eq!(migrated.get(&active_user.device.id), Some(&g_act2));

        // Next key rotation renews active_user; expired_user stays gone.
        let r = ring_of(&log2, &admin2);
        log2.rotate(&admin2.key, &r, NOW).unwrap();
        assert!(maintain(&dir2.0, &mut log2, &admin2));
        assert!(log2.view().enrollment(admin2.device.id, expired_user.device.id).is_none());
        assert_eq!(log2.view().enrollment(admin2.device.id, active_user.device.id).map(|(_, r)| r), Some(Role::Reader));
    }

    #[test]
    fn competing_equal_number_epochs_with_issuer_renewal_in_both_winning_orders() {
        let mut saw_rev_wins = false;
        let mut saw_other_wins = false;
        for _ in 0..64 {
            if saw_rev_wins && saw_other_wins {
                break;
            }
            let dir_a = Dir::new();
            let (_, admin_a, mut log) = pool();
            let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
            let admin_c = join(&mut log, &admin_a, Role::Admin, "admin_c");
            let alice = who("alice");
            let ra = ring_of(&log, &admin_a);
            human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
            let base = log.ops();

            let mut lb = Log::new(log.view().pool);
            lb.merge(base.clone());
            log::revoke(&mut lb, &admin_b, alice.device.id);
            let rev_key = lb.view().epoch().unwrap().1;

            let mut lc = Log::new(log.view().pool);
            lc.merge(base);
            let rc = ring_of(&lc, &admin_c);
            let other_key = key_id(&lc.rotate(&admin_c.key, &rc, NOW).unwrap());

            let mut la = lc.clone();
            assert!(maintain(&dir_a.0, &mut la, &admin_a));
            let late = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "late");

            let mut merged = la.clone();
            merged.merge(lb.ops());
            let winner = merged.view().epoch().unwrap().1;
            if winner == rev_key { saw_rev_wins = true; } else if winner == other_key { saw_other_wins = true; }

            assert!(merged.view().enrollment(admin_a.device.id, alice.device.id).is_none());
            assert!(merged.view().withheld(&late.device.id, NOW));
            assert_eq!(merged.view().revocation_targets(admin_b.device.id), vec![late.device.id]);

            while maintain(&dir_a.0, &mut merged, &admin_a) {}
            assert!(merged.view().removed.contains(&late.device.id));
            assert!(merged.view().enrollment(admin_a.device.id, alice.device.id).is_none());
            assert!(!maintain(&dir_a.0, &mut merged, &admin_a));
        }
        assert!(saw_rev_wins && saw_other_wins);
    }

    #[test]
    fn human_reapproval_after_revocation_survives_later_renewals_and_key_changes() {
        let dir_a = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let u1 = join(&mut log, &admin_a, Role::Reader, "u1");
        let u2 = join(&mut log, &admin_a, Role::Reader, "u2");
        let alice = who("alice");

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        log::revoke(&mut log, &admin_b, alice.device.id);
        assert!(log.view().enrollment(admin_a.device.id, alice.device.id).is_none());

        // (a) Deliberate human re-approval under the revocation's own epoch (epoch 2).
        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));

        // Unrelated removals -> epochs 3, 4 -> auto-renews and admits devices!
        let ra = ring_of(&log, &admin_a);
        log.remove(&admin_a.key, u1.device.id, &ra, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        let fresh = enroll_person(&dir_a.0, &mut log, &admin_a, &alice, "fresh");
        assert!(!log.view().withheld(&fresh.device.id, NOW));

        let ra = ring_of(&log, &admin_a);
        log.remove(&admin_a.key, u2.device.id, &ra, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));

        // (b) Second revocation revokes Alice and removes `fresh`.
        assert_eq!(log::revoke(&mut log, &admin_b, alice.device.id), 1);
        assert!(log.view().removed.contains(&fresh.device.id));
        assert!(!maintain(&dir_a.0, &mut log, &admin_a));
        assert!(log.view().enrollment(admin_a.device.id, alice.device.id).is_none());

        // (c) Deliberate human approval on a later epoch + --reset-devices both survive future renewals.
        let ra = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ra, NOW).unwrap();
        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let ra = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ra, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Editor));

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Reader), true, true, NOW).unwrap();
        let ra = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ra, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));
    }

    #[test]
    fn damaged_or_unknown_local_record_fails_closed() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let alice = who("alice");
        let r = ring_of(&log, &admin);
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let r = ring_of(&log, &admin);
        log.rotate(&admin.key, &r, NOW).unwrap();
        let v2_path = dir.0.join(ENROLLMENTS_V2_FILE);
        let original = std::fs::read(&v2_path).unwrap();

        // Missing file -> empty, nothing renewed.
        std::fs::remove_file(&v2_path).unwrap();
        assert!(load_grants(&dir.0).unwrap().is_empty());
        let r = ring_of(&log, &admin);
        assert!(!renew_enrollments(&dir.0, &mut log, &admin.key, &r, NOW).unwrap());

        // Flipped bit -> Err.
        let mut flipped = original.clone();
        flipped[0] ^= 0xff;
        std::fs::write(&v2_path, &flipped).unwrap();
        assert!(load_grants(&dir.0).is_err());
        let r = ring_of(&log, &admin);
        assert!(renew_enrollments(&dir.0, &mut log, &admin.key, &r, NOW).is_err());

        // Truncated -> Err.
        std::fs::write(&v2_path, &original[..original.len() / 2]).unwrap();
        assert!(load_grants(&dir.0).is_err());

        // Unknown future format with valid checksum -> Err.
        let mut unknown = b"puddle-enrollments-v99\0".to_vec();
        unknown.extend_from_slice(blake3::hash(&unknown).as_bytes());
        std::fs::write(&v2_path, &unknown).unwrap();
        assert!(load_grants(&dir.0).is_err());

        // Trailing bytes -> Err.
        let mut trailing = original[..original.len() - 32].to_vec();
        trailing.push(0x42);
        trailing.extend_from_slice(blake3::hash(&trailing).as_bytes());
        std::fs::write(&v2_path, &trailing).unwrap();
        assert!(load_grants(&dir.0).is_err());

        // Damaged v2 alongside a valid legacy file must STILL fail closed.
        let legacy = BTreeMap::from([(alice.device.id, [1u8; 32])]);
        write_durable(&dir.0.join(ENROLLMENTS_LEGACY_FILE), &postcard::to_stdvec(&legacy).unwrap()).unwrap();
        assert!(load_grants(&dir.0).is_err());
    }

    #[test]
    fn crash_between_save_and_publish_and_disabled_person_stay_closed() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let alice = who("alice");
        let bob = who("bob");

        let r = ring_of(&log, &admin);
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, alice.device.id, None, false, false, NOW).unwrap();

        // Rotate and simulate crash right between saving v2 and writing members.bin!
        let r = ring_of(&log, &admin);
        log.rotate(&admin.key, &r, NOW).unwrap();
        let mut crashed = log.clone();
        let r = ring_of(&crashed, &admin);
        assert!(renew_enrollments(&dir.0, &mut crashed, &admin.key, &r, NOW).unwrap());

        // On restart with original `log`: neither Alice (disabled) nor Bob (grant hash mismatch) is renewed!
        let r = ring_of(&log, &admin);
        assert!(!renew_enrollments(&dir.0, &mut log, &admin.key, &r, NOW).unwrap());
        assert!(log.view().enrollment(admin.device.id, alice.device.id).is_none());
        assert!(log.view().enrollment(admin.device.id, bob.device.id).is_none());
    }

    #[test]
    fn two_issuers_renew_and_settle_without_endless_operations() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let u1 = join(&mut log, &admin_a, Role::Editor, "u1");
        let u2 = join(&mut log, &admin_a, Role::Editor, "u2");
        let alice = who("alice");

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let rb = ring_of(&log, &admin_b);
        human_set_enrollment(&dir_b.0, &mut log, &admin_b.key, &rb, alice.device.id, Some(Role::Reader), false, false, NOW).unwrap();

        let mut la = log.clone();
        let mut lb = log.clone();
        let ra = ring_of(&la, &admin_a);
        la.remove(&admin_a.key, u1.device.id, &ra, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);

        let rb = ring_of(&lb, &admin_b);
        lb.remove(&admin_b.key, u2.device.id, &rb, NOW).unwrap();
        maintain(&dir_b.0, &mut lb, &admin_b);

        la.merge(lb.ops());
        lb.merge(la.ops());
        let mut rounds = 0;
        loop {
            let ca = maintain(&dir_a.0, &mut la, &admin_a);
            lb.merge(la.ops());
            let cb = maintain(&dir_b.0, &mut lb, &admin_b);
            la.merge(lb.ops());
            if !ca && !cb {
                break;
            }
            rounds += 1;
            assert!(rounds < 10, "renewal must settle without looping");
        }
        assert_eq!(la.view().epoch(), lb.view().epoch());
        assert_eq!(la.view().epoch().unwrap().0, 3);
        assert_eq!(la.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Editor));
        assert_eq!(la.view().enrollment(admin_b.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));
    }

    #[test]
    fn shuffled_merge_orders_produce_identical_final_views() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let u1 = join(&mut log, &admin_a, Role::Reader, "u1");
        let alice = who("alice");
        let bob = who("bob");

        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        let rb = ring_of(&log, &admin_b);
        human_set_enrollment(&dir_b.0, &mut log, &admin_b.key, &rb, alice.device.id, Some(Role::Reader), false, false, NOW).unwrap();

        let mut la = log.clone();
        let mut lb = log.clone();
        let ra = ring_of(&la, &admin_a);
        la.remove(&admin_a.key, u1.device.id, &ra, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);
        let _late = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "late");
        log::revoke(&mut lb, &admin_b, alice.device.id);

        la.merge(lb.ops());
        while maintain(&dir_a.0, &mut la, &admin_a) {}
        lb.merge(la.ops());
        while maintain(&dir_b.0, &mut lb, &admin_b) {}
        la.merge(lb.ops());

        let ops = la.ops();
        let want = la.view();
        let mut seed = 42u64;
        for _ in 0..10 {
            let mut shuffled = ops.clone();
            for i in (1..shuffled.len()).rev() {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let j = ((seed >> 32) as usize) % (i + 1);
                shuffled.swap(i, j);
            }
            let mut replay = Log::new(la.view().pool);
            for chunk in shuffled.chunks(2) {
                replay.merge(chunk.to_vec());
            }
            let got = replay.view();
            assert_eq!(got.members.keys().collect::<Vec<_>>(), want.members.keys().collect::<Vec<_>>());
            assert_eq!(got.removed, want.removed);
            assert_eq!(got.epoch(), want.epoch());
            assert_eq!(got.enrolled, want.enrolled);
            assert_eq!(got.revocation_targets(admin_a.device.id), want.revocation_targets(admin_a.device.id));
            assert_eq!(got.enrollment(admin_a.device.id, bob.device.id), want.enrollment(admin_a.device.id, bob.device.id));
            assert_eq!(got.enrollment(admin_a.device.id, alice.device.id), want.enrollment(admin_a.device.id, alice.device.id));
        }
    }

    #[test]
    fn near_cap_log_blocks_renewal() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let bob = who("bob");
        let r = ring_of(&log, &admin);
        human_set_enrollment(&dir.0, &mut log, &admin.key, &r, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();

        let pool_id = log.view().pool;
        let fake_seed = [7u8; 32];
        let mut flood = Vec::new();
        for _ in 0..1850 {
            let s = who("stranger");
            let mut sl = Log::new(pool_id);
            flood.push(sl.join(&s.key, &fake_seed, s.device, NOW).unwrap());
        }
        assert!(log.merge(flood));

        let r = ring_of(&log, &admin);
        log.rotate(&admin.key, &r, NOW).unwrap();
        let r = ring_of(&log, &admin);
        assert!(!has_pending_renewal(&dir.0, &log, &log.view(), admin.device.id, &r).unwrap());
        assert!(!renew_enrollments(&dir.0, &mut log, &admin.key, &r, NOW).unwrap());
        assert!(log.view().enrollment(admin.device.id, bob.device.id).is_none());
    }
}
