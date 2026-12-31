// SPDX-License-Identifier: MPL-2.0
//! Local enrollment permission records, automatic renewal across key rotations,
//! and crash-safe withdrawal when a person is revoked.
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use iroh::{EndpointId, SecretKey};
use serde::{Deserialize, Serialize};

use crate::config::write_durable;
use crate::members::{KeyId, Log, Ring, Role, View};

pub(crate) const ENROLLMENTS_V2_FILE: &str = "enrollments-v2.bin";
pub(crate) const ENROLLMENTS_LEGACY_FILE: &str = "enrollments.bin";
const ENROLLMENTS_MAGIC: &[u8] = b"kfs-enrollments-v2\0";
const MAX_ENROLLMENTS_BYTES: u64 = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HumanApproval {
    pub epoch_number: u32,
    pub epoch_key: KeyId,
    /// Keyed-admin `RevokeEnrollment` op hashes for this user already present in
    /// the log when the human approved them. Never updated by automatic renewals.
    pub seen_revocations: BTreeSet<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EnabledGrant {
    /// Current head grant hash in this admin's chain.
    pub grant: [u8; 32],
    /// Epoch and known revocations when a human last approved this user.
    /// `None` for legacy entries read from `enrollments.bin`.
    pub approved: Option<HumanApproval>,
    /// Grant hashes produced by automatic renewals of this approval lineage, so
    /// devices admitted through them can be removed if a revocation arrives later.
    pub renewed_grants: BTreeSet<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum LocalGrant {
    Enabled(EnabledGrant),
    /// A revocation invalidated this permission; withdrawal and removal of
    /// renewed-grant devices are in progress.
    Withdrawing { renewed_grants: BTreeSet<[u8; 32]> },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalEnrollments {
    pub entries: BTreeMap<EndpointId, LocalGrant>,
}

impl EnabledGrant {
    pub(crate) fn is_revoked(&self, view: &View, user: EndpointId, admin: EndpointId) -> bool {
        match &self.approved {
            Some(app) => view.user_revocations(user).any(|r| {
                app.epoch_number < r.number
                    || (app.epoch_number == r.number && app.epoch_key != r.key)
                    || !app.seen_revocations.contains(&r.hash)
            }),
            None => {
                if !self.renewed_grants.is_empty() {
                    return view.user_revocations(user).next().is_some();
                }
                let Some((head_key, head_grant, _)) = view.head_enrollment(admin, user) else {
                    return false;
                };
                if head_grant != self.grant {
                    return false;
                }
                let head_num = view.epoch_number(&head_key);
                view.user_revocations(user).any(|r| {
                    head_num.is_none_or(|n| n < r.number || (n == r.number && head_key != r.key))
                })
            }
        }
    }

    pub(crate) fn can_renew(&self, view: &View, user: EndpointId, admin: EndpointId) -> bool {
        match &self.approved {
            Some(_) => !self.is_revoked(view, user, admin),
            None => view.user_revocations(user).next().is_none(),
        }
    }
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).context("cannot read local enrollment permissions")?;
    ensure!(!meta.file_type().is_symlink() && meta.is_file(), "cannot read local enrollment permissions");
    let file = std::fs::File::open(path).context("cannot read local enrollment permissions")?;
    let mut bytes = Vec::new();
    file.take(MAX_ENROLLMENTS_BYTES + 1).read_to_end(&mut bytes).context("cannot read local enrollment permissions")?;
    ensure!(bytes.len() as u64 <= MAX_ENROLLMENTS_BYTES, "local enrollment permissions file too large");
    Ok(bytes)
}

fn path_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).context("cannot read local enrollment permissions"),
    }
}

fn decode_v2(bytes: &[u8]) -> Result<LocalEnrollments> {
    ensure!(bytes.len() >= ENROLLMENTS_MAGIC.len() + 32, "damaged local enrollment permissions");
    let (body, digest) = bytes.split_at(bytes.len() - 32);
    ensure!(blake3::hash(body).as_bytes() == digest, "damaged local enrollment permissions");
    let payload = body.strip_prefix(ENROLLMENTS_MAGIC).context("unknown local enrollment permissions format")?;
    let (local, rest): (LocalEnrollments, _) =
        postcard::take_from_bytes(payload).context("damaged local enrollment permissions")?;
    ensure!(rest.is_empty(), "damaged local enrollment permissions");
    Ok(local)
}

pub(crate) fn load_enrollments(home: &Path) -> Result<LocalEnrollments> {
    let v2 = home.join(ENROLLMENTS_V2_FILE);
    if path_exists(&v2)? {
        return decode_v2(&read_bounded(&v2)?);
    }
    let legacy = home.join(ENROLLMENTS_LEGACY_FILE);
    if path_exists(&legacy)? {
        let bytes = read_bounded(&legacy)?;
        let (map, rest): (BTreeMap<EndpointId, [u8; 32]>, _) =
            postcard::take_from_bytes(&bytes).context("cannot read local enrollment permissions")?;
        ensure!(rest.is_empty(), "cannot read local enrollment permissions");
        let entries = map
            .into_iter()
            .map(|(user, grant)| {
                (
                    user,
                    LocalGrant::Enabled(EnabledGrant {
                        grant,
                        approved: None,
                        renewed_grants: BTreeSet::new(),
                    }),
                )
            })
            .collect();
        return Ok(LocalEnrollments { entries });
    }
    Ok(LocalEnrollments::default())
}

pub(crate) fn save_enrollments(home: &Path, local: &LocalEnrollments) -> Result<()> {
    let mut bytes = Vec::with_capacity(ENROLLMENTS_MAGIC.len() + 64);
    bytes.extend_from_slice(ENROLLMENTS_MAGIC);
    bytes.extend_from_slice(&postcard::to_stdvec(local)?);
    bytes.extend_from_slice(blake3::hash(&bytes).as_bytes());
    write_durable(&home.join(ENROLLMENTS_V2_FILE), &bytes)?;
    // Remove the legacy file once the v2 record is durable so downgrading to an
    // older kfs sees no enrollments.bin and fails closed.
    let legacy = home.join(ENROLLMENTS_LEGACY_FILE);
    match std::fs::remove_file(&legacy) {
        Ok(()) => std::fs::File::open(home)?.sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("removing legacy enrollments.bin"),
    }
    Ok(())
}

pub(crate) fn active_grants(home: &Path, view: &View, admin: EndpointId) -> Result<BTreeMap<EndpointId, [u8; 32]>> {
    let local = load_enrollments(home)?;
    Ok(local
        .entries
        .into_iter()
        .filter_map(|(user, state)| {
            let LocalGrant::Enabled(entry) = state else { return None };
            (!entry.is_revoked(view, user, admin)).then_some((user, entry.grant))
        })
        .collect())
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
    let mut local = load_enrollments(home)?;
    if role.is_some()
        && !reset
        && let Some(LocalGrant::Withdrawing { renewed_grants }) = local.entries.get(&user)
        && !view.devices_by_grants(me, user, renewed_grants).is_empty()
    {
        anyhow::bail!("wait for the previous revocation to finish");
    }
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
        let after = log.view();
        let (grant, _) = after.enrollment(me, user).context("permission not recorded")?;
        let (epoch_number, epoch_key) = after.epoch().context("missing pool key")?;
        let seen_revocations = after.user_revocations(user).map(|r| r.hash).collect();
        local.entries.insert(
            user,
            LocalGrant::Enabled(EnabledGrant {
                grant,
                approved: Some(HumanApproval { epoch_number, epoch_key, seen_revocations }),
                renewed_grants: BTreeSet::new(),
            }),
        );
    } else {
        let keep_withdrawing = matches!(
            local.entries.get(&user),
            Some(LocalGrant::Withdrawing { renewed_grants })
                if !log.view().devices_by_grants(me, user, renewed_grants).is_empty()
        );
        if !keep_withdrawing {
            local.entries.remove(&user);
        }
    }
    // Persist before publishing the signed operation, under the member writer lock.
    save_enrollments(home, &local)?;
    Ok(count)
}

pub(crate) fn human_revoke_enrollment(
    home: &Path,
    log: &mut Log,
    key: &SecretKey,
    ring: &Ring,
    user: EndpointId,
    now: u64,
) -> Result<usize> {
    let mut local = load_enrollments(home)?;
    let me = key.public();
    let before_view = log.view();
    let count = log.revoke_enrollment(key, user, ring, now)?;
    if log.view().head_enrollment(me, user).is_some() {
        log.set_enrollment(key, user, None, now)?;
    }
    let changed = match local.entries.get_mut(&user) {
        Some(LocalGrant::Enabled(entry))
            if !before_view.devices_by_grants(me, user, &entry.renewed_grants).is_empty() =>
        {
            // Keep renewed_grants on disk as Withdrawing until members.bin is durable,
            // so a crash before publishing members.bin still finishes removing them.
            let renewed_grants = std::mem::take(&mut entry.renewed_grants);
            local.entries.insert(user, LocalGrant::Withdrawing { renewed_grants });
            true
        }
        Some(LocalGrant::Withdrawing { renewed_grants })
            if !before_view.devices_by_grants(me, user, renewed_grants).is_empty() =>
        {
            false
        }
        Some(_) => {
            local.entries.remove(&user);
            true
        }
        None => false,
    };
    if changed {
        save_enrollments(home, &local)?;
    }
    Ok(count)
}

pub(crate) fn has_pending_withdrawal(home: &Path, view: &View, admin: EndpointId, ring: &Ring) -> Result<bool> {
    let local = load_enrollments(home)?;
    let have_key = view.may_rotate(&admin) && view.epoch().is_some_and(|(_, k)| ring.contains_key(&k));
    Ok(local.entries.iter().any(|(&user, state)| match state {
        LocalGrant::Enabled(entry) => entry.is_revoked(view, user, admin),
        LocalGrant::Withdrawing { renewed_grants } => {
            let has_targets = !view.devices_by_grants(admin, user, renewed_grants).is_empty();
            let has_head = view.head_enrollment(admin, user).is_some();
            if has_targets {
                have_key
            } else if has_head {
                view.may_rotate(&admin)
            } else {
                true
            }
        }
    }))
}

pub(crate) fn has_pending_renewal(home: &Path, log: &Log, admin: EndpointId, ring: &Ring) -> Result<bool> {
    if log.near_cap() {
        return Ok(false);
    }
    let view = log.view();
    let Some((_, current_key)) = view.epoch() else { return Ok(false) };
    if !view.may_rotate(&admin)
        || !ring.contains_key(&current_key)
        || view.needs_rotation()
        || !view.revocation_targets(admin).is_empty()
    {
        return Ok(false);
    }
    let local = load_enrollments(home)?;
    if local.entries.iter().any(|(&user, state)| match state {
        LocalGrant::Withdrawing { .. } => true,
        LocalGrant::Enabled(entry) => entry.is_revoked(&view, user, admin),
    }) {
        return Ok(false);
    }
    Ok(local.entries.iter().any(|(&user, state)| {
        let LocalGrant::Enabled(entry) = state else { return false };
        let Some((head_epoch, head_grant, _)) = view.head_enrollment(admin, user) else { return false };
        head_grant == entry.grant && head_epoch != current_key && entry.can_renew(&view, user, admin)
    }))
}

/// Phase 1: transition revoked local entries to `Withdrawing` durably on disk before
/// mutating `members.bin`.
pub(crate) fn stage_withdrawals(home: &Path, view: &View, admin: EndpointId) -> Result<bool> {
    let mut local = load_enrollments(home)?;
    let mut changed = false;
    for (&user, state) in &mut local.entries {
        if let LocalGrant::Enabled(entry) = state
            && entry.is_revoked(view, user, admin)
        {
            *state = LocalGrant::Withdrawing { renewed_grants: std::mem::take(&mut entry.renewed_grants) };
            changed = true;
        }
    }
    if changed {
        save_enrollments(home, &local)?;
    }
    Ok(changed)
}

/// Phase 2: apply removals for devices admitted through renewed grants and write
/// `Enrollment { role: None }` for staged withdrawals. Returns true if `log` changed.
pub(crate) fn apply_withdrawals(
    home: &Path,
    log: &mut Log,
    key: &SecretKey,
    ring: &Ring,
    now: u64,
) -> Result<bool> {
    let local = load_enrollments(home)?;
    let me = key.public();
    let view = log.view();
    let mut targets = BTreeSet::new();
    let mut to_disable = Vec::new();
    for (&user, state) in &local.entries {
        let LocalGrant::Withdrawing { renewed_grants } = state else { continue };
        targets.extend(view.devices_by_grants(me, user, renewed_grants));
        if view.head_enrollment(me, user).is_some() {
            to_disable.push(user);
        }
    }
    if targets.is_empty() && to_disable.is_empty() {
        return Ok(false);
    }
    let before = log.ops().len();
    if !targets.is_empty() {
        if !view.may_rotate(&me) || !view.epoch().is_some_and(|(_, k)| ring.contains_key(&k)) {
            return Ok(false);
        }
        let list: Vec<_> = targets.into_iter().collect();
        log.remove_batch(key, &list, ring, now)?;
    }
    for user in to_disable {
        let v = log.view();
        if v.may_rotate(&me) && v.head_enrollment(me, user).is_some() {
            log.set_enrollment(key, user, None, now)?;
        }
    }
    Ok(log.ops().len() != before)
}

/// Phase 3: drop completed `Withdrawing` entries once `members.bin` is durable.
pub(crate) fn finish_staged_withdrawals(home: &Path, view: &View, admin: EndpointId) -> Result<bool> {
    let mut local = load_enrollments(home)?;
    let before = local.entries.len();
    local.entries.retain(|&user, state| match state {
        LocalGrant::Enabled(_) => true,
        LocalGrant::Withdrawing { renewed_grants } => {
            !view.devices_by_grants(admin, user, renewed_grants).is_empty()
                || view.head_enrollment(admin, user).is_some()
        }
    });
    if local.entries.len() != before {
        save_enrollments(home, &local)?;
        return Ok(true);
    }
    Ok(false)
}

/// Renew all eligible enabled permissions on `log` under the current pool key and
/// durably save the updated local record before `members.bin` is published.
pub(crate) fn renew_enrollments(
    home: &Path,
    log: &mut Log,
    key: &SecretKey,
    ring: &Ring,
    now: u64,
) -> Result<bool> {
    if log.near_cap() {
        return Ok(false);
    }
    let me = key.public();
    let view = log.view();
    let Some((_, current_key)) = view.epoch() else { return Ok(false) };
    if !view.may_rotate(&me)
        || !ring.contains_key(&current_key)
        || view.needs_rotation()
        || !view.revocation_targets(me).is_empty()
    {
        return Ok(false);
    }
    let mut local = load_enrollments(home)?;
    if local.entries.iter().any(|(&user, state)| match state {
        LocalGrant::Withdrawing { .. } => true,
        LocalGrant::Enabled(entry) => entry.is_revoked(&view, user, me),
    }) {
        return Ok(false);
    }
    let mut candidates = Vec::new();
    for (&user, state) in &local.entries {
        let LocalGrant::Enabled(entry) = state else { continue };
        let Some((head_epoch, head_grant, role)) = view.head_enrollment(me, user) else { continue };
        if head_grant != entry.grant || head_epoch == current_key {
            continue;
        }
        if !entry.can_renew(&view, user, me) {
            continue;
        }
        candidates.push((user, role));
    }
    if candidates.is_empty() {
        return Ok(false);
    }
    let mut renewed_any = false;
    for (user, role) in candidates {
        if log.near_cap() {
            break;
        }
        log.set_enrollment(key, user, Some(role), now)?;
        let after = log.view();
        let (new_grant, _) = after.enrollment(me, user).context("renewed permission not recorded")?;
        let LocalGrant::Enabled(entry) = local.entries.get_mut(&user).expect("checked above") else {
            unreachable!()
        };
        entry.grant = new_grant;
        entry.renewed_grants.insert(new_grant);
        entry.renewed_grants.retain(|g| *g == new_grant || after.enrolled_grants.values().any(|eg| eg == g));
        renewed_any = true;
    }
    if renewed_any {
        // Durably save before the caller publishes members.bin.
        save_enrollments(home, &local)?;
    }
    Ok(renewed_any)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::write_durable;
    use crate::crypto::SealKey;
    use crate::members::{Device, enrollment_message, key_id};

    const NOW: u64 = 1_000_000_000;
    const DAY_MS: u64 = 24 * 60 * 60 * 1000;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("kfs-enroll-test-{:016x}", rand::random::<u64>()));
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
        let active = active_grants(home, &view, issuer).unwrap();
        assert_eq!(active.get(&user.device.id), Some(&grant), "local guard must match");
        let msg = enrollment_message(view.pool, issuer, &d.device, Some(grant)).unwrap();
        let proof = user.key.sign(&msg).to_bytes().to_vec();
        log.add_enrolled(&admin.key, d.device.clone(), role, user.device.id, grant, proof, NOW).unwrap();
        let ring = ring_of(log, admin);
        log.grant(&admin.key, d.device.id, &ring, NOW).unwrap();
        d
    }

    /// Runs one full maintenance pass (finish_revocations, withdrawals, rotate, renew) on `admin`.
    fn maintain(home: &Path, log: &mut Log, admin: &Who) -> bool {
        let mut changed = false;
        let ring = ring_of(log, admin);
        if !log.view().revocation_targets(admin.device.id).is_empty() {
            log.finish_revocations(&admin.key, &ring, NOW).unwrap();
            changed = true;
        }
        let view = log.view();
        if stage_withdrawals(home, &view, admin.device.id).unwrap() {
            changed = true;
        }
        let ring = ring_of(log, admin);
        if apply_withdrawals(home, log, &admin.key, &ring, NOW).unwrap() {
            changed = true;
        }
        let view = log.view();
        if finish_staged_withdrawals(home, &view, admin.device.id).unwrap() {
            changed = true;
        }
        let ring = ring_of(log, admin);
        if log.view().needs_rotation() && log.view().may_rotate(&admin.device.id) {
            log.rotate(&admin.key, &ring, NOW).unwrap();
            changed = true;
        }
        let ring = ring_of(log, admin);
        if renew_enrollments(home, log, &admin.key, &ring, NOW).unwrap() {
            changed = true;
        }
        changed
    }

    #[test]
    fn revocation_before_renewal_prevents_renewal() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");
        let bob = who("bob");

        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();

        // Admin B revokes Alice (rotates to epoch 2 + RevokeEnrollment(alice)).
        let ring_b = ring_of(&log, &admin_b);
        assert_eq!(human_revoke_enrollment(&dir_b.0, &mut log, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap(), 0);

        // Admin A runs maintenance: must NOT renew Alice, must withdraw Alice and drop local record,
        // while Bob (unrevoked) IS renewed under epoch 2!
        maintain(&dir_a.0, &mut log, &admin_a);

        let view = log.view();
        assert!(view.enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!active_grants(&dir_a.0, &view, admin_a.device.id).unwrap().contains_key(&alice.device.id));
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));

        assert_eq!(view.enrollment(admin_a.device.id, bob.device.id).map(|(_, r)| r), Some(Role::Reader));
        assert!(active_grants(&dir_a.0, &view, admin_a.device.id).unwrap().contains_key(&bob.device.id));
    }

    #[test]
    fn revocation_after_renewal_withdraws_and_removes_renewed_devices() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let x = join(&mut log, &admin_a, Role::Editor, "x");
        let y = join(&mut log, &admin_a, Role::Editor, "y");
        let alice = who("alice");
        let bob = who("bob");

        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        let base = log.ops();

        // Partition!
        // Side B: revokes Alice -> epoch 2 (k2_B) + RevokeEnrollment(alice).
        let mut lb = Log::new(log.view().pool);
        lb.merge(base.clone());
        let ring_b = ring_of(&lb, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut lb, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap();

        // Side A: removes X -> epoch 2 (k2_A), auto-renews Alice & Bob, admits d2 under renewed grant g2.
        let mut la = Log::new(log.view().pool);
        la.merge(base);
        let ring_a = ring_of(&la, &admin_a);
        la.remove(&admin_a.key, x.device.id, &ring_a, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);
        let d2 = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d2");

        // Side A removes Y -> epoch 3 (k3_A), auto-renews Alice & Bob again, admits d3 under renewed grant g3!
        let ring_a = ring_of(&la, &admin_a);
        la.remove(&admin_a.key, y.device.id, &ring_a, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);
        let d3 = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d3");
        assert_eq!(la.view().epoch().unwrap().0, 3);

        // Partition heals: Admin A merges Side B's revocation (epoch 2 < epoch 3!).
        la.merge(lb.ops());

        // Immediately upon merge (even before maintain runs!), active_grants must reject Alice.
        assert!(!active_grants(&dir_a.0, &la.view(), admin_a.device.id).unwrap().contains_key(&alice.device.id));

        // Admin A runs maintenance: must withdraw Alice, drop local record, AND remove BOTH d2 and d3,
        // changing the pool key so neither d2 nor d3 can unlock the final key!
        while maintain(&dir_a.0, &mut la, &admin_a) {}

        let view = la.view();
        assert!(view.removed.contains(&d2.device.id), "d2 must be removed");
        assert!(view.removed.contains(&d3.device.id), "d3 from longer competing branch must be removed by issuer");
        let (_, final_key) = view.epoch().unwrap();
        assert!(!ring_of(&la, &d2).contains_key(&final_key));
        assert!(!ring_of(&la, &d3).contains_key(&final_key));
        assert!(view.enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
        // Unrelated Bob is still active and renewed under the final key!
        assert_eq!(view.enrollment(admin_a.device.id, bob.device.id).map(|(_, r)| r), Some(Role::Reader));
        assert!(active_grants(&dir_a.0, &view, admin_a.device.id).unwrap().contains_key(&bob.device.id));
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
            let dir_b = Dir::new();
            let (_, admin_a, mut log) = pool();
            let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
            let admin_c = join(&mut log, &admin_a, Role::Admin, "admin_c");
            let alice = who("alice");
            let ring_a = ring_of(&log, &admin_a);
            human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
            let base = log.ops();

            let mut lb = Log::new(log.view().pool);
            lb.merge(base.clone());
            let ring_b = ring_of(&lb, &admin_b);
            human_revoke_enrollment(&dir_b.0, &mut lb, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap();
            let rev_key = lb.view().epoch().unwrap().1;

            let mut lc = Log::new(log.view().pool);
            lc.merge(base);
            let ring_c = ring_of(&lc, &admin_c);
            let other_key = key_id(&lc.rotate(&admin_c.key, &ring_c, NOW).unwrap());

            let mut la = lc.clone();
            maintain(&dir_a.0, &mut la, &admin_a);
            let late = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "late");

            let mut merged = la.clone();
            merged.merge(lb.ops());
            let winner = merged.view().epoch().unwrap().1;
            if winner == rev_key { saw_rev_wins = true; } else if winner == other_key { saw_other_wins = true; }

            // Even if Admin A never comes back, Admin B sees `late` in revocation_targets and removes it.
            let mut b_only = lb.clone();
            b_only.merge(la.ops());
            assert!(b_only.view().withheld(&late.device.id, NOW));
            assert_eq!(b_only.view().revocation_targets(admin_b.device.id), vec![late.device.id]);

            // When Admin A reconciles, Alice is withdrawn, local record dropped, late removed, and never renewed again.
            while maintain(&dir_a.0, &mut merged, &admin_a) {}
            assert!(merged.view().removed.contains(&late.device.id));
            assert!(merged.view().enrollment(admin_a.device.id, alice.device.id).is_none());
            assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
            assert!(!maintain(&dir_a.0, &mut merged, &admin_a));
        }
        assert!(saw_rev_wins && saw_other_wins);
    }

    #[test]
    fn offline_issuer_returning_after_revocation_never_renews_and_cleans_up() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let unrelated = join(&mut log, &admin_a, Role::Reader, "unrelated");
        let alice = who("alice");

        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let mut offline_a = log.clone();

        // While Admin A is offline, unrelated device is removed (epoch 2), then Admin B revokes Alice (epoch 3).
        let ring_b = ring_of(&log, &admin_b);
        log.remove(&admin_b.key, unrelated.device.id, &ring_b, NOW).unwrap();
        assert_eq!(log.view().epoch().unwrap().0, 2);
        let ring_b = ring_of(&log, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut log, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap();
        assert_eq!(log.view().epoch().unwrap().0, 3);

        // Admin A comes back online and syncs.
        offline_a.merge(log.ops());
        maintain(&dir_a.0, &mut offline_a, &admin_a);

        assert!(offline_a.view().enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
        // Further unrelated rotation still never renews Alice.
        let ring_a = ring_of(&offline_a, &admin_a);
        offline_a.rotate(&admin_a.key, &ring_a, NOW).unwrap();
        assert!(!maintain(&dir_a.0, &mut offline_a, &admin_a));
        assert!(offline_a.view().enrollment(admin_a.device.id, alice.device.id).is_none());
    }

    #[test]
    fn human_reapproval_after_revocation_keeps_working_across_rotations() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let u1 = join(&mut log, &admin_a, Role::Reader, "u1");
        let u2 = join(&mut log, &admin_a, Role::Reader, "u2");
        let alice = who("alice");

        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let ring_b = ring_of(&log, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut log, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap();
        maintain(&dir_a.0, &mut log, &admin_a);
        assert!(log.view().enrollment(admin_a.device.id, alice.device.id).is_none());

        // (a) Deliberate human re-approval under the revocation's own epoch (epoch 2).
        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));

        // Unrelated rotation to epoch 3 -> must auto-renew and NOT re-trigger the old revocation!
        let ring_a = ring_of(&log, &admin_a);
        log.remove(&admin_a.key, u1.device.id, &ring_a, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().epoch().unwrap().0, 3);
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));
        let fresh = enroll_person(&dir_a.0, &mut log, &admin_a, &alice, "fresh");
        assert!(log.view().members.contains_key(&fresh.device.id));

        // Unrelated rotation to epoch 4 -> still auto-renews!
        let ring_a = ring_of(&log, &admin_a);
        log.remove(&admin_a.key, u2.device.id, &ring_a, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().epoch().unwrap().0, 4);
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));

        // (b) A second revocation DOES revoke Alice again.
        let ring_b = ring_of(&log, &admin_b);
        assert_eq!(human_revoke_enrollment(&dir_b.0, &mut log, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap(), 1);
        maintain(&dir_a.0, &mut log, &admin_a);
        assert!(log.view().enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));

        // (c) Deliberate human re-approval under a later epoch on the same branch (after another rotation).
        let ring_a = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ring_a, NOW).unwrap();
        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let ring_a = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ring_a, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Editor));

        // (d) --reset-devices records its own revocation in seen_revocations so future unrelated rotations keep renewing.
        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Reader), true, true, NOW).unwrap();
        let ring_a = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ring_a, NOW).unwrap();
        assert!(maintain(&dir_a.0, &mut log, &admin_a));
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Reader));

        // (e) A competing-branch human approval made WITHOUT seeing a revocation on another branch is invalidated when that revocation arrives.
        let base = log.ops();
        let mut lb = Log::new(log.view().pool);
        lb.merge(base.clone());
        let ring_b = ring_of(&lb, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut lb, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap();

        let mut la = Log::new(log.view().pool);
        la.merge(base);
        let ra = ring_of(&la, &admin_a);
        la.rotate(&admin_a.key, &ra, NOW).unwrap();
        let ra = ring_of(&la, &admin_a);
        la.rotate(&admin_a.key, &ra, NOW).unwrap();
        let ra = ring_of(&la, &admin_a);
        human_set_enrollment(&dir_a.0, &mut la, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), true, false, NOW).unwrap();

        la.merge(lb.ops());
        assert!(!active_grants(&dir_a.0, &la.view(), admin_a.device.id).unwrap().contains_key(&alice.device.id));
        while maintain(&dir_a.0, &mut la, &admin_a) {}
        assert!(la.view().enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
    }

    #[test]
    fn damaged_or_unknown_local_record_fails_closed() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let alice = who("alice");
        let ring = ring_of(&log, &admin);
        human_set_enrollment(&dir.0, &mut log, &admin.key, &ring, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let ring = ring_of(&log, &admin);
        log.rotate(&admin.key, &ring, NOW).unwrap();
        let v2_path = dir.0.join(ENROLLMENTS_V2_FILE);
        let original = std::fs::read(&v2_path).unwrap();

        // Missing file -> fails closed, nothing renewed.
        std::fs::remove_file(&v2_path).unwrap();
        assert!(active_grants(&dir.0, &log.view(), admin.device.id).unwrap().is_empty());
        let r = ring_of(&log, &admin);
        assert!(!renew_enrollments(&dir.0, &mut log, &admin.key, &r, NOW).unwrap());
        assert!(log.view().enrollment(admin.device.id, alice.device.id).is_none());

        // Flipped bit (bad checksum) -> Err, fails closed.
        let mut flipped = original.clone();
        flipped[0] ^= 0xff;
        std::fs::write(&v2_path, &flipped).unwrap();
        assert!(load_enrollments(&dir.0).is_err());
        assert!(active_grants(&dir.0, &log.view(), admin.device.id).is_err());
        let r = ring_of(&log, &admin);
        assert!(renew_enrollments(&dir.0, &mut log, &admin.key, &r, NOW).is_err());

        // Truncated -> Err.
        std::fs::write(&v2_path, &original[..original.len() / 2]).unwrap();
        assert!(load_enrollments(&dir.0).is_err());

        // Unknown future format with valid checksum -> Err.
        let mut unknown = b"kfs-enrollments-v99\0".to_vec();
        unknown.extend_from_slice(blake3::hash(&unknown).as_bytes());
        std::fs::write(&v2_path, &unknown).unwrap();
        assert!(load_enrollments(&dir.0).is_err());

        // Trailing bytes -> Err.
        let mut trailing = original[..original.len() - 32].to_vec();
        trailing.push(0x42);
        trailing.extend_from_slice(blake3::hash(&trailing).as_bytes());
        std::fs::write(&v2_path, &trailing).unwrap();
        assert!(load_enrollments(&dir.0).is_err());

        // Damaged v2 alongside a valid legacy file must STILL fail closed (never fall back to legacy).
        let legacy = BTreeMap::from([(alice.device.id, [1u8; 32])]);
        write_durable(&dir.0.join(ENROLLMENTS_LEGACY_FILE), &postcard::to_stdvec(&legacy).unwrap()).unwrap();
        assert!(load_enrollments(&dir.0).is_err());
    }

    #[test]
    fn crash_between_save_and_publish_fails_closed_and_finishes_withdrawal() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");
        let bob = who("bob");

        // (a) Crash between saving local record and publishing members.bin during renewal:
        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        let ring_a = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ring_a, NOW).unwrap();
        let mut crashed_log = log.clone();
        let ring_a = ring_of(&crashed_log, &admin_a);
        assert!(renew_enrollments(&dir_a.0, &mut crashed_log, &admin_a.key, &ring_a, NOW).unwrap());
        // Discard `crashed_log` (simulating crash before members.bin was written!).
        // On restart with original `log`: local grant hash does not match head -> fails closed!
        let r = ring_of(&log, &admin_a);
        assert!(!renew_enrollments(&dir_a.0, &mut log, &admin_a.key, &r, NOW).unwrap());
        assert!(log.view().enrollment(admin_a.device.id, bob.device.id).is_none());

        // (b) Crash between Phase 1 (staging Withdrawing) and Phase 2 (publishing removals to members.bin):
        let ring_a = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ring_a, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        let base = log.ops();

        let mut lb = Log::new(log.view().pool);
        lb.merge(base.clone());
        let ring_b = ring_of(&lb, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut lb, &admin_b.key, &ring_b, alice.device.id, NOW).unwrap();

        let mut la = Log::new(log.view().pool);
        la.merge(base);
        // Two rotations on A so d3 is on epoch 4 > rev epoch 3 (not covered by pending_removals).
        let r = ring_of(&la, &admin_a);
        la.rotate(&admin_a.key, &r, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);
        let r = ring_of(&la, &admin_a);
        la.rotate(&admin_a.key, &r, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);
        let d3 = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d3");

        la.merge(lb.ops());
        // Phase 1 runs, then we "crash" before Phase 2!
        assert!(stage_withdrawals(&dir_a.0, &la.view(), admin_a.device.id).unwrap());
        assert!(!active_grants(&dir_a.0, &la.view(), admin_a.device.id).unwrap().contains_key(&alice.device.id));
        let r = ring_of(&la, &admin_a);
        assert!(!renew_enrollments(&dir_a.0, &mut la, &admin_a.key, &r, NOW).unwrap());

        // On restart, Phase 2 runs and publishes removals + Enrollment(None), then we "crash" before Phase 3!
        let r = ring_of(&la, &admin_a);
        assert!(apply_withdrawals(&dir_a.0, &mut la, &admin_a.key, &r, NOW).unwrap());
        assert!(la.view().removed.contains(&d3.device.id));
        assert!(la.view().enrollment(admin_a.device.id, alice.device.id).is_none());

        // On restart after Phase 2, Phase 2 writes 0 new ops and Phase 3 cleans up Withdrawing!
        let ops_before = la.ops().len();
        let r = ring_of(&la, &admin_a);
        assert!(!apply_withdrawals(&dir_a.0, &mut la, &admin_a.key, &r, NOW).unwrap());
        assert_eq!(la.ops().len(), ops_before);
        assert!(finish_staged_withdrawals(&dir_a.0, &la.view(), admin_a.device.id).unwrap());
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
    }

    #[test]
    fn disabled_person_stays_disabled_across_rotations() {
        let dir = Dir::new();
        let (_, admin, mut log) = pool();
        let alice = who("alice");
        let bob = who("bob");
        let ring = ring_of(&log, &admin);
        human_set_enrollment(&dir.0, &mut log, &admin.key, &ring, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir.0, &mut log, &admin.key, &ring, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();
        human_set_enrollment(&dir.0, &mut log, &admin.key, &ring, alice.device.id, None, false, false, NOW).unwrap();

        for _ in 0..2 {
            let ring = ring_of(&log, &admin);
            log.rotate(&admin.key, &ring, NOW).unwrap();
            maintain(&dir.0, &mut log, &admin);
            assert!(log.view().enrollment(admin.device.id, alice.device.id).is_none());
            assert_eq!(log.view().enrollment(admin.device.id, bob.device.id).map(|(_, r)| r), Some(Role::Reader));
        }

        // Crash between disable local save and members.bin write: Bob stays disabled even though log has old head.
        let mut crashed = log.clone();
        let ring = ring_of(&crashed, &admin);
        human_set_enrollment(&dir.0, &mut crashed, &admin.key, &ring, bob.device.id, None, false, false, NOW).unwrap();
        // Discard `crashed`; `log` still has Bob's old head!
        let ring = ring_of(&log, &admin);
        log.rotate(&admin.key, &ring, NOW).unwrap();
        assert!(!maintain(&dir.0, &mut log, &admin));
        assert!(log.view().enrollment(admin.device.id, bob.device.id).is_none());
    }

    #[test]
    fn two_issuers_renew_and_settle_without_loops() {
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

        // Both operate apart, removing different unrelated devices and renewing.
        let mut la = log.clone();
        let mut lb = log.clone();
        let ra = ring_of(&la, &admin_a);
        la.remove(&admin_a.key, u1.device.id, &ra, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);

        let rb = ring_of(&lb, &admin_b);
        lb.remove(&admin_b.key, u2.device.id, &rb, NOW).unwrap();
        maintain(&dir_b.0, &mut lb, &admin_b);

        // Merge and run maintenance until both settle.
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
        let _d_late = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "late");

        let rb = ring_of(&lb, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut lb, &admin_b.key, &rb, alice.device.id, NOW).unwrap();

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
    fn near_cap_log_blocks_renewal_but_still_withdraws() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");
        let bob = who("bob");
        let ra = ring_of(&log, &admin_a);
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, alice.device.id, Some(Role::Editor), false, false, NOW).unwrap();
        human_set_enrollment(&dir_a.0, &mut log, &admin_a.key, &ra, bob.device.id, Some(Role::Reader), false, false, NOW).unwrap();

        // Rotate once and renew Alice before filling log, admitting d_alice.
        let ra = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ra, NOW).unwrap();
        maintain(&dir_a.0, &mut log, &admin_a);
        let d_alice = enroll_person(&dir_a.0, &mut log, &admin_a, &alice, "d_alice");

        // Flood log to near MAX_OPS (2_000 in tests) with stranger join ops.
        let pool_id = log.view().pool;
        let fake_seed = [7u8; 32];
        let mut flood = Vec::new();
        for _ in 0..1850 {
            let s = who("stranger");
            let mut sl = Log::new(pool_id);
            flood.push(sl.join(&s.key, &fake_seed, s.device, NOW).unwrap());
        }
        assert!(log.merge(flood));

        // Unrelated rotation while near cap: Bob must NOT be renewed!
        let ra = ring_of(&log, &admin_a);
        log.rotate(&admin_a.key, &ra, NOW).unwrap();
        let ra = ring_of(&log, &admin_a);
        assert!(!renew_enrollments(&dir_a.0, &mut log, &admin_a.key, &ra, NOW).unwrap());
        assert!(log.view().enrollment(admin_a.device.id, bob.device.id).is_none());

        // Revocation arrives for Alice while near cap: withdrawal & cleanup MUST still happen!
        let rb = ring_of(&log, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut log, &admin_b.key, &rb, alice.device.id, NOW).unwrap();
        assert!(log.view().removed.contains(&d_alice.device.id));
        maintain(&dir_a.0, &mut log, &admin_a);
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
    }

    #[test]
    fn legacy_enrollments_bin_upgrade_and_downgrade_fail_closed() {
        let dir_a = Dir::new();
        let dir_b = Dir::new();
        let (_, admin_a, mut log) = pool();
        let admin_b = join(&mut log, &admin_a, Role::Admin, "admin_b");
        let alice = who("alice");
        let bob = who("bob");

        // Write legacy enrollments.bin directly (as older kfs does).
        log.set_enrollment(&admin_a.key, alice.device.id, Some(Role::Editor), NOW).unwrap();
        log.set_enrollment(&admin_a.key, bob.device.id, Some(Role::Reader), NOW).unwrap();
        let g_alice = log.view().enrollment(admin_a.device.id, alice.device.id).unwrap().0;
        let g_bob = log.view().enrollment(admin_a.device.id, bob.device.id).unwrap().0;
        let legacy = BTreeMap::from([(alice.device.id, g_alice), (bob.device.id, g_bob)]);
        write_durable(&dir_a.0.join(ENROLLMENTS_LEGACY_FILE), &postcard::to_stdvec(&legacy).unwrap()).unwrap();

        // Bob is revoked before upgrade/rotation; Alice has NO revocation in the log.
        let rb = ring_of(&log, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut log, &admin_b.key, &rb, bob.device.id, NOW).unwrap();

        // Upgrade runs maintain:
        // - Bob (has RevokeEnrollment in log) is NEVER renewed and dropped.
        // - Alice (no RevokeEnrollment in log) IS renewed!
        maintain(&dir_a.0, &mut log, &admin_a);
        assert!(log.view().enrollment(admin_a.device.id, bob.device.id).is_none());
        assert_eq!(log.view().enrollment(admin_a.device.id, alice.device.id).map(|(_, r)| r), Some(Role::Editor));
        assert!(dir_a.0.join(ENROLLMENTS_V2_FILE).exists());
        // Legacy file is removed so a downgrade to older kfs sees no enrollments.bin and fails closed!
        assert!(!dir_a.0.join(ENROLLMENTS_LEGACY_FILE).exists());

        // Enroll a device for Alice under the renewed grant, then revoke Alice on a competing branch.
        let base = log.ops();
        let mut la = log.clone();
        let mut lb = log.clone();
        let r = ring_of(&la, &admin_a);
        la.rotate(&admin_a.key, &r, NOW).unwrap();
        maintain(&dir_a.0, &mut la, &admin_a);
        let d_alice = enroll_person(&dir_a.0, &mut la, &admin_a, &alice, "d_alice");

        let rb = ring_of(&lb, &admin_b);
        human_revoke_enrollment(&dir_b.0, &mut lb, &admin_b.key, &rb, alice.device.id, NOW).unwrap();
        let _ = base;

        la.merge(lb.ops());
        while maintain(&dir_a.0, &mut la, &admin_a) {}
        assert!(la.view().removed.contains(&d_alice.device.id));
        assert!(la.view().enrollment(admin_a.device.id, alice.device.id).is_none());
        assert!(!load_enrollments(&dir_a.0).unwrap().entries.contains_key(&alice.device.id));
    }
}
