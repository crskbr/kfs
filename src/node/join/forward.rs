// SPDX-License-Identifier: MPL-2.0
//! Storage can carry a request but cannot speak for the device or the person.
use super::*;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Parcel {
    admin: EndpointId,
    storage: EndpointId,
    user: EndpointId,
    device: Device,
    epoch: KeyId,
    created: u64,
    proof: Vec<u8>,
    signature: Vec<u8>,
}

impl Parcel {
    fn message(&self, pool: EndpointId) -> Result<Vec<u8>> {
        Ok(postcard::to_stdvec(&("puddle-forward-v1", pool, self.admin, self.storage, self.user,
            &self.device, self.epoch, self.created, &self.proof))?)
    }

    fn verify(&self, pool: EndpointId) -> Result<()> {
        crate::members::check_approval(pool, self.admin, self.user, &self.device, false, &self.proof)?;
        let bytes: [u8; 64] = self.signature.as_slice().try_into().ok().context("bad device signature")?;
        self.device.id.verify(&self.message(pool)?, &Signature::from_bytes(&bytes))
            .map_err(|_| anyhow::anyhow!("bad device signature"))
    }

    fn current(&self, view: &View, now: u64) -> bool {
        view.role(&self.storage) == Some(Role::Storage) && view.may_rotate(&self.admin)
            && view.epoch().is_some_and(|(_, key)| key == self.epoch)
            && !view.needs_rotation() && !view.removed.contains(&self.device.id)
            && view.role(&self.device.id).is_none()
            && self.created <= now.saturating_add(60_000)
            && now.saturating_sub(self.created) < REQUEST_LIFETIME
    }
}

pub(super) async fn submit(ep: &Endpoint, cfg: &Config, storage: EndpointAddr, admin: EndpointId,
                           user: EndpointId, proof: Vec<u8>) -> Result<Reply> {
    let first = ask(ep, &cfg.pool, storage.clone(), &Request::StorageEpoch).await?;
    let Ok(bytes) = first else { return Ok(first) };
    // Once admitted, an ordinary member receives the signed log on retry.
    let Ok(epoch) = KeyId::try_from(bytes.as_slice()) else {
        // An empty reply would read as pending although nothing was queued.
        ensure!(!bytes.is_empty(), "storage gave no key ID");
        return Ok(Ok(bytes))
    };
    let mut parcel = Parcel { admin, storage: storage.id, user, device: cfg.as_device(),
        epoch, created: now_ms(), proof, signature: vec![] };
    parcel.signature = cfg.key().sign(&parcel.message(cfg.pool)?).to_bytes().to_vec();
    ask(ep, &cfg.pool, storage, &Request::Deposit(parcel)).await
}

impl Core {
    pub(super) fn deposit(&self, from: EndpointId, p: Parcel) -> Result<Vec<u8>> {
        ensure!(from == p.device.id && self.ep.id() == p.storage, "wrong storage or device");
        p.verify(self.pool)?;
        let mut rate = self.approvals.lock().unwrap();
        let m = self.members.read().unwrap();
        let now = now_ms();
        ensure!(p.current(&m.view, now), "request expired or wrong admin");
        let mut queue = self.parcels()?;
        queue.retain(|q| q.current(&m.view, now));
        if let Some(old) = queue.iter().find(|q| q.device.id == from) {
            ensure!(old.admin == p.admin && old.device == p.device && old.user == p.user, "different request pending");
        } else {
            ensure!(queue.len() < MAX_PENDING, "storage request queue full");
            ensure!(queue.iter().filter(|q| q.user == p.user).count() < 4, "too many pending devices");
            rate.admit(Instant::now())?;
            queue.push(p);
            self.save_parcels(&queue)?;
        }
        Ok(Vec::new())
    }

    fn parcels(&self) -> Result<Vec<Parcel>> {
        let path = self.set.home.join("forwarded.bin");
        if !path.try_exists()? { return Ok(Vec::new()) }
        Ok(postcard::from_bytes(&std::fs::read(path)?)?)
    }

    fn save_parcels(&self, queue: &[Parcel]) -> Result<()> {
        write_durable(&self.set.home.join("forwarded.bin"), &postcard::to_stdvec(queue)?)
    }

    pub(super) fn receive_parcel(&self, from: EndpointId, p: Parcel) -> Result<Vec<u8>> {
        ensure!(from == p.storage && p.admin == self.ep.id(), "wrong forwarding peer");
        p.verify(self.pool)?;
        let mut rate = self.approvals.lock().unwrap();
        let mut requests = self.inbox()?;
        let m = self.members.read().unwrap();
        let now = now_ms();
        ensure!(p.current(&m.view, now), "request expired or wrong storage peer");
        if let Some(old) = requests.iter().find(|q| q.device.id == p.device.id) {
            ensure!(old.user == p.user && old.device == p.device, "different request pending");
            return Ok(Vec::new())
        }
        ensure!(requests.iter().filter(|q| !q.declined).count() < MAX_PENDING, "access request queue full");
        ensure!(requests.iter().filter(|q| !q.declined && q.user == p.user).count() < 4, "too many pending devices");
        rate.admit(Instant::now())?;
        requests.push(Pending { user: p.user, device: p.device, proof: p.proof, epoch: p.epoch,
            created: p.created.min(now), declined: false });
        self.save_inbox(&requests)?;
        Ok(Vec::new())
    }

    async fn forward_one(&self, cursor: usize) -> Result<()> {
        let (parcel, addr) = {
            let _guard = self.approvals.lock().unwrap();
            let mut queue = self.parcels()?;
            if queue.is_empty() { return Ok(()) }
            let m = self.members.read().unwrap();
            let len = queue.len();
            let now = now_ms();
            queue.retain(|p| p.current(&m.view, now));
            if len != queue.len() { self.save_parcels(&queue)?; }
            let state = self.state.read().unwrap();
            let ready: Vec<_> = queue.iter().filter_map(|p| {
                let peer = state.peers.get(&p.admin)?;
                peer.online().then_some((p, &peer.ann.addr))
            }).collect();
            if ready.is_empty() { return Ok(()) }
            let (p, addr) = ready[cursor % ready.len()];
            (p.clone(), addr.clone())
        };
        // Never hold the queue lock over network I/O or drop an unacknowledged request.
        let id = parcel.device.id;
        let created = parcel.created;
        if let Ok(reply) = ask(&self.ep, &self.pool, addr, &Request::Forward(parcel)).await?
            && reply.is_empty()
        {
            let _guard = self.approvals.lock().unwrap();
            let mut queue = self.parcels()?;
            queue.retain(|p| p.device.id != id || p.created != created);
            self.save_parcels(&queue)?;
        }
        Ok(())
    }

    pub(in crate::node) async fn forward_loop(&self) {
        let mut cursor = 0usize;
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if self.role() != Some(Role::Storage) || self.leaving.load(Ordering::Relaxed) { continue }
            if let Err(e) = self.forward_one(cursor).await {
                tracing::debug!("forwarding approval request: {e:#}");
            }
            cursor = cursor.wrapping_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_cannot_change_the_recipient_device_or_request_lifetime() {
        let pool = SecretKey::generate().public();
        let admin = SecretKey::generate().public();
        let person = SecretKey::generate();
        let cfg = Config::new(pool, "family".into(), "phone".into());
        let device = cfg.as_device();
        let msg = crate::members::approval_message(pool, admin, &device, false).unwrap();
        let mut p = Parcel { admin, storage: SecretKey::generate().public(), user: person.public(),
            device, epoch: [1; 16], created: 100, proof: person.sign(&msg).to_bytes().to_vec(), signature: vec![] };
        p.signature = cfg.key().sign(&p.message(pool).unwrap()).to_bytes().to_vec();
        assert!(p.verify(pool).is_ok());
        assert!(p.verify(admin).is_err());
        for change in 0..7 {
            let mut copy = p.clone();
            match change {
                0 => copy.epoch[0] ^= 1,
                1 => copy.created += 1,
                2 => copy.storage = admin,
                3 => copy.admin = pool,
                4 => copy.device.name.push('x'),
                5 => copy.proof[0] ^= 1,
                _ => copy.signature.clear(),
            }
            assert!(copy.verify(pool).is_err());
        }
    }
}
