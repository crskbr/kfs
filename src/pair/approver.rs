// SPDX-License-Identifier: MPL-2.0
use iroh::Signature;

use crate::{identity::Identity, members};
use super::{
    Code, Error, Flow, Hello, Outgoing, PersonalOffer, Pool, RequestId, Result,
    check_pairing_device, delayed, require, storage_pools,
    wire::{self, Channel, Exchange, Kind, Pake, Share, SignedDevice},
};

pub struct Approver {
    state: State,
}

enum State {
    AwaitReply { exchange: Exchange, pake: Pake, y: Share },
    Approve { channel: Channel, name: String, not_before: u64 },
    AwaitDevices { channel: Channel, name: String, offer: PersonalOffer },
    Done,
}

impl Approver {
    /// Ignore mailbox history from another attempt before consuming this one.
    pub fn matches_reply(&self, bytes: &[u8]) -> bool {
        matches!(&self.state, State::AwaitReply { exchange, .. }
            if exchange.body(bytes, Kind::Reply).is_ok())
    }

    /// Start one attempt for the request. Use the time of the local input that
    /// triggered Begin. Each call draws a new attempt ID and PAKE share.
    pub fn begin(flow: Flow, request: RequestId, code: &Code, arrival_ms: u64) -> Result<(Self, Outgoing)> {
        let exchange = Exchange { flow, request, attempt: rand::random() };
        let (pake, y) = Pake::start(true, &code.0)?;
        let message = exchange.encode(Kind::Begin, delayed(arrival_ms)?, &[&y])?;
        Ok((Self { state: State::AwaitReply { exchange, pake, y } }, message))
    }

    /// Only return the device description after checking the new device's tag.
    /// A matching, well-framed Reply spends this Begin even if authentication fails.
    pub fn receive_reply(&mut self, bytes: &[u8], arrival_ms: u64) -> Result<Hello> {
        let State::AwaitReply { exchange, .. } = &self.state else { return Err(Error::Rejected); };
        let body = exchange.body(bytes, Kind::Reply)?;
        let (x, body) = body.split_first_chunk::<33>().ok_or(Error::Rejected)?;
        let (tag, sealed) = body.split_first_chunk::<32>().ok_or(Error::Rejected)?;
        wire::check_sealed(sealed)?;
        let not_before = delayed(arrival_ms)?;
        let State::AwaitReply { exchange, pake, y } = std::mem::replace(&mut self.state, State::Done)
            else { return Err(Error::Rejected); };
        let channel = Channel::new(exchange, x, &y, pake.finish(x)?)?;
        Channel::confirm(channel.tag_n(), tag)?;
        let plain = channel.open(Kind::Reply, sealed)?;
        let hello: Hello = wire::payload(&plain)?;
        hello.check()?;
        self.state = State::Approve { channel, name: hello.name.clone(), not_before };
        Ok(hello)
    }

    /// Select pools after reviewing the authenticated Hello. The identity must
    /// be the person whose permission each selected admin issued.
    pub fn offer_personal(&mut self, identity: &Identity, pools: Vec<Pool>) -> Result<Outgoing> {
        let (channel, not_before) = self.approved(Flow::Personal)?;
        let offer = PersonalOffer { user: identity.id(), pools };
        offer.check()?;
        let sealed = channel.seal(Kind::Offer, &offer)?;
        let message = channel.exchange.encode(Kind::Offer, not_before, &[channel.tag_a(), &sealed])?;
        let State::Approve { channel, name, .. } = std::mem::replace(&mut self.state, State::Done)
            else { return Err(Error::Rejected); };
        self.state = State::AwaitDevices { channel, name, offer };
        Ok(message)
    }

    /// The caller, acting as an admin, supplies single-use storage invite tickets.
    pub fn offer_storage(&mut self, tickets: &[&str]) -> Result<Outgoing> {
        let (channel, not_before) = self.approved(Flow::Storage)?;
        storage_pools(tickets)?;
        let sealed = channel.seal(Kind::Offer, &tickets)?;
        let message = channel.exchange.encode(Kind::Offer, not_before, &[channel.tag_a(), &sealed])?;
        self.state = State::Done;
        Ok(message)
    }

    pub fn receive_devices(&mut self, bytes: &[u8], arrival_ms: u64, identity: &Identity) -> Result<Outgoing> {
        let State::AwaitDevices { channel, name, offer } = &self.state else { return Err(Error::Rejected); };
        require(identity.id() == offer.user)?;
        let sealed = channel.exchange.body(bytes, Kind::Devices)?;
        let plain = channel.open(Kind::Devices, sealed)?;
        let devices: Vec<SignedDevice> = wire::payload(&plain)?;
        require(devices.len() == offer.pools.len())?;
        let mut ids = std::collections::BTreeSet::new();
        let mut seals = std::collections::BTreeSet::new();
        for (pool, signed) in offer.pools.iter().zip(&devices) {
            let device = &signed.device;
            check_pairing_device(device, name)?;
            require(ids.insert(device.id) && seals.insert(device.seal))?;
            let message = wire::device_message(&channel.transcript, pool.id, device)?;
            device.id.verify(&message, &signed.signature).map_err(|_| Error::Rejected)?;
        }

        let mut proofs: Vec<Signature> = Vec::new();
        for (pool, signed) in offer.pools.iter().zip(&devices) {
            for admin in &pool.admins {
                let message = members::enrollment_message(pool.id, admin.addr.id, &signed.device, Some(admin.permission))
                    .map_err(|_| Error::Rejected)?;
                proofs.push(identity.signing_key().sign(&message));
            }
        }
        let sealed = channel.seal(Kind::Proofs, &proofs)?;
        let reply = channel.exchange.encode(Kind::Proofs, delayed(arrival_ms)?, &[&sealed])?;
        self.state = State::Done;
        Ok(reply)
    }

    fn approved(&self, flow: Flow) -> Result<(&Channel, u64)> {
        let State::Approve { channel, not_before, .. } = &self.state else { return Err(Error::Rejected); };
        require(channel.exchange.flow == flow)?;
        Ok((channel, *not_before))
    }
}
