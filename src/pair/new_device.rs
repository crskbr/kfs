// SPDX-License-Identifier: MPL-2.0
use std::{cell::Cell, collections::BTreeSet, io};
use iroh::Signature;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::members;
use super::{
    AttemptId, Code, Device, Enrollment, Error, Flow, Hello, LocalDevice, Offer, Outgoing,
    PersonalOffer, RequestId, Result, StoragePool, check_pairing_device, delayed, require, storage_pools,
    wire::{self, Channel, Exchange, Kind, Pake, SignedDevice},
};

const CODE_FAILURES: usize = 5;
const REQUEST_FAILURES: usize = 20;
const CODE_LIFE_MS: u64 = 10 * 60 * 1000;

/// Store locally and restore the latest durable record for this request. It
/// holds no password, device secret or live session. One owner writes a request
/// at a time. A restored device displays a fresh code and needs a fresh Begin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CounterState {
    request: RequestId,
    flow: Flow,
    seen: Vec<AttemptId>,
    confirmed: bool,
}

impl CounterState {
    pub fn request(&self) -> RequestId { self.request }
    pub fn flow(&self) -> Flow { self.flow }
    pub fn failures(&self) -> usize { self.seen.len().saturating_sub(usize::from(self.confirmed)) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status { Ready, Active, RefreshCode, Ended }

pub struct NewDevice {
    counters: CounterState,
    code: Option<Code>,
    code_started: u64,
    code_expires: u64,
    latest_time: Cell<u64>,
    failures_at_rotation: usize,
    hello: Hello,
    state: State,
}

enum State {
    AwaitBegin,
    AwaitOffer(Channel),
    SelectDevices { channel: Channel, offer: PersonalOffer, not_before: u64 },
    AwaitProofs { channel: Channel, offer: PersonalOffer, devices: Vec<Device> },
    Done,
}

impl NewDevice {
    /// Generate the request ID to send when opening the service mailbox.
    pub fn new(flow: Flow, hello: Hello, now_ms: u64) -> Result<Self> {
        Self::with_request(flow, rand::random(), hello, now_ms)
    }

    pub(super) fn with_request(flow: Flow, request: RequestId, hello: Hello, now_ms: u64) -> Result<Self> {
        Self::restore(CounterState { request, flow, seen: Vec::new(), confirmed: false }, hello, now_ms)
    }

    /// Restarts discard in-flight keys. The recorded charge and attempt ID
    /// remain, even when the old Reply was never published.
    pub fn restore(counters: CounterState, hello: Hello, now_ms: u64) -> Result<Self> {
        hello.check()?;
        require(counters.seen.len() <= REQUEST_FAILURES
            && (!counters.confirmed || !counters.seen.is_empty())
            && counters.seen.iter().collect::<BTreeSet<_>>().len() == counters.seen.len())?;
        let failures_at_rotation = counters.failures();
        let ended = counters.confirmed || failures_at_rotation == REQUEST_FAILURES;
        let (code, state) = if ended { (None, State::Done) } else { (Some(Code::generate()), State::AwaitBegin) };
        let code_expires = now_ms.checked_add(CODE_LIFE_MS).ok_or(Error::Rejected)?;
        Ok(Self { counters, code, code_started: now_ms, code_expires,
            latest_time: Cell::new(now_ms), failures_at_rotation, hello, state })
    }

    pub fn counters(&self) -> &CounterState { &self.counters }

    /// Whether `bytes` is a well-framed Begin for an unseen attempt on this request.
    pub fn is_fresh_begin(&self, bytes: &[u8]) -> bool {
        Exchange::decode(bytes, Kind::Begin, self.counters.flow, self.counters.request)
            .is_ok_and(|(exchange, body)| body.len() == 33 && !self.counters.seen.contains(&exchange.attempt))
    }

    pub fn status(&self, now_ms: u64) -> Status {
        let now_ms = self.observe_time(now_ms);
        match self.state {
            State::Done => Status::Ended,
            State::SelectDevices { .. } | State::AwaitProofs { .. } => Status::Active,
            State::AwaitOffer(_) if self.code_live(now_ms) => Status::Active,
            _ if self.counters.failures() >= REQUEST_FAILURES => Status::Ended,
            _ if !self.code_live(now_ms) || self.code_failures() >= CODE_FAILURES => Status::RefreshCode,
            _ => Status::Ready,
        }
    }

    pub fn code(&self, now_ms: u64) -> Option<&Code> {
        match self.status(now_ms) {
            Status::Ready | Status::Active => self.code.as_ref(),
            Status::RefreshCode | Status::Ended => None,
        }
    }

    pub fn rotate_code(&mut self, now_ms: u64) -> Result<()> {
        let now_ms = self.observe_time(now_ms);
        require(self.status(now_ms) == Status::RefreshCode)?;
        let expires = now_ms.checked_add(CODE_LIFE_MS).ok_or(Error::Rejected)?;
        let mut code = Code::generate();
        while self.code.as_ref().is_some_and(|old| old.as_str() == code.as_str()) {
            code = Code::generate();
        }
        self.code = Some(code);
        self.code_started = now_ms;
        self.code_expires = expires;
        self.failures_at_rotation = self.counters.failures();
        self.state = State::AwaitBegin;
        Ok(())
    }

    /// The caller can time out or cancel an unanswered Reply. This spends its
    /// charge and drops the live keys. A cancelled Begin cannot be answered again.
    pub fn abandon_attempt(&mut self) {
        if matches!(self.state, State::AwaitOffer(_)) {
            self.state = State::AwaitBegin;
            if self.counters.failures() == REQUEST_FAILURES {
                self.code = None;
                self.state = State::Done;
            }
        }
    }

    /// Run the durable save before any Reply bytes are returned. A save error
    /// retains the in-memory charge in case the write actually reached disk.
    pub fn receive_begin(&mut self, bytes: &[u8], arrival_ms: u64,
                         save: impl FnOnce(&CounterState) -> io::Result<()>) -> Result<Outgoing> {
        require(self.status(arrival_ms) == Status::Ready && matches!(self.state, State::AwaitBegin))?;
        let (exchange, body) = Exchange::decode(bytes, Kind::Begin, self.counters.flow, self.counters.request)?;
        require(!self.counters.seen.contains(&exchange.attempt))?;
        let y: &[u8; 33] = body.try_into().map_err(|_| Error::Rejected)?;
        let not_before = delayed(arrival_ms)?;
        let code = self.code.as_ref().ok_or(Error::Rejected)?;
        let (pake, x) = Pake::start(false, &code.0)?;
        let channel = Channel::new(exchange, &x, y, pake.finish(y)?)?;
        let sealed = channel.seal(Kind::Reply, &self.hello)?;
        self.counters.seen.push(exchange.attempt);
        let reply = exchange.encode(Kind::Reply, not_before, &[&x, channel.tag_n(), &sealed])?;
        self.state = State::AwaitOffer(channel);
        if let Err(error) = save(&self.counters) {
            self.abandon_attempt();
            return Err(Error::Persistence(error));
        }
        Ok(reply)
    }

    /// Confirm the approver and refund the charge durably before returning the
    /// offer. Authenticated plaintext closes the code even if its contents are
    /// invalid. Damaged ciphertext and save failures leave the attempt live.
    pub fn receive_offer(&mut self, bytes: &[u8], arrival_ms: u64,
                         save: impl FnOnce(&CounterState) -> io::Result<()>) -> Result<Offer> {
        require(self.code_live(self.observe_time(arrival_ms)))?;
        let State::AwaitOffer(channel) = &self.state else { return Err(Error::Rejected); };
        let body = channel.exchange.body(bytes, Kind::Offer)?;
        let (tag, sealed) = body.split_first_chunk::<32>().ok_or(Error::Rejected)?;
        wire::check_sealed(sealed)?;
        let not_before = delayed(arrival_ms)?;
        Channel::confirm(channel.tag_a(), tag)?;
        let plain = channel.open(Kind::Offer, sealed)?;
        let mut counters = self.counters.clone();
        counters.confirmed = true;
        save(&counters).map_err(Error::Persistence)?;
        let State::AwaitOffer(channel) = std::mem::replace(&mut self.state, State::Done)
            else { return Err(Error::Rejected); };
        self.code = None;
        self.counters = counters;
        match self.counters.flow {
            Flow::Personal => {
                let offer: PersonalOffer = wire::payload(&plain)?;
                offer.check()?;
                self.state = State::SelectDevices { channel, offer: offer.clone(), not_before };
                Ok(Offer::Personal(offer))
            }
            Flow::Storage => {
                let tickets: Vec<&str> = wire::payload(&plain)?;
                let pools = storage_pools(&tickets)?.into_iter().zip(tickets).map(|(ticket, raw)| StoragePool {
                    id: ticket.pool, name: ticket.name, ticket: Zeroizing::new(raw.to_owned()),
                }).collect();
                Ok(Offer::Storage(pools))
            }
        }
    }

    /// Supply one device and its signing key per offered pool, in offer order.
    /// Persist the corresponding signing and sealing keys in save before it
    /// succeeds. A retry after a save error can use the same keys.
    pub fn send_devices(&mut self, keys: &[LocalDevice<'_>],
                        save: impl FnOnce(&[LocalDevice<'_>]) -> io::Result<()>) -> Result<Outgoing> {
        let State::SelectDevices { channel, offer, not_before } = &self.state else { return Err(Error::Rejected); };
        require(keys.len() == offer.pools.len())?;
        let mut ids = BTreeSet::new();
        let mut seals = BTreeSet::new();
        let mut signed = Vec::with_capacity(keys.len());
        for (key, pool) in keys.iter().zip(&offer.pools) {
            let device = &key.device;
            check_pairing_device(device, &self.hello.name)?;
            require(key.pool == pool.id && key.signing_key.public() == device.id
                && ids.insert(device.id) && seals.insert(device.seal))?;
            let message = wire::device_message(&channel.transcript, pool.id, device)?;
            signed.push(SignedDevice { device: device.clone(), signature: key.signing_key.sign(&message) });
        }
        let sealed = channel.seal(Kind::Devices, &signed)?;
        save(keys).map_err(Error::Persistence)?;
        let message = channel.exchange.encode(Kind::Devices, *not_before, &[&sealed])?;
        let State::SelectDevices { channel, offer, .. } = std::mem::replace(&mut self.state, State::Done)
            else { return Err(Error::Rejected); };
        let devices = signed.into_iter().map(|signed| signed.device).collect();
        self.state = State::AwaitProofs { channel, offer, devices };
        Ok(message)
    }

    pub fn receive_proofs(&mut self, bytes: &[u8]) -> Result<Vec<Enrollment>> {
        let State::AwaitProofs { channel, offer, devices } = &self.state else { return Err(Error::Rejected); };
        let sealed = channel.exchange.body(bytes, Kind::Proofs)?;
        let plain = channel.open(Kind::Proofs, sealed)?;
        let proofs: Vec<Signature> = wire::payload(&plain)?;
        let count = offer.pools.iter().map(|pool| pool.admins.len()).sum::<usize>();
        require(proofs.len() == count)?;
        let targets = offer.pools.iter().zip(devices).flat_map(|(pool, device)| {
            pool.admins.iter().map(move |admin| (pool, admin, device))
        });
        let mut enrollments = Vec::with_capacity(count);
        for ((pool, admin, device), proof) in targets.zip(proofs) {
            let proof = proof.to_bytes();
            members::check_enrollment(pool.id, admin.addr.id, offer.user, device, Some(admin.permission), &proof)
                .map_err(|_| Error::Rejected)?;
            enrollments.push(Enrollment { pool: pool.id, admin: admin.clone(), user: offer.user, device: device.clone(), proof });
        }
        self.state = State::Done;
        Ok(enrollments)
    }

    fn observe_time(&self, now_ms: u64) -> u64 {
        let now_ms = now_ms.max(self.latest_time.get());
        self.latest_time.set(now_ms);
        now_ms
    }

    fn code_live(&self, now_ms: u64) -> bool {
        (self.code_started..self.code_expires).contains(&now_ms)
    }

    fn code_failures(&self) -> usize {
        self.counters.failures().saturating_sub(self.failures_at_rotation)
    }
}
