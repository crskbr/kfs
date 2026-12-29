// SPDX-License-Identifier: MPL-2.0
//! Lets only members connect. The transport proves which device is at the other end;
//! this checks it against the member list, in both directions, and cuts connections
//! that are already open when a device is removed.
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, RwLock},
};

use iroh::{
    EndpointAddr, EndpointId,
    endpoint::{AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, WeakConnectionHandle},
};

/// Close code for devices that are not members (any more).
pub const NOT_A_MEMBER: u32 = 403;
/// Close code for connections given up on because the device could not be dialled.
const STALE: u32 = 408;

#[derive(Debug, Clone, Default)]
pub struct Gate(Arc<Inner>);

#[derive(Debug, Default)]
struct Inner {
    tasks: crate::node::tasks::Tasks,
    members: RwLock<HashSet<EndpointId>>,
    /// Asking to join, which is open to others.
    join_alpn: Vec<u8>,
    /// Also open to others, who can only connect to this device and not be dialled by it.
    share_alpn: Vec<u8>,
    open: Mutex<HashMap<EndpointId, Vec<WeakConnectionHandle>>>,
}

impl Gate {
    pub fn new(join_alpn: Vec<u8>, share_alpn: Vec<u8>) -> Self {
        Self(Arc::new(Inner { join_alpn, share_alpn, ..Default::default() }))
    }

    pub fn tasks(&self) -> &crate::node::tasks::Tasks {
        &self.0.tasks
    }

    pub fn allows(&self, id: &EndpointId) -> bool {
        self.0.members.read().unwrap().contains(id)
    }

    /// Replace the member set and drop every connection to devices no longer in it.
    pub fn set(&self, members: HashSet<EndpointId>) {
        *self.0.members.write().unwrap() = members;
        let mut open = self.0.open.lock().unwrap();
        open.retain(|id, conns| {
            if self.allows(id) {
                return true;
            }
            for c in conns.iter().filter_map(WeakConnectionHandle::upgrade) {
                c.close(NOT_A_MEMBER.into(), b"not a member of this pool");
            }
            false
        });
    }

    /// Only selected paths carry application data. A direct connection can keep
    /// a relay open as a fallback, and different connections can select different paths.
    pub fn connection(&self, id: &EndpointId) -> Option<String> {
        let open = self.0.open.lock().unwrap();
        let mut paths = SelectedPaths::default();
        for conn in open.get(id)?.iter().filter_map(WeakConnectionHandle::upgrade) {
            if conn.close_reason().is_some() { continue }
            for path in conn.paths().iter().filter(|p| p.is_selected()) {
                paths.direct |= path.is_ip();
                paths.relay |= path.is_relay();
            }
        }
        paths.kind().map(String::from)
    }

    /// Close every connection to a device, and say whether there were any.
    pub fn reset(&self, id: &EndpointId) -> bool {
        let conns = self.0.open.lock().unwrap().remove(id).unwrap_or_default();
        let mut any = false;
        for c in conns.iter().filter_map(WeakConnectionHandle::upgrade).filter(|c| c.close_reason().is_none()) {
            c.close(STALE.into(), b"unreachable");
            any = true;
        }
        any
    }
}

#[derive(Default)]
struct SelectedPaths {
    direct: bool,
    relay: bool,
}

impl SelectedPaths {
    fn kind(&self) -> Option<&'static str> {
        match (self.direct, self.relay) {
            (true, true) => Some("mixed"),
            (true, false) => Some("direct"),
            (false, true) => Some("relay"),
            (false, false) => None,
        }
    }
}

#[test]
fn selected_paths_distinguish_mixed_from_unknown() {
    let mut paths = SelectedPaths::default();
    assert_eq!(paths.kind(), None);
    paths.relay = true;
    assert_eq!(paths.kind(), Some("relay"));
    paths.direct = true;
    assert_eq!(paths.kind(), Some("mixed"));
    paths.relay = false;
    assert_eq!(paths.kind(), Some("direct"));
}

impl EndpointHooks for Gate {
    async fn before_connect<'a>(&'a self, addr: &'a EndpointAddr, alpn: &'a [u8]) -> BeforeConnectOutcome {
        if self.tasks().stopping() { return BeforeConnectOutcome::Reject }
        if alpn == self.0.join_alpn || self.allows(&addr.id) {
            BeforeConnectOutcome::Accept
        } else {
            BeforeConnectOutcome::Reject
        }
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        if self.tasks().stopping() {
            return AfterHandshakeOutcome::Reject { error_code: 0u32.into(), reason: b"stopping".to_vec() };
        }
        if conn.alpn() == self.0.join_alpn || conn.alpn() == self.0.share_alpn {
            return AfterHandshakeOutcome::Accept;
        }
        // Register first, then check: a removal in between then finds the connection.
        let id = conn.remote_id();
        {
            let mut open = self.0.open.lock().unwrap();
            let list = open.entry(id).or_default();
            list.retain(|c| c.upgrade().is_some_and(|c| c.close_reason().is_none()));
            list.push(conn.weak_handle());
        }
        if self.allows(&id) {
            AfterHandshakeOutcome::Accept
        } else {
            self.0.open.lock().unwrap().remove(&id);
            AfterHandshakeOutcome::Reject {
                error_code: NOT_A_MEMBER.into(),
                reason: b"not a member of this pool".to_vec(),
            }
        }
    }
}
