// SPDX-License-Identifier: MPL-2.0
//! What a running pool says in the log: enough to follow from `docker compose logs`
//! whether it was let in, which members it can reach and how copying is going.
use std::{
    collections::{HashMap, HashSet},
    time::{Duration, Instant},
};

use crate::node::{self, Status};

/// Totals are logged at most this often while they change,
const BUSY: Duration = Duration::from_secs(60);
/// and this often while they do not, to show that puddle is alive.
const QUIET: Duration = Duration::from_secs(600);

#[derive(Default)]
pub struct Reporter {
    started: bool,
    role: Option<String>,
    waiting: Option<String>,
    notice: Option<String>,
    /// Devices that were removed in vain.
    warned: HashSet<String>,
    /// Whether each member was online, by id.
    peers: HashMap<String, bool>,
    totals: Option<(Instant, String)>,
}

impl Reporter {
    /// Log what changed since the last call.
    pub fn update(&mut self, s: &Status) {
        for line in self.changes(s, Instant::now()) {
            tracing::info!("{:?}: {line}", s.pool);
        }
    }

    fn changes(&mut self, s: &Status, now: Instant) -> Vec<String> {
        let mut out = Vec::new();
        if !self.started {
            self.started = true;
            let role = s.role.as_deref().unwrap_or("not a member yet");
            out.push(format!("running as {:?} ({}), {role}", s.device, s.id));
        } else if s.role != self.role {
            out.push(match &s.role {
                Some(role) => format!("this device is now a member, as {role}"),
                None => "this device is no longer a member".into(),
            });
        }
        self.role.clone_from(&s.role);
        if s.waiting != self.waiting {
            out.extend(s.waiting.clone());
            self.waiting.clone_from(&s.waiting);
        }
        if s.notice != self.notice {
            out.extend(s.notice.clone());
            self.notice.clone_from(&s.notice);
        }
        for p in &s.peers {
            match p.warning() {
                Some(w) => if self.warned.insert(p.id.clone()) { out.push(format!("WARNING: {w}")) },
                None => { self.warned.remove(&p.id); }
            }
            // A member never seen online is not worth a line; the totals count it.
            if self.peers.insert(p.id.clone(), p.online).unwrap_or(false) != p.online {
                let state = if p.online { "online" } else { "offline" };
                out.push(format!("{} ({}, {}) is {state}", p.name, p.role, p.id));
            }
        }
        self.peers.retain(|id, _| s.peers.iter().any(|p| p.id == *id));
        if s.role.is_some() {
            let totals = totals(s);
            let due = self.totals.as_ref().is_none_or(|(at, last)| {
                now.duration_since(*at) >= if *last == totals { QUIET } else { BUSY }
            });
            // The first seconds say little: members still have to be heard from.
            if due && s.uptime >= 15 {
                out.push(totals.clone());
                self.totals = Some((now, totals));
            }
        }
        out
    }
}

fn totals(s: &Status) -> String {
    let online = s.peers.iter().filter(|p| p.online).count();
    let what = if s.role.as_deref() == Some("storage") { "blob" } else { "file" };
    let plural = if s.files == 1 { "" } else { "s" };
    let used = s.used_bytes.unwrap_or(s.cached);
    let room = s.room_bytes.map(|n| format!(", room for {} more", human(n))).unwrap_or_default();
    format!("{online} of {} other members online, {} {what}{plural} in the pool, holding {}{room}",
        s.peers.len(), s.files, human(used))

}

pub fn ago(ms: u64) -> String {
    let s = node::now_ms().saturating_sub(ms) / 1000;
    let (n, unit) = match s {
        0..60 => return "just now".into(),
        60..3600 => (s / 60, "minute"),
        3600..86400 => (s / 3600, "hour"),
        _ => (s / 86400, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

pub fn human(n: u64) -> String {
    let mut v = n as f64;
    for u in ["B", "KB", "MB", "GB"] {
        if v < 1024.0 {
            return if u == "B" { format!("{n} B") } else { format!("{v:.1} {u}") };
        }
        v /= 1024.0;
    }
    format!("{v:.1} TB")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::PeerStatus;

    #[test]
    fn logs_changes_once() {
        let mut s = Status { pool: "p".into(), id: "me".into(), device: "server".into(), ..Status::default() };
        s.waiting = Some("waiting for somebody".into());
        let (mut r, t) = (Reporter::default(), Instant::now());
        assert_eq!(r.changes(&s, t), ["running as \"server\" (me), not a member yet", "waiting for somebody"]);
        assert!(r.changes(&s, t).is_empty());

        (s.role, s.waiting) = (Some("storage".into()), None);
        s.peers = vec![PeerStatus {
            puddle: None,
            id: "a1".into(),
            name: "alice".into(),
            role: "admin".into(),
            online: true,
            connection: None,
            withheld: false,
            removal_undone: None,
            removable: false,
            files: 0,
            downloaded: 0,
            keeper: false,
            fallback: false,
            transient: None,
            stable: None,
            held_files: None,
        }];
        assert_eq!(r.changes(&s, t), ["this device is now a member, as storage", "alice (admin, a1) is online"]);
        s.peers[0].online = false;
        assert_eq!(r.changes(&s, t), ["alice (admin, a1) is offline"]);

        s.peers[0].removal_undone = Some("Recovery code".into());
        let lines = r.changes(&s, t);
        assert!(lines.len() == 1 && lines[0].starts_with("WARNING: alice (a1) was removed but is STILL A MEMBER")
            && lines[0].ends_with("puddle remove --recovery a1"), "{lines:?}");
        assert!(r.changes(&s, t).is_empty());
        s.peers[0].removal_undone = None;
        s.notice = Some("restored".into());
        assert_eq!(r.changes(&s, t), ["restored"]);
        assert!(r.changes(&s, t).is_empty());

        s.uptime = 20;
        assert_eq!(r.changes(&s, t), ["0 of 1 other members online, 0 blobs in the pool, holding 0 B"]);
        s.files = 1;
        assert!(r.changes(&s, t + BUSY / 2).is_empty());
        assert_eq!(r.changes(&s, t + BUSY).len(), 1);
        assert!(r.changes(&s, t + BUSY * 2).is_empty());
        assert_eq!(r.changes(&s, t + BUSY + QUIET).len(), 1);
        s.role = Some("editor".into());
        s.cached = 1;
        s.used_bytes = Some(2048);
        s.room_bytes = Some(4096);
        assert_eq!(totals(&s), "0 of 1 other members online, 1 file in the pool, holding 2.0 KB, room for 4.0 KB more");
    }
}
