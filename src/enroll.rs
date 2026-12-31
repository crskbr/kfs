// SPDX-License-Identifier: MPL-2.0
//! Joining pools with invites, by `puddle join` or from the settings of `puddle start`.
use std::{path::Path, sync::Arc};

use anyhow::{Context, Result, ensure};
#[cfg(feature = "cli")]
use anyhow::bail;

#[cfg(feature = "cli")]
use crate::{Event, config::{metadata, write_durable}, leave};

use crate::{
    config::{Config, Invite, KeyStore, Ticket},
    device_name, layout,
    members::{Log, Role},
    node::now_ms,
};

/// Prepares a home for the pool that `ticket` invites to. A running puddle then asks to be let in.
pub fn join(home: &Path, selected: Option<&str>, ticket: &str, device: Option<String>, store: Option<Arc<dyn KeyStore>>) -> Result<(String, Role)> {
    join_local(home, selected, ticket, device, store, None)
}

/// Join using an optional name for this device's pool folder.
pub fn join_local(home: &Path, selected: Option<&str>, ticket: &str, device: Option<String>, store: Option<Arc<dyn KeyStore>>, local_name: Option<&str>) -> Result<(String, Role)> {
    let (mut ticket, invite) = open(ticket)?;
    if let Some(name) = local_name {
        layout::validate(name)?;
        ticket.name = name.to_owned();
    }
    create(home, selected, ticket, invite, device, store)
}

/// Joins the pools in `tickets`, separated by spaces. The same invites are given at every
/// start, so pools this device is already in are left alone. A bad invite is reported and
/// does not keep the other pools from running.
#[cfg(feature = "cli")]
pub fn join_all(home: &Path, selected: Option<&str>, tickets: &str, report: impl Fn(Event<'_>)) {
    for ticket in tickets.split_whitespace() {
        match ensure_joined(home, selected, ticket) {
            Ok(Some((name, role))) => report(Event::Joining { name: &name, role }),
            Ok(None) => {}
            Err(e) => report(Event::InviteError(&e)),
        }
    }
}

pub(crate) fn open(ticket: &str) -> Result<(Ticket, Invite)> {
    let mut t = Ticket::decode(ticket)?;
    layout::validate(&t.name)?;
    let invite = t.invite.take().context("this is a pool's address, not an invite; ask an admin for `puddle invite`")?;
    Ok((t, invite))
}

pub(crate) fn unexpired(invite: &Invite) -> Result<()> {
    ensure!(invite.expires > now_ms(), "this invite has expired; ask for a new one");
    Ok(())
}

pub(crate) fn create(home: &Path, selected: Option<&str>, t: Ticket, invite: Invite, device: Option<String>, store: Option<Arc<dyn KeyStore>>) -> Result<(String, Role)> {
    unexpired(&invite)?;
    let home = layout::new_home(home, &t.name, selected)?;
    let role = invite.role;
    let mut cfg = Config::new(t.pool, t.name.clone(), device_name(device)?).with_store(store);
    (cfg.peers, cfg.joining) = (t.peers, Some(invite));
    cfg.init(&home, &Log::new(t.pool))?;
    Ok((t.name, role))
}

/// None if there is nothing to do.
#[cfg(feature = "cli")]
fn ensure_joined(home: &Path, selected: Option<&str>, ticket: &str) -> Result<Option<(String, Role)>> {
    let (t, invite) = open(ticket)?;
    let known = layout::private_homes(home)?
        .into_iter()
        .find(|h| metadata(h).is_ok_and(|c| c.pool == t.pool));
    match known {
        Some(home) => replace_invite(&home, Config::load(&home)?, t, invite),
        None => create(home, selected, t, invite, None, None).map(Some),
    }
}

/// An invite that was used up or expired before this device was let in would be tried
/// forever. A different one for the same pool takes its place.
#[cfg(feature = "cli")]
fn replace_invite(home: &Path, old: Config, t: Ticket, invite: Invite) -> Result<Option<(String, Role)>> {
    if old.joining.as_ref().is_none_or(|i| i.seed == invite.seed) || leave::is_leaving(home) {
        return Ok(None);
    }
    let Some(_lock) = leave::try_lock(home)? else { bail!("{:?} is already running", old.name) };
    let members = home.join("members.bin");
    let log = Log::decode(old.pool, &std::fs::read(&members).context("reading the member list")?)?;
    if log.view().role(&old.key().public()).is_some() {
        return Ok(None); // let in, but stopped before saving that
    }
    unexpired(&invite)?;
    // A new identity, because the old one has already signed a request with the old invite.
    let role = invite.role;
    let mut cfg = Config::new(old.pool, old.name.clone(), device_name(None)?);
    (cfg.peers, cfg.joining) = (t.peers, Some(invite));
    write_durable(&members, &Log::new(old.pool).encode())?;
    cfg.save(home)?;
    Ok(Some((old.name, role)))
}
