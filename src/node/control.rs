// SPDX-License-Identifier: MPL-2.0
//! Commands from the command line to a running pool, over a local socket. Only the
//! daemon touches the member list, the index and the blob store.
use std::{
    os::unix::{fs::{DirBuilderExt, MetadataExt}, net::SocketAddr},
    path::Path,
};

use anyhow::bail;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
};

#[cfg(feature = "cli")]
use tokio::net::UnixStream;

use iroh_blobs::api::blobs::BlobStatus;

use super::*;
use crate::{
    chunks,
    config::{Invite, Ticket},
    index::{FileBody, Head, Keep, Past},
};

const DAY: u64 = 24 * 3600 * 1000;
#[cfg(feature = "service")]
const DONE_BEFORE: &str = "This was done before";
/// Lines of history printed for a folder.
const MAX_LISTED: usize = 1000;

#[derive(Serialize, Deserialize)]
pub enum Request {
    Tags,
    Tag { name: String },
    DeleteTag { name: String },
    Checkout { name: String },
    History { path: String },
    Info { path: String },
    Keep { path: Option<String>, stop: bool },
    Restore { path: String, version: Option<String> },
    Invite { role: Role, uses: u32, days: u32 },
    Verify,
    Repair,
    Address,
    MountedPath { pool: EndpointId },
    Users,
    NameUser { user: EndpointId, name: Option<String> },
    UserRole { user: EndpointId, role: Role, reset_devices: bool },
    AccessRequests,
    DecideAccess { device: EndpointId, user: Option<EndpointId>, role: Option<Role> },
    Enrollments,
    EnrolledDevices,
    RevokeEnrollment { user: EndpointId },
    SetEnrollment { user: EndpointId, role: Option<Role> },
    Members,
    /// The user says that no other device is left that a restored copy could hear from.
    Alone,
    Remove { device: String, recovery: Option<String> },
    #[cfg(feature = "service")]
    RunOrder { order: crate::orders::Order, assertion: crate::orders::Assertion },
    /// For the devices that the order names, so that they can join.
    #[cfg(all(feature = "service", feature = "cli"))]
    Welcomes { order: crate::orders::Hex32 },
    KeepHistory { keep: Keep },
    SetCopies { copies: Option<u8>, #[serde(default)] acknowledge_risk: bool },
    Share { path: String, days: u32 },
    Shares,
    CancelShare { id: String },
    Deletes,
    AllowDeletes,
    UndoDeletes,
    Overwrites,
    AllowOverwrites,
    UndoOverwrites,
    /// Counted again for the one who asks, unlike `Latest`.
    Status,
    /// The status as of the last second, with the mount.
    Latest,
}

/// A snapshot shown instead of the live pool.
pub struct Checkout {
    name: String,
    pub(super) body: FileBody,
    tree: Arc<Tree>,
}

// Keep the socket in the pool home on Linux when it fits. macOS normally has a
// private temporary directory, where the canonical home is represented by a digest.
pub(super) fn socket_path(home: &Path) -> Result<PathBuf> {
    socket_path_in(&home.canonicalize()?, &std::env::temp_dir())
}

fn socket_path_in(home: &Path, temp: &Path) -> Result<PathBuf> {
    let private = home.join("control.sock");
    if cfg!(target_os = "linux") && SocketAddr::from_pathname(&private).is_ok() {
        return Ok(private);
    }
    let id = blake3::hash(home.as_os_str().as_encoded_bytes());
    let name = format!("puddle2-{}", &id.to_hex()[..24]);
    let uid = rustix::process::geteuid().as_raw();
    let is_private = |info: &std::fs::Metadata| info.is_dir() && info.uid() == uid && info.mode() & 0o777 == 0o700;
    let info = temp.metadata().context("checking the control socket temporary directory")?;
    ensure!(temp.is_absolute() && info.is_dir(), "the control socket needs an absolute temporary directory");
    let dir = if is_private(&info) {
        temp.to_owned()
    } else {
        ensure!((info.uid() == uid || info.uid() == 0) && (info.mode() & 0o022 == 0 || info.mode() & 0o1000 != 0),
            "the control socket needs a private temporary directory");
        temp.join(format!("puddle-{uid}"))
    };
    let socket = dir.join(name);
    SocketAddr::from_pathname(&socket).context("control socket path is too long; set TMPDIR to a shorter directory")?;
    if dir != temp {
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).context("creating the private control socket directory"),
        }
        let info = dir.symlink_metadata().context("checking the private control socket directory")?;
        ensure!(is_private(&info), "the control socket directory must be owned by this user and have mode 0700");
    }
    Ok(socket)
}

#[test]
fn long_control_socket_paths_use_a_private_directory_or_report_the_length() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = Path::new("/tmp").join(format!("puddle-control-{:016x}", rand::random::<u64>()));
    std::fs::create_dir(&temp)?;
    let result = (|| {
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o755))?;
        let home = temp.join("pool".repeat(32));
        let socket = socket_path_in(&home, &temp)?;
        let parent = socket.parent().unwrap();
        assert_ne!(parent, temp);
        assert_eq!(parent.metadata()?.mode() & 0o777, 0o700);
        assert_eq!(socket_path_in(&home, &temp)?, socket);
        std::os::unix::net::UnixListener::bind(socket)?;

        let long_temp = temp.join("directory".repeat(16));
        std::fs::DirBuilder::new().mode(0o700).create(&long_temp)?;
        let error = socket_path_in(&home, &long_temp).unwrap_err();
        assert!(error.to_string().contains("control socket path is too long"));
        Ok(())
    })();
    std::fs::remove_dir_all(temp)?;
    result
}

#[cfg(feature = "cli")]
pub async fn request(home: &Path, request: &Request) -> Result<Value> {
    let mut stream = UnixStream::connect(socket_path(home)?).await.context("puddle is not running; start it first")?;
    stream.write_all(&serde_json::to_vec(request)?).await?;
    stream.shutdown().await?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).await?;
    let reply: Result<Value, String> = serde_json::from_slice(&reply).context("puddle stopped before it answered")?;
    reply.map_err(anyhow::Error::msg)
}

/// Ask a running pool for its latest status.
#[cfg(feature = "cli")]
pub fn latest_status(home: &Path) -> Result<Status> {
    use std::io::{Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path(home)?)?;
    let limit = Some(Duration::from_secs(10));
    stream.set_read_timeout(limit)?;
    stream.set_write_timeout(limit)?;
    stream.write_all(&serde_json::to_vec(&Request::Latest)?)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply)?;
    let reply: Result<Status, String> = serde_json::from_slice(&reply)?;
    reply.map_err(anyhow::Error::msg)
}

fn version_id(plain: &Key) -> String {
    data_encoding::HEXLOWER.encode(&plain[..4])
}

/// The name for a snapshot that another member replaced or deleted without a history.
fn spared_tag(name: &str, f: &FileBody) -> String {
    format!("{name} (kept {})", version_id(&spared::digest(f)))
}

impl Core {
    pub(super) fn start_control(self: &Arc<Self>) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let socket = socket_path(&self.set.home)?;
        if socket.try_exists()? {
            std::fs::remove_file(&socket)?;
        }
        let listener = UnixListener::bind(&socket)?;
        *self.socket.lock().unwrap() = Some(socket.clone());
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
        spawn_loop(self, |core| async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let tasks = &core.tasks;
                let core = core.clone();
                tokio::spawn(tasks.track(async move {
                    let mut data = Vec::new();
                    let result = async {
                        let mut limited = (&mut stream).take(16 * 1024);
                        let read = tokio::time::timeout(Duration::from_secs(5), limited.read_to_end(&mut data));
                        let received = core.tasks.until_stop(read).await.context("stopping")?;
                        received??;
                        let request = serde_json::from_slice(&data)?;
                        // A snapshot seals a temporary plaintext manifest. Let it
                        // finish and unlink that file even if the client goes away.
                        if matches!(request, Request::Tag { .. }) {
                            core.command(request).await
                        } else {
                            core.tasks.until_stop(core.command(request)).await.context("stopping")?
                        }
                    }
                    .await
                    .map_err(|e: anyhow::Error| format!("{e:#}"));
                    let reply = serde_json::to_vec(&result).expect("serializes");
                    core.tasks.until_stop(stream.write_all(&reply)).await;
                }));
            }
        });
        Ok(())
    }

    pub(super) async fn command(&self, request: Request) -> Result<Value> {
        if matches!(request, Request::Status) {
            let mut status = self.fresh_status();
            if self.edits() {
                status.unindexed = self.unshared().await?;
                status.unmerged = self.unmerged().await;
            }
            return Ok(serde_json::to_value(status)?);
        }
        if matches!(request, Request::Latest) {
            return self.latest.lock().unwrap().clone().context("puddle is still starting");
        }
        ensure!(self.role().is_some(), "{}", self.waiting().unwrap_or_else(|| "this device is not in the pool yet".into()));
        let trusted = self.role().is_some_and(Role::trusted);
        match request {
            Request::Verify => return Ok(self.verify(false).await),
            Request::Repair => return Ok(self.verify(true).await),
            Request::MountedPath { pool } => {
                ensure!(pool == self.pool, "the running pool does not match");
                ensure!(!self.leaving.load(Ordering::Relaxed), "leaving this pool");
                ensure!(trusted, "storage devices cannot mount pools");
                ensure!(self.readable(), "the pool key is not available yet");
                let latest = self.latest.lock().unwrap();
                let Some(status) = latest.as_ref() else { return Ok(Value::Null) };
                ensure!(status["mount_on"] != false, "mounting is turned off for this pool");
                return Ok(status["mount"].clone());
            }
            Request::AccessRequests => {
                return Ok(Value::Array(self.access_requests()?.into_iter().map(|p| json!({
                    "user": p.user.to_string(), "device": p.device.id.to_string(), "name": p.device.name
                })).collect()));
            }
            Request::DecideAccess { device, user, role } => {
                self.decide(device, user, role)?;
                return Ok(json!(match role {
                    Some(role) => format!("Approved device {device} as {role}. Repeat the request on that device to finish."),
                    None => format!("Declined request for device {device}."),
                }));
            }
            Request::EnrolledDevices => {
                ensure!(self.role() == Some(Role::Admin), "only an admin can list enrolled devices");
                let m = self.members.read().unwrap();
                let mut rows = Vec::new();
                for (id, &(user, admin)) in &m.view.enrolled {
                    if let Some(member) = m.view.members.get(id) {
                        rows.push((user.to_string(), id.to_string(), admin, member));
                    }
                }
                rows.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
                return Ok(Value::Array(rows.into_iter().map(|(user, device, admin, member)| json!({
                    "user": user, "device": device, "admin": admin.to_string(),
                    "name": member.device.name, "role": member.role.to_string()
                })).collect()));
            }
            Request::Enrollments => {
                ensure!(self.role() == Some(Role::Admin), "only an admin can list enrollment permissions");
                let m = self.members.read().unwrap();
                let enabled = self.enabled_grants()?;
                let list: Vec<_> = m.view.enrollment_list(self.ep.id(), &enabled).into_iter()
                    .map(|(user, role)| json!({"id": user.to_string(), "role": role})).collect();
                return Ok(json!(list));
            }
            Request::RevokeEnrollment { user } => {
                let count = self.change_members(|log, ring| {
                    log.revoke_enrollment(&self.key, user, ring, now_ms())
                })?;
                return Ok(json!(format!("Revoked {user}. Removed {count} enrolled device(s). Outstanding invites expired. Other people's permissions renew automatically. Check for older or invited devices separately and recheck after offline admins sync.")));
            }
            Request::Users => {
                let m = self.members.read().unwrap();
                let admin = self.ep.id();
                ensure!(m.view.role(&admin) == Some(Role::Admin), "only an admin can list users");
                let names = m.view.user_names(&m.ring);
                let permissions = m.view.enrollment_list(admin, &self.enabled_grants()?);
                let issuers = m.view.issuer_counts();
                let mut devices = BTreeMap::new();
                for &(id, _) in m.view.enrolled.values() {
                    *devices.entry(id).or_insert(0usize) += 1;
                }
                let ids: BTreeSet<_> = names.keys().chain(issuers.keys()).chain(devices.keys()).copied().collect();
                return Ok(Value::Array(ids.into_iter().map(|id| json!({
                    "id": id.to_string(), "name": names.get(&id), "role": permissions.get(&id),
                    "issuers": issuers.get(&id).copied().unwrap_or(0),
                    "devices": devices.get(&id).copied().unwrap_or(0)
                })).collect()));
            }
            Request::NameUser { user, name } => {
                self.change_members(|log, ring| log.name_user(&self.key, user, name.as_deref(), ring, now_ms()))?;
                return Ok(json!(format!("{} name for {user}. Access unchanged.", if name.is_some() { "Saved" } else { "Cleared" })));
            }
            Request::SetEnrollment { .. } | Request::UserRole { .. } => {
                let (user, role, replace, reset) = match request {
                    Request::SetEnrollment { user, role } => (user, role, false, false),
                    Request::UserRole { user, role, reset_devices } => (user, Some(role), true, reset_devices),
                    _ => unreachable!(),
                };
                let removed = self.change_members(|log, ring| {
                    enrollments::human_set_enrollment(&self.set.home, log, &self.key, ring, user, role, replace, reset, now_ms())
                })?;
                return Ok(json!(match role {
                    Some(role) if reset => format!("Removed {removed} linked devices. Outstanding invites expired. Other people's permissions renew automatically. Enroll again here as {role} for {user}."),
                    Some(role) => format!("This admin can now enroll devices for {user} as {role}. Existing devices keep their roles."),
                    None => format!("Enrollment disabled here for {user}. Existing devices remain members."),
                }));
            }
            Request::Address => return Ok(json!(self.ticket(None).encode())),
            Request::Members => return Ok(serde_json::to_value(self.status().peers)?),
            Request::Invite { role, uses, days } => return Ok(json!(self.invite(role, uses, days)?)),
            Request::Alone => {
                return Ok(json!(if self.go_on_alone()? { "This device can change the members, invites and settings of the pool again" }
                    else { "Nothing to do: this device can change the member list already" }));
            }
            Request::Remove { device, recovery } => {
                let (name, unseen) = self.remove_member(&device, recovery)?;
                let lost = if unseen { ". Changes it made that had not reached this or another device with the key are not in the pool" } else { "" };
                return Ok(json!(format!("Removed {name:?}. It gets no further changes, but may keep what it already has{lost}")));
            }
            #[cfg(feature = "service")]
            Request::RunOrder { order, assertion } => {
                // The marks may not change while copies are being removed.
                // Nor may the tier while a deletion that goes by it is under way.
                let _cache = if matches!(order.action, crate::orders::Action::SetOffline { .. } | crate::orders::Action::SetFallback { .. }) {
                    Some(self.cache_gate.lock().await)
                } else { None };
                return Ok(json!(self.run_order(&order, &assertion)?));
            }
            #[cfg(all(feature = "service", feature = "cli"))]
            Request::Welcomes { order } => {
                return Ok(json!(self.console_welcomes(&order)?));
            }
            Request::KeepHistory { keep } => {
                self.change_members(|log, _| log.keep_history(&self.key, keep, now_ms()))?;
                return Ok(json!(format!("Every device in the pool now keeps old versions {keep}")));
            }
            Request::SetCopies { copies, acknowledge_risk } => {
                self.change_members(|log, _| {
                    let target = copies.unwrap_or(2);
                    ensure!(acknowledge_risk || target >= log.view().replicas() && target != 1,
                        "reducing redundancy can lose data if a device fails; pass --acknowledge-risk");
                    log.set_copies(&self.key, copies, now_ms())
                })?;
                return Ok(json!(match copies {
                    Some(n) => format!("Stable devices now aim for {n} copies of each blob"),
                    None => "The pool now aims for two stable copies".into(),
                }));
            }
            _ => ensure!(trusted, "this device only stores encrypted data; use a device that can read the pool"),
        }
        match request {
            Request::Tags => {
                let active = self.checkout.read().unwrap().as_ref().map(|c| c.name.clone());
                Ok(json!({ "active": active, "tags": self.tags().into_keys().collect::<Vec<_>>() }))
            }
            Request::Tag { name } => self.tag(name).await,
            Request::DeleteTag { name } => {
                self.must_edit()?;
                ensure!(self.tags().contains_key(&name), "there is no snapshot named {name:?}");
                if !self.forget_spared(&name) {
                    self.edit(|index, me, now| index.write(&format!("{TAG_PREFIX}{name}"), me, Body::Deleted, now, now));
                }
                Ok(json!(format!("Deleted snapshot {name:?}")))
            }
            Request::Checkout { name } if name.eq_ignore_ascii_case("HEAD") => {
                let _gate = self.mount_gate.write().await;
                *self.checkout.write().unwrap() = None;
                std::fs::remove_file(self.set.home.join("checkout.json")).ok();
                self.changed();
                Ok(json!("Showing the live pool"))
            }
            Request::Checkout { name } => {
                let body = match self.tags().remove(&name) {
                    None => bail!("there is no snapshot named {name:?}"),
                    Some(v) if v.len() > 1 => bail!("two members made different snapshots named {name:?}; delete it first"),
                    Some(mut v) => v.remove(0),
                };
                self.show(name.clone(), body).await?;
                Ok(json!(format!("Showing snapshot {name:?}, read-only. `puddle checkout HEAD` returns to the live pool")))
            }
            Request::History { path } => {
                let mut history = self.history(&self.spelled(path.trim_matches('/')), 0, usize::MAX).await?;
                if let History::Folder { files, .. } = &mut history { files.truncate(MAX_LISTED) }
                Ok(serde_json::to_value(history)?)
            }
            Request::Keep { path, stop } => self.offline(path, stop).await,
            Request::Info { path } => {
                let path = if path == "." { "" } else { path.trim_matches('/') };
                let mut reply = self.info(path).await?;
                self.offline_info(&mut reply);
                Ok(reply)
            }
            Request::Share { path, days } => self.share(path.trim_matches('/'), days).await,
            Request::Shares => Ok(self.made()),
            Request::CancelShare { id } => self.cancel(&id),
            Request::Deletes => Ok(self.show_deletes()),
            Request::AllowDeletes => {
                self.allow_deletes()?;
                Ok(json!("You can delete any number of files on this device for the next 10 minutes"))
            }
            Request::UndoDeletes => self.undo_deletes().await,
            Request::Overwrites => Ok(self.show_overwrites()),
            Request::AllowOverwrites => {
                self.allow_overwrites()?;
                Ok(json!("You can change any number of files on this device for the next 10 minutes"))
            }
            Request::UndoOverwrites => self.undo_overwrites_text().await,
            Request::Restore { path, version } => {
                let paths = self.restore(&self.spelled(path.trim_matches('/')), version).await?;
                Ok(json!(match paths.as_slice() {
                    [p] => format!("Restored {p:?}"),
                    many => format!("Restored {} files", many.len()),
                }))
            }
            _ => unreachable!("handled above"),
        }
    }

    pub(super) fn must_edit(&self) -> Result<()> {
        ensure!(self.edits(), "this device can only read the pool");
        ensure!(self.checkout.read().unwrap().is_none(), "a snapshot is being shown; run `puddle checkout HEAD` first");
        Ok(())
    }

    // ---- snapshots ----

    pub fn checkout(&self) -> Option<Arc<Tree>> {
        self.checkout.read().unwrap().as_ref().map(|c| c.tree.clone())
    }

    pub(super) fn tags(&self) -> BTreeMap<String, Vec<FileBody>> {
        let st = self.state.read().unwrap();
        let mut out: BTreeMap<String, Vec<FileBody>> = BTreeMap::new();
        for (path, record) in st.index.records.range(TAG_PREFIX.to_string()..) {
            let Some(name) = path.strip_prefix(TAG_PREFIX) else { break };
            for h in &record.heads {
                if let Body::File(f) = &h.body {
                    out.entry(name.to_string()).or_default().push(f.clone());
                }
            }
        }
        for (name, f) in st.spared.tags() {
            out.entry(spared_tag(name, f)).or_insert_with(|| vec![f.clone()]);
        }
        out
    }

    /// Deletes a snapshot that only this device kept. False if there is none by that name.
    fn forget_spared(&self, name: &str) -> bool {
        let mut st = self.state.write().unwrap();
        if st.index.records.get(&format!("{TAG_PREFIX}{name}")).is_some_and(|r| r.heads.iter().any(|h| h.body != Body::Deleted)) {
            return false;
        }
        let found = st.spared.tags().find(|(tag, f)| spared_tag(tag, f) == name).map(|(tag, f)| (format!("{TAG_PREFIX}{tag}"), f.clone()));
        let Some((path, f)) = found else { return false };
        st.spared.forget(&path, &f);
        st.generation += 1;
        drop(st);
        self.dirty.notify_one();
        self.publish_soon();
        true
    }

    pub(super) async fn tag(&self, name: String) -> Result<Value> {
        self.must_edit()?;
        crate::layout::validate(&name)?;
        ensure!(!name.eq_ignore_ascii_case("HEAD"), "HEAD is the name of the live pool");
        ensure!(!self.tags().contains_key(&name), "there already is a snapshot named {name:?}");
        let unshared = self.unshared().await?;
        let passed = self.passed.load(Ordering::Relaxed);
        ensure!(passed == 0, "{passed} files or folders cannot be shared because of their names, so a snapshot would lack them; give them shorter, plain names");
        ensure!(unshared == 0, "recent changes are still being shared; try again in a moment");
        let files: Vec<(String, FileBody, u64)> = {
            let tree = self.tree.read().unwrap();
            let mut all: Vec<_> = tree.files_under("").into_iter().map(|(p, f, m)| (p, f.clone(), m)).collect();
            all.sort_by(|a, b| a.0.cmp(&b.0));
            all
        };
        let bytes = postcard::to_stdvec(&files)?;
        ensure!(bytes.len() as u64 <= MAX_BUCKET, "too many files for a snapshot");
        let tmp = self.set.home.join("tmp").join(format!("manifest-{:016x}", rand::random::<u64>()));
        write_private(&tmp, &bytes)?;
        let sealed = self.seal_manifest(&tmp).await;
        std::fs::remove_file(&tmp).ok();
        let (body, _guard) = sealed?;
        self.edit(|index, me, now| index.write(&format!("{TAG_PREFIX}{name}"), me, Body::File(body), now, now));
        Ok(json!(format!("Made snapshot {name:?} of {} files", files.len())))
    }

    async fn show(&self, name: String, body: FileBody) -> Result<()> {
        let files = self.manifest(&body).await.context("reading the snapshot")?;
        let head = |f: FileBody, mtime| Head {
            vv: Default::default(),
            mtime,
            time: 0,
            author: self.ep.id(),
            body: Body::File(f),
        };
        let records: BTreeMap<String, Record> = files
            .into_iter()
            .map(|(p, f, mtime)| (p, Record { heads: vec![head(f, mtime)], past: vec![] }))
            .collect();
        let tree = Arc::new(Tree::build(&records, &HashSet::new(), &Tree::empty(), now_ms()));
        // Wait for changes being made through the mount before switching.
        let _gate = self.mount_gate.write().await;
        write_private(&self.set.home.join("checkout.json"), &serde_json::to_vec(&(&name, &body))?)?;
        *self.checkout.write().unwrap() = Some(Checkout { name, body, tree });
        self.dirty.notify_one();
        self.changed();
        Ok(())
    }

    /// Show the same snapshot as before a restart.
    pub(super) async fn restore_checkout(&self) {
        let Ok(raw) = std::fs::read(self.set.home.join("checkout.json")) else { return };
        let result = async {
            let (name, body) = serde_json::from_slice(&raw)?;
            tokio::time::timeout(Duration::from_secs(20), self.show(name, body)).await?
        };
        if let Err(e) = result.await {
            tracing::warn!("showing the live pool, because the chosen snapshot cannot be read: {e:#}");
        }
    }

    // ---- history ----

    /// The old versions of `path` and below it that cannot be read as well as another with the
    /// same ID. Anybody can claim the contents of a version with a useless key or blob, and then
    /// the ID has to mean the one that can be read.
    pub(super) async fn useless(&self, path: &str) -> Useless {
        let (keep, now) = (self.keep_history(), self.history_time());
        let mut twins = vec![];
        {
            let st = self.state.read().unwrap();
            let own = st.index.records.get_key_value(path);
            for (p, r) in own.into_iter().chain(below(&st.index, path)) {
                let mut by_id: HashMap<String, HashMap<spared::Same, &FileBody>> = HashMap::new();
                for v in st.replaced(p, r).into_iter().filter(|v| v.kept(keep, now)) {
                    by_id.entry(version_id(&v.body.plain)).or_default().insert(spared::id(&v.body), &v.body);
                }
                let several = by_id.into_values().filter(|t| t.len() > 1);
                twins.extend(several.map(|t| (p.clone(), t.into_values().cloned().collect::<Vec<_>>())));
            }
        }
        let mut out = Useless::new();
        for (path, files) in twins {
            let mut rated = Vec::with_capacity(files.len());
            for f in &files { rated.push((self.rate(f).await, f)) }
            let best = rated.iter().map(|(r, _)| *r).max();
            out.extend(rated.iter().filter(|(r, _)| Some(*r) < best).map(|(_, f)| (path.clone(), spared::id(f))));
        }
        out
    }

    /// How sure it is that a version can be read. Downloads nothing.
    async fn rate(&self, f: &FileBody) -> Readable {
        let offered = |h: &Hash| {
            let st = self.state.read().unwrap();
            st.holds_blob(h) || st.peers.values().any(|p| p.online() && p.complete.contains(h))
        };
        if !self.state.read().unwrap().holds_blob(&f.hash) {
            return if offered(&f.hash) { Readable::Offered } else { Readable::Away };
        }
        let (size, chunked) = (f.blob_size(), f.is_chunked());
        // All of a chunk list, and all of a file that is too small to have one.
        let some = size.min(if chunked { chunks::LIST_MAX } else { chunks::THRESHOLD });
        let plain = async {
            let status = self.store.blobs().status(f.hash).await?;
            ensure!(matches!(status, BlobStatus::Complete { size: real } if real == crypto::sealed_size(size)), "another size");
            let raw = self.store.blobs().export_ranges(f.hash, crypto::sealed_range(0..some, size)).concatenate().await?;
            crypto::open_range(&f.key, size, 0..some, &raw)
        };
        let Ok(plain) = plain.await else { return Readable::No };
        if chunked {
            let Ok(list) = chunks::decode(&plain, f.len()) else { return Readable::No };
            return if list.chunks().iter().all(|c| offered(&c.hash)) { Readable::Here } else { Readable::Away };
        }
        if some == size && blake3::hash(&plain).as_bytes() != &f.plain { Readable::No } else { Readable::Here }
    }

    /// The versions of one file, or what was deleted or replaced below a folder.
    pub(crate) async fn history(&self, path: &str, offset: usize, limit: usize) -> Result<History> {
        let useless = self.useless(path).await;
        let now = self.history_time();
        let m = self.members.read().unwrap();
        let keep = m.view.keep();
        let st = self.state.read().unwrap();
        let versions = versions(&st, path, &m.view, now, &useless);
        if !versions.is_empty() {
            return Ok(History::File { path: path.into(), versions: versions.into_iter().skip(offset).take(limit).collect() });
        }
        let mut files: Vec<Revision> = below(&st.index, path)
            .filter_map(|(p, r)| {
                let newest = st.replaced(p, r).into_iter().find(|x| x.kept(keep, now) && of_use(&useless, p, x))?;
                let deleted = !r.heads.iter().any(|h| matches!(h.body, Body::File(_)));
                let mut v = past(newest, &m.view);
                v.path = Some(p.clone());
                v.deleted = Some(deleted);
                Some(v)
            })
            .collect();
        ensure!(path.is_empty() || !files.is_empty() || below(&st.index, path).next().is_some(), "nothing is known about {path:?}");
        files.sort_by_key(|v| std::cmp::Reverse(v.replaced));
        Ok(History::Folder { path: path.into(), kept: keep.to_string(), files: files.into_iter().skip(offset).take(limit).collect() })
    }

    /// Bring back a version of a file, or every deleted file below a folder.
    pub(crate) async fn restore(&self, path: &str, version: Option<String>) -> Result<Vec<String>> {
        self.must_edit()?;
        let (keep, now) = (self.keep_history(), self.history_time());
        let useless = self.useless(path).await;
        // No change may be made through the mount meanwhile.
        let _gate = self.mount_gate.write().await;
        let chosen: Vec<(String, FileBody, u64)> = {
            let st = self.state.read().unwrap();
            let own = st.index.records.get(path).map_or(vec![], |r| st.replaced(path, r));
            if own.iter().any(|p| p.kept(keep, now)) {
                let mut matching = own.into_iter().filter(|p| p.kept(keep, now) && of_use(&useless, path, p)).filter(|p| {
                    version.as_ref().is_none_or(|v| version_id(&p.body.plain).starts_with(&v.to_lowercase()))
                });
                let p = matching.next().with_context(|| format!("{path:?} has no such version; see `puddle history`"))?;
                vec![(path.to_string(), p.body.clone(), p.mtime)]
            } else {
                ensure!(version.is_none(), "{path:?} has no older versions");
                below(&st.index, path)
                    .filter(|(_, r)| r.heads.iter().all(|h| matches!(h.body, Body::Deleted)))
                    .filter_map(|(p, r)| {
                        let last = st.replaced(p, r).into_iter().find(|x| x.kept(keep, now) && of_use(&useless, p, x))?;
                        Some((p.clone(), last.body.clone(), last.mtime))
                    })
                    .collect()
            }
        };
        ensure!(!chosen.is_empty(), "nothing to restore: no deleted files or older versions at {path:?} (this pool keeps them {keep})");
        self.bring_back(&chosen)?;
        Ok(chosen.into_iter().map(|(p, ..)| p).collect())
    }

    /// Makes these versions the current ones. The caller holds the mount gate.
    pub(super) fn bring_back(&self, chosen: &[(String, FileBody, u64)]) -> Result<()> {
        for (p, ..) in chosen {
            self.drop_staged(p)?;
        }
        let shown: Vec<_> = chosen.iter().map(|(p, ..)| self.shown(p)).collect();
        self.edit(|index, me, now| {
            for ((p, f, mtime), (record, plain)) in chosen.iter().zip(&shown) {
                Self::put_dirs(index, p, me, now);
                index.restore(p, plain.filter(|_| record == p), me, f.clone(), *mtime, now);
            }
        });
        self.rebuild();
        Ok(())
    }

    // ---- members ----

    /// Where to find the pool, and with an invite the right to join it.
    pub(crate) fn ticket(&self, invite: Option<Invite>) -> Ticket {
        let st = self.state.read().unwrap();
        let online = st.peers.values().filter(|p| p.online()).map(|p| p.ann.addr.clone()).take(2);
        Ticket {
            pool: self.pool,
            name: self.name.clone(),
            invite,
            peers: std::iter::once(self.addr()).chain(online).collect(),
        }
    }

    pub(crate) fn invite(&self, role: Role, uses: u32, days: u32) -> Result<String> {
        ensure!(self.role() == Some(Role::Admin), "only an admin can invite devices");
        ensure!((1..=1000).contains(&uses) && (1..=365).contains(&days), "an invite is for 1–1000 devices and 1–365 days");
        let now = now_ms();
        let expires = now + u64::from(days) * DAY;
        let seed = self.change_members(|log, _| log.invite(&self.key, role, uses, expires, now))?;
        Ok(self.ticket(Some(Invite { seed, role, expires })).encode())
    }

    #[cfg(feature = "service")]
    pub(crate) fn console_welcomes(&self, order: &crate::orders::Hex32) -> Result<Vec<(iroh::EndpointId, String)>> {
        let online: Vec<_> = self.state.read().unwrap().peers.values().filter(|p| p.online()).map(|p| p.ann.addr.clone()).collect();
        // A marker can survive interruption before the order was written.
        let _order_gate = self.order_gate.lock().unwrap();
        let m = self.members.read().unwrap();
        if !m.log.admitting().iter().any(|o| o.id == *order) { return Ok(vec![]) }
        crate::service::pools::welcomes(&self.key, self.pool, &m.log, order,
            std::iter::once(self.addr()).chain(online).collect())
    }

    #[cfg(feature = "service")]
    pub(crate) fn run_order(&self, order: &crate::orders::Order, assertion: &crate::orders::Assertion) -> Result<String> {
        use crate::orders::{Action, OffloadMode, Registry};

        let _order_gate = self.order_gate.lock().unwrap();

        if self.role() == Some(Role::Storage) && self.members.read().unwrap().view.is_governed() {
            return self.set_backup(order, assertion);
        }
        ensure!(self.role() == Some(Role::Admin), "this device is no longer a pool admin");
        if self.members.read().unwrap().view.governed.is_some() {
            return self.carry_out(order, assertion);
        }
        order.validate()?;
        // Only what a person added here with its check code. The passkeys that the service named
        // decide over the pools made with them, not over this one.
        let registry = Registry::load(&self.set.home)?;
        let passkey = crate::orders::authorized_key(&registry, assertion)?;
        crate::orders::verify(order, assertion, passkey)?;
        if self.still_holds(order)? { return Ok(DONE_BEFORE.into()) }
        order.check_scope(&self.pool, &self.ep.id(), now_ms())?;

        // Refuse unsupported operations before consuming the ID. No server text
        // participates in deciding or describing an action.
        let description = match &order.action {
            Action::SetStorageLimit { device, bytes } if *device == self.ep.id() => {
                format!("Set this device's storage limit to {bytes} bytes")
            }
            Action::SetOffload { device, mode } if *device == self.ep.id() => {
                format!("Set this device's offload mode to {mode:?}")
            }
            Action::RemoveDevice { device } => {
                let members = self.members.read().unwrap();
                ensure!(members.view.may_remove(&self.ep.id(), device) && *device != self.ep.id(),
                    "this admin cannot remove that device");
                let member = members.view.members.get(device).context("target device is not a current member")?;
                format!("Remove device {:?}", member.device.name)
            }
            Action::RemovePerson { person } => {
                let members = self.members.read().unwrap();
                ensure!(members.view.issuer_counts().contains_key(person)
                    || members.view.enrolled.values().any(|(user, _)| user == person),
                    "target person is not in this pool's records");
                let name = members.view.user_names(&members.ring).get(person).cloned()
                    .unwrap_or_else(|| person.to_string());
                format!("Remove person {name:?} and rotate the pool key")
            }
            Action::SetStorageLimit { .. } | Action::SetOffload { .. } => bail!("not supported: order targets another device"),
            Action::SetCacheDays { .. } => bail!("cache time orders require a pool made in the console"),
            Action::SetOffline { .. } => bail!("offline orders require a pool made in the console"),
            Action::SetFallback { .. } => bail!("computer orders require a pool made in the console"),
            Action::CreatePool { .. } => bail!("create order must run before a pool exists"),
            Action::AcceptPool { .. } => bail!("accept order is for the device, not a pool"),
            Action::SetCopies { .. } | Action::SetHistory { .. } | Action::AddDevices { .. } | Action::AddBackups { .. } | Action::SetDevice { .. } => bail!("only for a pool made in the console"),
        };
        ensure!(self.role() == Some(Role::Admin), "this device is no longer a pool admin");
        order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
        if let Action::RemoveDevice { .. } | Action::RemovePerson { .. } = &order.action { self.may_sign()?; }
        crate::orders::consume_order(&self.set.home, order)?;
        match &order.action {
            Action::SetStorageLimit { bytes, .. } => {
                crate::settings::save(&self.set.home, crate::settings::Saved { cache: Some(*bytes), ..Default::default() })?;
            }
            Action::SetOffload { mode, .. } => {
                let mode = match mode {
                    OffloadMode::Off => crate::settings::Offload::Off,
                    OffloadMode::On => crate::settings::Offload::On,
                    OffloadMode::Recent => crate::settings::Offload::Recent,
                };
                crate::settings::save(&self.set.home, mode.saved())?;
            }
            Action::RemoveDevice { device } => { self.remove_member(&device.to_string(), None)?; }
            Action::RemovePerson { person } => {
                self.change_members(|log, ring| log.revoke_enrollment(&self.key, *person, ring, now_ms()))?;
            }
            _ => unreachable!("unsupported actions refused before consumption"),
        }
        Ok(description)
    }

    /// Whether this order was carried out here, and what it asked for is still so. Delivered
    /// again, also after it expired, it then changes nothing and can be reported as done. Any
    /// other order that was used up stays refused, or it would undo what was decided since.
    #[cfg(feature = "service")]
    fn still_holds(&self, order: &crate::orders::Order) -> Result<bool> {
        use crate::orders::{Action, OffloadMode, keep_of};
        if order.executor != self.ep.id() || order.pool_id != crate::orders::service_pool_id(&self.pool)
            || !crate::orders::was_used(&self.set.home, order)? { return Ok(false) }
        let m = self.members.read().unwrap();
        let mine = |device: &EndpointId| *device == self.ep.id();
        let saved = || crate::settings::load(&self.set.home);
        Ok(match &order.action {
            Action::SetCopies { copies, .. } => m.view.replicas() == *copies,
            Action::SetHistory { days, .. } => m.view.keep() == keep_of(*days),
            Action::SetCacheDays { device, days } => mine(device) && saved()?.cache_days == Some(*days),
            Action::SetOffline { device, on } => mine(device) && self.whole_pool_marked() == *on,
            Action::SetFallback { device, on } => mine(device) && saved()?.fallback.unwrap_or(false) == *on,
            Action::SetStorageLimit { device, bytes } => mine(device) && saved()?.cache == Some(*bytes),
            Action::SetOffload { device, mode } => {
                let want = match mode {
                    OffloadMode::Off => crate::settings::Offload::Off,
                    OffloadMode::On => crate::settings::Offload::On,
                    OffloadMode::Recent => crate::settings::Offload::Recent,
                }.saved();
                let now = saved()?;
                mine(device) && (now.offload, now.recent) == (want.offload, want.recent)
            }
            Action::RemoveDevice { device } => m.view.removed.contains(device),
            Action::RemovePerson { person } => !m.view.issuer_counts().contains_key(person)
                && !m.view.enrolled.values().any(|(user, _)| user == person),
            // On a backup server the limit is only a local setting, see `set_backup`.
            Action::SetDevice { device, settings } if m.role == Some(Role::Storage) => mine(device) && saved()?.cache == settings.limit,
            // These are in the member log, which says so.
            Action::AddDevices { .. } | Action::AddBackups { .. } | Action::SetDevice { .. } | Action::CreatePool { .. } | Action::AcceptPool { .. } => false,
        })
    }

    /// The one order that a backup server takes: another space limit for itself. What it writes in
    /// the member log does not count, so this stays a local setting.
    #[cfg(feature = "service")]
    fn set_backup(&self, order: &crate::orders::Order, assertion: &crate::orders::Assertion) -> Result<String> {
        use crate::orders::{Action, SignedOrder};
        let Action::SetDevice { settings, .. } = &order.action else { bail!("a backup server does not have the pool's key, so it cannot carry this out") };
        let signed = SignedOrder { order: order.clone(), assertion: assertion.clone() };
        self.members.read().unwrap().view.governed.as_ref().context("not a console pool")?.founding.approves(&signed)?;
        if self.still_holds(order)? { return Ok(DONE_BEFORE.into()) }
        order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
        ensure!(settings.is_backup(), "this device is a backup server without the pool's key; to change that, remove it and add it again");
        // Used up last: stopped in between, it can be carried out again and changes nothing more.
        crate::orders::check_unused(&self.set.home, order)?;
        crate::settings::apply(&self.set.home, settings, false)?;
        crate::orders::consume_order(&self.set.home, order)?;
        self.set.reload();
        Ok("Changed this backup server's space limit".into())
    }

    /// In a pool made in the console every member checks the order for itself, since it goes into
    /// the member log. It is used up last: stopped halfway, it can be carried out again.
    #[cfg(feature = "service")]
    fn carry_out(&self, order: &crate::orders::Order, assertion: &crate::orders::Assertion) -> Result<String> {
        use crate::orders::{Action, SignedOrder};
        if self.still_holds(order)? {
            let signed = SignedOrder { order: order.clone(), assertion: assertion.clone() };
            self.members.read().unwrap().view.governed.as_ref().context("not a console pool")?.founding.approves(&signed)?;
            return Ok(DONE_BEFORE.into());
        }
        // Only the executor needs the new order. Peers receive the same SetCopies
        // operation as a local admin change, including on 0.4.
        if let Action::SetCopies { previous, copies } = order.action {
            order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
            let signed = SignedOrder { order: order.clone(), assertion: assertion.clone() };
            self.change_members(|log, _| {
                let view = log.view();
                let governed = view.governed.as_ref().context("not a console pool")?;
                governed.founding.approves(&signed)?;
                ensure!(view.replicas() == previous, "copy target changed; check the pool and try again");
                crate::orders::consume_order(&self.set.home, order)?;
                log.set_copies(&self.key, Some(copies), now_ms())
            })?;
            return Ok(format!("Changed the pool copy target to {copies}"));
        }
        // As for the copy target: peers receive an ordinary KeepHistory operation.
        if let Action::SetHistory { previous, days } = order.action {
            use crate::orders::keep_of;
            order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
            let signed = SignedOrder { order: order.clone(), assertion: assertion.clone() };
            self.change_members(|log, _| {
                let view = log.view();
                let governed = view.governed.as_ref().context("not a console pool")?;
                governed.founding.approves(&signed)?;
                ensure!(view.keep() == keep_of(previous), "the time old versions are kept has changed; check the pool and try again");
                crate::orders::consume_order(&self.set.home, order)?;
                log.keep_history(&self.key, keep_of(days), now_ms())
            })?;
            return Ok(format!("Every device in the pool now keeps old versions {}", keep_of(days)));
        }
        // A local setting. Do not put it in the log: older members only understand
        // orders that change membership or the shared device settings there.
        if let Action::SetCacheDays { days, .. } = &order.action {
            ensure!(!self.set.transient, "a phone has no cache time");
            order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
            {
                let members = self.members.read().unwrap();
                let governed = members.view.governed.as_ref().context("not a console pool")?;
                ensure!(members.view.role(&self.ep.id()) == Some(Role::Admin), "no longer a member");
                ensure!(!members.view.keeps_copies(&self.ep.id()), "this device keeps every file");
                governed.founding.approves(&SignedOrder { order: order.clone(), assertion: assertion.clone() })?;
            }
            crate::orders::consume_order(&self.set.home, order)?;
            crate::settings::save(&self.set.home, crate::settings::Saved { cache_days: Some(*days), ..Default::default() })?;
            self.set.reload();
            return Ok("Changed how long unused files stay here".into());
        }
        // Also a local setting, the same one as `puddle keep .`.
        if let Action::SetOffline { on, .. } = &order.action {
            ensure!(!self.set.transient, "a phone does not download every file");
            ensure!(!on || self.checkout().is_none(), "run `puddle checkout HEAD` to keep files from the live pool");
            order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
            {
                let members = self.members.read().unwrap();
                let governed = members.view.governed.as_ref().context("not a console pool")?;
                ensure!(members.view.role(&self.ep.id()) == Some(Role::Admin), "no longer a member");
                governed.founding.approves(&SignedOrder { order: order.clone(), assertion: assertion.clone() })?;
            }
            // Used up last: stopped in between, it can be carried out again and changes nothing more.
            crate::orders::check_unused(&self.set.home, order)?;
            self.mark_whole_pool(*on)?;
            crate::orders::consume_order(&self.set.home, order)?;
            return Ok(if *on { "Set to download every file to this device" } else { "No longer set to download every file to this device" }.into());
        }
        // A local setting too, which the announcements carry to the other members.
        if let Action::SetFallback { on, .. } = &order.action {
            ensure!(!self.set.transient, "a phone keeps no copies for the pool");
            order.check_scope(&self.pool, &self.ep.id(), now_ms())?;
            {
                let members = self.members.read().unwrap();
                let governed = members.view.governed.as_ref().context("not a console pool")?;
                ensure!(members.view.role(&self.ep.id()) == Some(Role::Admin), "no longer a member");
                governed.founding.approves(&SignedOrder { order: order.clone(), assertion: assertion.clone() })?;
            }
            // Used up last: stopped in between, it can be carried out again and changes nothing more.
            crate::orders::check_unused(&self.set.home, order)?;
            self.set_fallback(*on)?;
            crate::orders::consume_order(&self.set.home, order)?;
            return Ok(if *on { "Set to store copies for the pool only when servers cannot" } else { "Set to store copies for the pool as servers do" }.into());
        }
        ensure!(matches!(order.action, Action::AddDevices { .. } | Action::AddBackups { .. } | Action::RemoveDevice { .. } | Action::SetDevice { .. }),
            "not for a pool made in the console");
        // Once it is written down it stands, also after it expired: stopped halfway, the rest
        // still has to be done.
        let written = self.members.read().unwrap().log.has_order(order);
        if !written { order.check_scope(&self.pool, &self.ep.id(), now_ms())?; }
        if let Err(e) = crate::orders::check_unused(&self.set.home, order) {
            ensure!(written, e);
            // The service did not hear that this was done.
            return Ok(DONE_BEFORE.into());
        }
        if let Action::AddDevices { .. } | Action::AddBackups { .. } = &order.action {
            crate::service::pools::mark_due(&self.set.home, &order.id)?;
        }
        let signed = SignedOrder { order: order.clone(), assertion: assertion.clone() };
        self.change_members(|log, ring| log.carry_out(&self.key, signed, ring, now_ms()))?;
        if let Action::SetDevice { .. } = &order.action {
            let settings = self.members.read().unwrap().view.governed.as_ref()
                .and_then(|g| g.settings.get(&self.ep.id()).cloned()).context("settings were not recorded")?;
            crate::settings::apply(&self.set.home, &settings, self.set.transient)?;
            self.set.reload();
        }
        crate::orders::consume_order(&self.set.home, order)?;
        Ok(match &order.action {
            Action::AddDevices { members } => format!("Added {} devices", members.len()),
            Action::AddBackups { members } => format!("Added {} backup servers", members.len()),
            Action::RemoveDevice { device } => format!("Removed device {}", device.fmt_short()),
            _ => "Changed this device's settings".into(),
        })
    }

    /// Returns whether that changes anything.
    pub(super) fn go_on_alone(&self) -> Result<bool> {
        let held = self.held_back(&self.members.read().unwrap().view);
        self.caught_up()?;
        Ok(held)
    }

    /// How many files have a change here, or a version, that no other member with the key has
    /// listed. Once this device has left, nothing leads anyone to its own list, so such a change
    /// would be lost to the pool, even with its contents on a storage device.
    pub(crate) async fn unmerged(&self) -> usize {
        if !self.edits() {
            return 0;
        }
        let now = now_ms();
        // Without history, which every device lets go of by its own clock.
        let mut left: std::collections::BTreeMap<String, Record> = self.state.read().unwrap().index.records.iter()
            .map(|(path, r)| (path.clone(), Record { heads: r.heads.clone(), ..Default::default() }))
            .collect();
        let lists: Vec<_> = {
            let m = self.members.read().unwrap();
            let st = self.state.read().unwrap();
            // Only members who edit publish a list, once their own copy of it is saved.
            st.peers.iter()
                .filter(|(id, p)| **id != self.ep.id() && m.view.role(id).is_some_and(Role::edits) && p.remembered(now))
                .filter_map(|(_, p)| p.ann.index.and_then(|(key, root)| Some((listing_key(m.ring.get(&key)?), root))))
                .collect()
        };
        for (key, root) in lists {
            let read = async {
                wire::read::<Root>(&self.swarm.read_small(root, wire::MAX_ROOT).await?)
            };
            let root = match read.await {
                Ok(root) => root,
                Err(e) => {
                    tracing::warn!("reading another device's list of files: {e:#}");
                    continue;
                }
            };
            let mut theirs = Index::default();
            // A bucket that cannot be read leaves only the files in it unaccounted for.
            let mut unread = HashSet::new();
            for (n, hash) in root.buckets.iter().enumerate() {
                let Some(hash) = *hash else { continue };
                let records = async {
                    let bytes = self.swarm.read_small(hash, wire::MAX_BUCKET).await?;
                    Index::decode(&crypto::open_bytes(&key, b"index", &bytes)?)
                };
                match records.await {
                    Ok(records) => for (path, record) in records {
                        if left.contains_key(&path) {
                            theirs.merge(&path, &record);
                        }
                    },
                    Err(e) => {
                        tracing::warn!("reading part of another device's list of files: {e:#}");
                        unread.insert(n);
                    }
                }
            }
            // They have it if adding ours changes nothing.
            left.retain(|path, mine| match theirs.records.contains_key(path) {
                true => !theirs.knows(path, mine),
                // Nothing to delete on a device that never had the file.
                false => unread.contains(&crate::index::bucket(path, root.buckets.len()))
                    || mine.heads.iter().any(|h| h.body != Body::Deleted),
            });
        }
        left.len()
    }

    /// Returns the device's name, and whether it may have made changes that this device never got.
    pub(crate) fn remove_member(&self, device: &str, recovery: Option<String>) -> Result<(String, bool)> {
        ensure!(recovery.is_none() || self.members.read().unwrap().view.was_trusted(&self.ep.id()) == Some(true), crate::NOT_HERE);
        let (id, name) = {
            let m = self.members.read().unwrap();
            let others = || m.view.members.iter().filter(|(id, _)| **id != self.pool);
            let wanted = device.to_lowercase();
            let mut found: Vec<_> = others().filter(|(id, _)| wanted.len() >= 6 && id.to_string().starts_with(&wanted)).collect();
            if found.is_empty() {
                found = others().filter(|(_, d)| d.device.name == device).collect();
            }
            match found.as_slice() {
                [(id, d)] => (**id, d.device.name.clone()),
                [] => bail!("no device named {device:?}; see `puddle members`"),
                _ => bail!("several devices are named {device:?}; use the id shown by `puddle members`"),
            }
        };
        ensure!(id != self.ep.id(), "to remove this device itself, use `puddle leave`");
        let may = self.members.read().unwrap().view.may_remove(&self.ep.id(), &id);
        // Asked before the removal, which forgets what was heard from it.
        let unseen = {
            let m = self.members.read().unwrap();
            let st = self.state.read().unwrap();
            m.view.role(&id).is_some_and(Role::edits)
                && (!m.role.is_some_and(Role::trusted) || st.pending.contains_key(&id) || st.tried.contains_key(&id)
                    || !st.peers.get(&id).is_some_and(Peer::online))
        };
        if let Some(code) = recovery {
            let root = SecretKey::from_bytes(&crypto::recovery_decode(&code)?);
            ensure!(root.public() == self.pool, "that recovery code belongs to another pool");
            self.change_members(|log, _| {
                let ring = join::root_ring(&log.view(), &root);
                log.remove(&root, id, &ring, now_ms())
            })?;
        } else {
            ensure!(self.members.read().unwrap().view.governed.is_none(), "this pool was made in the console; remove {name:?} there, or use --recovery");
            ensure!(may, "this device may not remove {name:?}; an admin who was there before it can, or use --recovery");
            self.change_members(|log, ring| log.remove(&self.key, id, ring, now_ms()))?;
        }
        Ok((name, unseen))
    }
}

fn author(id: &EndpointId, view: &View) -> String {
    view.name(id).unwrap_or_else(|| id.fmt_short().to_string())
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum History {
    File { path: String, versions: Vec<Revision> },
    Folder { path: String, kept: String, files: Vec<Revision> },
}

#[derive(Serialize, Default)]
pub struct Revision {
    pub version: String,
    pub size: u64,
    pub modified: u64,
    pub by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<bool>,
}

/// Versions by path that `Core::useless` found.
pub(super) type Useless = HashSet<(String, spared::Same)>;

fn of_use(useless: &Useless, path: &str, p: &Past) -> bool {
    useless.is_empty() || !useless.contains(&(path.to_string(), spared::id(&p.body)))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Readable {
    /// Its key does not open it, or it has other contents.
    No,
    /// Nobody that is online has all of it.
    Away,
    /// Another device offers it, so its key cannot be tried here.
    Offered,
    /// Its key opens what is here, and the rest is here or offered.
    Here,
}

fn past(p: &Past, view: &View) -> Revision {
    Revision { version: version_id(&p.body.plain), size: p.body.len(), modified: p.mtime,
        by: author(&p.author, view), replaced: Some(p.replaced), replaced_by: Some(author(&p.by, view)), ..Default::default() }
}

/// Every version of one file that can still be had, the current one first.
pub(super) fn versions(st: &State, path: &str, view: &View, now: u64, useless: &Useless) -> Vec<Revision> {
    let Some(r) = st.index.records.get(path) else { return vec![] };
    let current = r.heads.iter().filter_map(|h| match &h.body {
        Body::File(f) => Some(Revision { version: version_id(&f.plain), size: f.len(), modified: h.mtime,
            by: author(&h.author, view), current: Some(true), ..Default::default() }),
        _ => None,
    });
    current.chain(st.replaced(path, r).into_iter().filter(|p| p.kept(view.keep(), now) && of_use(useless, path, p)).map(|p| past(p, view))).collect()
}

/// Records at or below a folder, without snapshots.
fn below<'a>(index: &'a Index, path: &'a str) -> impl Iterator<Item = (&'a String, &'a Record)> {
    let prefix = if path.is_empty() { String::new() } else { format!("{path}/") };
    index
        .records
        .range(prefix.clone()..)
        .take_while(move |(p, _)| p.starts_with(&prefix))
        .filter(|(p, _)| !p.starts_with(TAG_PREFIX))
}

#[cfg(all(test, feature = "service", feature = "cli"))]
mod tests {
    use super::*;
    use crate::{
        config::Config, members::Log, node::{Discovery, Settings, start},
        orders::{Action, DeviceSettings, Founding, Hex32, KeepMode, Order, OrderMember, Passkey, SignedOrder, consume_order, service_pool_id,
            testing::{assertion, passkey}},
        service::{PinnedPasskeys, StoredLink, pools},
    };

    fn scratch() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("puddle-control-{:x}", rand::random::<u64>()))
    }

    async fn running(home: &std::path::Path) -> std::sync::Arc<Core> {
        let set = Settings::new(home.to_owned(), crate::layout::work(home).unwrap(), iroh::RelayMode::Disabled, Discovery::default(), Default::default());
        let (_tx, mut stop) = tokio::sync::watch::channel(false);
        start(Config::load_with(home, None).unwrap(), set, &mut stop).await.unwrap().unwrap()
    }

    async fn end(core: std::sync::Arc<Core>) {
        core.stop(std::time::Instant::now() + std::time::Duration::from_secs(2)).await;
    }

    fn sign(pool: Option<EndpointId>, executor: EndpointId, action: Action, issued_ms: u64) -> SignedOrder {
        let (key, signing) = passkey(7);
        let order = Order { version: 1, org_id: key.org_id.clone(), pool_id: pool.map_or("00".repeat(32), |p| service_pool_id(&p)),
            executor, action, id: Hex32(rand::random()), issued_ms, expires_ms: issued_ms + 60_000 };
        SignedOrder { assertion: assertion(&order, &key, &signing), order }
    }

    /// The service named the pinned passkeys, so they are nobody's in a pool made here.
    #[tokio::test]
    async fn a_pinned_passkey_decides_nothing_in_another_pool() {
        let base = scratch();
        let home = base.join("pools/old");
        let root = SecretKey::generate();
        let (a, b) = (Config::new(root.public(), "old".into(), "a".into()), Config::new(root.public(), "old".into(), "b".into()));
        let (mut log, _) = Log::create(&root, a.as_device(), now_ms()).unwrap();
        log.add(&a.key(), b.as_device(), Role::Editor, now_ms()).unwrap();
        a.init(&home, &log).unwrap();
        let key: Passkey = passkey(7).0;
        let link = StoredLink { url: "https://console.example".into(), machine_id: "01".repeat(16), name: None, token: Some("t".into()),
            last_report: None, ended: false, join_key: None, accepted: vec![], pinned: Some(PinnedPasskeys { org_id: key.org_id.clone(), at_ms: 1, passkeys: vec![key] }) };
        std::fs::write(base.join("service.json"), serde_json::to_vec(&link).unwrap()).unwrap();
        let core = running(&home).await;
        let s = sign(Some(root.public()), a.key().public(), Action::RemoveDevice { device: b.key().public() }, now_ms());
        assert!(core.run_order(&s.order, &s.assertion).is_err());
        assert!(!core.members.read().unwrap().view.removed.contains(&b.key().public()));
        end(core).await;
        std::fs::remove_dir_all(base).unwrap();
    }

    /// Stopped after the order was written down, and asked again only after it expired.
    #[tokio::test]
    async fn an_order_that_was_cut_off_is_finished_after_it_expired() {
        let home = scratch();
        let root = SecretKey::generate();
        let (a, c, d) = (Config::new(root.public(), "p".into(), "a".into()), Config::new(root.public(), "p".into(), "c".into()),
            Config::new(root.public(), "p".into(), "d".into()));
        let member = |c: &Config| OrderMember { device: c.key().public(), seal_key: Hex32(c.seal().public()),
            settings: DeviceSettings { keep: KeepMode::Used, limit: None, mount: false } };
        let me = a.key().public();
        let long_ago = now_ms() - 3_600_000;
        let create = sign(None, me, Action::CreatePool { name: "p".into(), copies: None, members: vec![member(&a)] }, long_ago);
        let (mut log, _) = Log::found(&root, &a.as_device(), Founding { passkeys: vec![passkey(7).0], create }, long_ago).unwrap();
        let add = sign(Some(root.public()), me, Action::AddDevices { members: vec![member(&c)] }, long_ago);
        let ring = log.view().unlock(&me, &a.seal());
        log.carry_out(&a.key(), add.clone(), &ring, long_ago).unwrap();
        a.init(&home, &log).unwrap();
        let core = running(&home).await;
        let timed = sign(Some(root.public()), me, Action::SetCacheDays { device: me, days: 7 }, now_ms());
        let mut altered = timed.order.clone();
        altered.action = Action::SetCacheDays { device: me, days: 1 };
        assert!(core.run_order(&altered, &timed.assertion).is_err());
        assert_eq!(core.status().cache_days, 0);
        core.run_order(&timed.order, &timed.assertion).unwrap();
        assert_eq!(core.status().cache_days, 7);
        let report = crate::service::build_report_from_snapshots(&[core.service_snapshot()]);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["pools"][0]["settings"]["cache_days"], 7);
        assert_eq!(serde_json::from_value::<crate::service::ReportRequest>(json).unwrap(), report);
        assert!(!core.members.read().unwrap().log.has_order(&timed.order));
        assert_eq!(core.run_order(&timed.order, &timed.assertion).unwrap(), "This was done before");
        // Every file here, by the same mark as `puddle keep .`, and still not counted as a copy.
        let offline = |on, at| sign(Some(root.public()), me, Action::SetOffline { device: me, on }, at);
        let on = offline(true, now_ms());
        let mut altered = on.order.clone();
        altered.action = Action::SetOffline { device: me, on: false };
        assert!(core.run_order(&altered, &on.assertion).is_err());
        assert_eq!(core.service_snapshot().settings.unwrap().offline, Some(false));
        core.run_order(&on.order, &on.assertion).unwrap();
        assert_eq!(core.service_snapshot().settings.unwrap().offline, Some(true));
        assert_eq!(std::fs::read(home.join("keep.json")).unwrap(), br#"[""]"#);
        assert!(!core.members.read().unwrap().view.keeps_copies(&me) && core.set.uncounted());
        assert!(!core.members.read().unwrap().log.has_order(&on.order));
        assert_eq!(core.run_order(&on.order, &on.assertion).unwrap(), "This was done before");
        core.mark("", true).await.unwrap();
        assert!(core.run_order(&on.order, &on.assertion).is_err(), "undone here since, so an old order must not bring it back");
        let off = offline(false, now_ms() + 1);
        core.run_order(&off.order, &off.assertion).unwrap();
        assert_eq!(core.service_snapshot().settings.unwrap().offline, Some(false));
        assert!(pools::due(&home).is_empty());
        core.run_order(&add.order, &add.assertion).unwrap();
        assert_eq!(pools::due(&home), [add.order.id]);
        assert_eq!(core.run_order(&add.order, &add.assertion).unwrap(), "This was done before");
        // One that never began stays refused, and so does one that was used up without a trace.
        let late = sign(Some(root.public()), me, Action::AddDevices { members: vec![member(&d)] }, long_ago);
        assert!(core.run_order(&late.order, &late.assertion).is_err());
        let used = sign(Some(root.public()), me, Action::AddDevices { members: vec![member(&d)] }, now_ms());
        consume_order(&home, &used.order).unwrap();
        assert!(core.run_order(&used.order, &used.assertion).is_err());
        assert!(core.members.read().unwrap().view.role(&d.key().public()).is_none());
        // Marked, but stopped before it was written down: nobody has to be told.
        let list = core.command(Request::Welcomes { order: late.order.id }).await.unwrap();
        assert_eq!(list, json!([]));
        end(core).await;
        std::fs::remove_dir_all(home).unwrap();
    }

    /// The service delivers an order again if the answer to the first time was lost.
    #[tokio::test]
    async fn an_order_delivered_again_is_done_while_it_holds_and_refused_once_it_would_change_something() {
        let home = scratch();
        let root = SecretKey::generate();
        let a = Config::new(root.public(), "p".into(), "a".into());
        let me = a.key().public();
        let member = OrderMember { device: me, seal_key: Hex32(a.seal().public()),
            settings: DeviceSettings { keep: KeepMode::Used, limit: None, mount: false } };
        let create = sign(None, me, Action::CreatePool { name: "p".into(), copies: None, members: vec![member] }, now_ms());
        let (log, _) = Log::found(&root, &a.as_device(), Founding { passkeys: vec![passkey(7).0], create }, now_ms()).unwrap();
        a.init(&home, &log).unwrap();
        let core = running(&home).await;
        let state = |core: &Core| {
            let m = core.members.read().unwrap();
            (m.view.replicas(), m.view.keep(), core.status().cache_days, m.log.ops().len())
        };
        let now = now_ms();
        let orders = |n: u64, copies: [u8; 2], history: [u32; 2], days: u32| [
            sign(Some(root.public()), me, Action::SetCopies { previous: copies[0], copies: copies[1] }, now + n),
            sign(Some(root.public()), me, Action::SetHistory { previous: history[0], days: history[1] }, now + n),
            sign(Some(root.public()), me, Action::SetCacheDays { device: me, days }, now + n),
        ];
        let (first, second) = (orders(0, [2, 3], [90, 30], 7), orders(1, [3, 4], [30, 365], 1));
        for s in &first { core.run_order(&s.order, &s.assertion).unwrap(); }
        let before = state(&core);
        for s in &first {
            assert_eq!(core.run_order(&s.order, &s.assertion).unwrap(), "This was done before");
            // Another order under the same ID, or one that nobody approved, is not that order.
            let mut forged = s.order.clone();
            forged.expires_ms += 1;
            assert!(core.run_order(&forged, &s.assertion).is_err());
        }
        assert!(state(&core) == before);
        for s in &second { core.run_order(&s.order, &s.assertion).unwrap(); }
        let after = state(&core);
        for s in &first { assert!(core.run_order(&s.order, &s.assertion).is_err(), "{:?}", s.order.action); }
        assert!(state(&core) == after && after != before);
        // Delivered again only after it expired.
        let late = sign(Some(root.public()), me, Action::SetCopies { previous: 2, copies: 4 }, now - 3_600_000);
        assert!(core.run_order(&late.order, &late.assertion).is_err());
        std::fs::remove_file(home.join("orders-used.bin")).unwrap();
        consume_order(&home, &late.order).unwrap();
        assert_eq!(core.run_order(&late.order, &late.assertion).unwrap(), "This was done before");
        end(core).await;
        std::fs::remove_dir_all(home).unwrap();
    }

    /// Its member log never says so, as what it writes there does not count.
    #[tokio::test]
    async fn a_backup_server_takes_an_order_for_its_space_limit_and_no_other() {
        let home = scratch();
        let root = SecretKey::generate();
        let config = |name: &str| Config::new(root.public(), "p".into(), name.into());
        let (a, b) = (config("a"), config("backup"));
        let (by, me, now) = (a.key().public(), b.key().public(), now_ms());
        let settings = |keep, limit, mount| DeviceSettings { keep, limit, mount };
        let member = |c: &Config, settings| OrderMember { device: c.key().public(), seal_key: Hex32(c.seal().public()), settings };
        let create = sign(None, by, Action::CreatePool { name: "p".into(), copies: None,
            members: vec![member(&a, settings(KeepMode::Used, None, false))] }, now);
        let (mut log, _) = Log::found(&root, &a.as_device(), Founding { passkeys: vec![passkey(7).0], create }, now).unwrap();
        let add = sign(Some(root.public()), by, Action::AddBackups { members: vec![member(&b, settings(KeepMode::All, None, false))] }, now);
        let ring = log.view().unlock(&by, &a.seal());
        log.carry_out(&a.key(), add, &ring, now).unwrap();
        b.init(&home, &log).unwrap();
        let core = running(&home).await;
        assert!(core.role() == Some(Role::Storage) && core.pool_key().is_none());
        let limit = |bytes, at| sign(Some(root.public()), me, Action::SetDevice { device: me, settings: settings(KeepMode::All, bytes, false) }, now + at);
        let (first, second) = (limit(Some(5 << 30), 0), limit(None, 1));
        let mut forged = first.clone();
        forged.order.action = Action::SetDevice { device: me, settings: settings(KeepMode::All, Some(1), false) };
        assert!(core.run_order(&forged.order, &forged.assertion).is_err());
        core.run_order(&first.order, &first.assertion).unwrap();
        assert_eq!(core.status().cache_limit, 5 << 30);
        assert_eq!(core.run_order(&first.order, &first.assertion).unwrap(), DONE_BEFORE);
        core.run_order(&second.order, &second.assertion).unwrap();
        assert!(core.set.whole_disk() && core.service_snapshot().settings.unwrap().settings.limit.is_none());
        assert!(core.run_order(&first.order, &first.assertion).is_err(), "an old order must not undo a newer one");
        // Nothing that makes it more than that, and nothing that needs the key.
        let saved = std::fs::read(home.join("settings.json")).unwrap();
        for action in [Action::SetDevice { device: me, settings: settings(KeepMode::All, None, true) },
            Action::SetDevice { device: me, settings: settings(KeepMode::Used, None, false) },
            Action::SetCacheDays { device: me, days: 1 }, Action::SetOffline { device: me, on: true },
            Action::SetFallback { device: me, on: true },
            Action::SetCopies { previous: 2, copies: 1 }, Action::SetHistory { previous: 90, days: 1 }, Action::RemoveDevice { device: by },
            Action::AddDevices { members: vec![member(&config("x"), settings(KeepMode::Used, None, false))] }]
        {
            let s = sign(Some(root.public()), me, action, now + 2);
            assert!(core.run_order(&s.order, &s.assertion).is_err(), "{:?}", s.order.action);
        }
        assert_eq!(std::fs::read(home.join("settings.json")).unwrap(), saved);
        assert_eq!(core.members.read().unwrap().log.ops().len(), log.ops().len());
        end(core).await;
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn a_computer_order_pauses_deletions_also_over_a_restart() {
        let home = scratch();
        let root = SecretKey::generate();
        let a = Config::new(root.public(), "p".into(), "a".into());
        let me = a.key().public();
        let member = OrderMember { device: me, seal_key: Hex32(a.seal().public()),
            settings: DeviceSettings { keep: KeepMode::All, limit: None, mount: true } };
        let create = sign(None, me, Action::CreatePool { name: "p".into(), copies: None, members: vec![member] }, now_ms());
        let (log, _) = Log::found(&root, &a.as_device(), Founding { passkeys: vec![passkey(7).0], create }, now_ms()).unwrap();
        a.init(&home, &log).unwrap();
        let core = running(&home).await;
        assert_eq!(core.service_snapshot().settings.unwrap().fallback, Some(false));
        assert!(core.tier_settled(core.set.fallback(), &core.storage_ids()), "a device that never was a computer has nothing to tell");
        let now = now_ms();
        let order = |on, n| sign(Some(root.public()), me, Action::SetFallback { device: me, on }, now + n);
        let on = order(true, 0);
        let mut altered = on.order.clone();
        altered.action = Action::SetFallback { device: me, on: false };
        assert!(core.run_order(&altered, &on.assertion).is_err());
        // For another device, even if signed as such.
        let other = SecretKey::generate().public();
        let mut wrong = order(true, 1);
        wrong.order.action = Action::SetFallback { device: other, on: true };
        assert!(core.run_order(&wrong.order, &wrong.assertion).is_err());
        core.run_order(&on.order, &on.assertion).unwrap();
        assert_eq!(core.service_snapshot().settings.unwrap().fallback, Some(true));
        assert!(core.status().fallback && !core.tier_settled(core.set.fallback(), &core.storage_ids()));
        assert_eq!(core.run_order(&on.order, &on.assertion).unwrap(), "This was done before");
        // Stopped before anyone heard of it: the new run waits again.
        end(core).await;
        let core = running(&home).await;
        assert!(core.set.fallback() && !core.tier_settled(core.set.fallback(), &core.storage_ids()));
        let heard_long_ago = |core: &Core, tier| {
            let mut told = core.told.lock().unwrap();
            *told = Default::default();
            told.announced(Some(tier), Instant::now().checked_sub(3 * crate::node::NOT_COUNTED_AFTER).unwrap());
        };
        heard_long_ago(&core, true);
        assert!(core.tier_settled(core.set.fallback(), &core.storage_ids()));
        assert_eq!(crate::settings::load(&home).unwrap().fallback_pending, Some(false));
        let off = order(false, 2);
        core.run_order(&off.order, &off.assertion).unwrap();
        assert!(!core.tier_settled(core.set.fallback(), &core.storage_ids()), "a change back takes as long");
        assert!(core.run_order(&on.order, &on.assertion).is_err(), "an old order must not bring it back");
        end(core).await;
        let core = running(&home).await;
        assert!(!core.set.fallback() && !core.tier_settled(core.set.fallback(), &core.storage_ids()));
        heard_long_ago(&core, false);
        assert!(core.tier_settled(core.set.fallback(), &core.storage_ids()));
        end(core).await;
        std::fs::remove_dir_all(home).unwrap();
    }

    #[tokio::test]
    async fn an_admins_own_orders_delivered_again_are_done_while_they_hold() {
        let home = scratch();
        let root = SecretKey::generate();
        let (a, b) = (Config::new(root.public(), "p".into(), "a".into()), Config::new(root.public(), "p".into(), "b".into()));
        let (mut log, _) = Log::create(&root, a.as_device(), now_ms()).unwrap();
        log.add(&a.key(), b.as_device(), Role::Editor, now_ms()).unwrap();
        a.init(&home, &log).unwrap();
        crate::orders::Registry::add(&home, passkey(7).0).unwrap();
        let core = running(&home).await;
        let (me, now) = (a.key().public(), now_ms());
        let order = |action, n| sign(Some(root.public()), me, action, now + n);
        let limit = order(Action::SetStorageLimit { device: me, bytes: 1 << 30 }, 0);
        let mode = order(Action::SetOffload { device: me, mode: crate::orders::OffloadMode::Recent }, 0);
        let remove = order(Action::RemoveDevice { device: b.key().public() }, 0);
        for _ in 0..2 {
            for s in [&limit, &mode, &remove] { core.run_order(&s.order, &s.assertion).unwrap(); }
        }
        assert!(core.members.read().unwrap().view.removed.contains(&b.key().public()));
        crate::settings::save(&home, crate::settings::Saved { cache: Some(5 << 30), offload: Some(false), ..Default::default() }).unwrap();
        for s in [&limit, &mode] { assert!(core.run_order(&s.order, &s.assertion).is_err()); }
        assert_eq!(crate::settings::load(&home).unwrap().cache, Some(5 << 30));
        core.run_order(&remove.order, &remove.assertion).unwrap();
        end(core).await;
        std::fs::remove_dir_all(home).unwrap();
    }
}
