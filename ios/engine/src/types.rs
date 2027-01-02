// SPDX-License-Identifier: MPL-2.0
use puddle::{embedded::Problem, files};
use std::fmt;

#[derive(Debug, Clone, PartialEq, uniffi::Error)]
pub enum EngineError {
    NotFound, Exists, IsFolder, NotFolder, NotEmpty, ReadOnly, DeletesPaused,
    Unavailable, NoSpace, BadName, AlreadyRunning, NotRunning, BadInvite,
    ExpiredInvite, StorageInvite, KeysMissing, Cancelled, Failed,
    NotMember, Damaged,
    /// Changes from the Files app are not in the pool yet.
    Waiting,
    /// A change from the Files app cannot be read, and the others wait behind it.
    ChangeDamaged,
    /// The copies on this device of some files are damaged, so they cannot be saved. Has some of
    /// their names.
    Unsaved { files: u64, names: Vec<String> },
    UnsafeLeave { only_here: u64, last_copies: u64, unindexed: u64, recovery: bool },
    Other { message: String },
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for EngineError {}

pub(crate) type Result<T> = std::result::Result<T, EngineError>;

impl EngineError {
    pub(crate) fn other(message: &str) -> Self { Self::Other { message: message.into() } }
}

impl From<files::Error> for EngineError {
    fn from(e: files::Error) -> Self {
        use files::Error::*;
        match e {
            NotFound => Self::NotFound, Exists => Self::Exists, IsFolder => Self::IsFolder,
            NotFolder => Self::NotFolder, NotEmpty => Self::NotEmpty, ReadOnly => Self::ReadOnly,
            DeletesPaused => Self::DeletesPaused, Unavailable => Self::Unavailable,
            NoSpace => Self::NoSpace, BadName => Self::BadName,
            Io(_) | CrossDevice | OverwritesPaused => Self::other("File operation failed"),
        }
    }
}

// Never include the underlying message, path, peer reply or callback error. Only `Unsaved` has
// names of files, which the user has to decide about.
impl From<anyhow::Error> for EngineError {
    fn from(error: anyhow::Error) -> Self {
        if error.is::<puddle::MissingKeys>() { return Self::KeysMissing }
        if let Some(e) = error.downcast_ref::<Problem>() {
            return match e.clone() {
                Problem::AlreadyRunning => Self::AlreadyRunning,
                Problem::NotRunning => Self::NotRunning,
                Problem::BadInvite => Self::BadInvite,
                Problem::StorageInvite => Self::StorageInvite,
                Problem::ExpiredInvite => Self::ExpiredInvite,
                Problem::Exists => Self::Exists,
                Problem::BadName => Self::BadName,
                Problem::Unavailable => Self::Unavailable,
                Problem::NotMember => Self::NotMember,
                Problem::NoSpace => Self::NoSpace,
                Problem::Cancelled => Self::Cancelled,
                Problem::Damaged => Self::Damaged,
                Problem::TooLarge => Self::other("This file is too large to fetch while the app is closed. Open the app to get it."),
                Problem::Unsaved { files, names } => Self::Unsaved { files: files as u64, names },
                Problem::UnsafeLeave { only_here, last_copies, unindexed, recovery } => Self::UnsafeLeave {
                    only_here: only_here as u64, last_copies: last_copies as u64, unindexed: unindexed as u64, recovery,
                },
            }
        }
        if let Ok(io) = error.downcast::<std::io::Error>() { return files::Error::from(io).into() }
        Self::other("Pool operation failed")
    }
}

#[derive(uniffi::Enum, PartialEq, Debug)]
pub enum PoolState { Starting, Running, Stopping, Stopped, Leaving, Failed }

#[derive(uniffi::Record)]
pub struct PoolInfo {
    pub name: String,
    pub state: PoolState,
}

#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct PoolAddress {
    pub name: String,
    pub pool: String,
    pub admin: String,
}

#[derive(uniffi::Enum, PartialEq, Debug, Copy, Clone)]
pub enum Role { Admin, Editor, Reader, Storage }

impl From<puddle::Role> for Role {
    fn from(role: puddle::Role) -> Self {
        match role {
            puddle::Role::Admin => Self::Admin, puddle::Role::Editor => Self::Editor,
            puddle::Role::Reader => Self::Reader, puddle::Role::Storage => Self::Storage,
        }
    }
}

impl From<Role> for puddle::Role {
    fn from(role: Role) -> Self {
        match role {
            Role::Admin => Self::Admin, Role::Editor => Self::Editor,
            Role::Reader => Self::Reader, Role::Storage => Self::Storage,
        }
    }
}

#[derive(uniffi::Record)]
pub struct PoolStatus {
    pub name: String, pub device: String, pub id: String, pub role: Option<Role>,
    pub waiting: bool, pub files: u64, pub conflicts: u64, pub shared: u64,
    pub only_here: u64, pub only_here_bytes: u64, pub last_copies: u64, pub unindexed: u64,
    pub unavailable: u64, pub cached: u64, pub cache_limit: u64, pub history_days: Option<u32>,
    pub used_bytes: u64, pub held_files: Option<u64>, pub needs_backup: Option<u64>,
    pub deletes_paused: Option<u64>, pub online_peers: u64, pub offload: bool,
    pub console_mount: Option<bool>,
}

#[derive(uniffi::Record)]
pub struct Member {
    pub id: String, pub name: String, pub role: Role, pub online: bool,
    pub this_device: bool, pub removable: bool, pub withheld: bool, pub files: u64,
}

#[derive(uniffi::Record, Debug)]
pub struct Entry {
    pub path: String, pub folder: bool, pub size: u64, pub modified_ms: u64,
    pub version: Option<Vec<u8>>, pub conflict: bool,
}

impl From<files::Entry> for Entry {
    fn from(e: files::Entry) -> Self {
        Self { path: e.path, folder: e.is_dir, size: e.size, modified_ms: e.modified_ms,
            version: e.version.map(Vec::from), conflict: e.is_conflict }
    }
}

#[derive(uniffi::Record)]
pub struct Revision {
    pub path: String, pub version: String, pub size: u64, pub modified_ms: u64, pub author: String,
    pub current: bool, pub replaced_ms: Option<u64>, pub replaced_by: Option<String>, pub deleted: bool,
}

#[derive(uniffi::Record)]
pub struct Backup { pub files: u64, pub backed_up: u64 }

#[derive(uniffi::Record)]
pub struct Deletions { pub paused: bool, pub count: u64 }

#[derive(uniffi::Record)]
pub struct UndoResult { pub restored: u64, pub skipped: u64 }

#[derive(uniffi::Record, Clone, Default)]
pub struct Progress { pub bytes: u64, pub total: u64 }

#[derive(uniffi::Enum, Debug, PartialEq)]
pub enum ImportResult {
    Published { version: Vec<u8> },
    Accepted { version: Vec<u8> },
    Cancelled,
}
