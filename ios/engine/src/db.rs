// SPDX-License-Identifier: MPL-2.0
//! Opens the small databases that the app and its Files extension share. Every call opens
//! and closes its own connection: iOS kills an app that is suspended with a file locked.
use rusqlite::{Connection, OpenFlags, limits::Limit};
use std::{path::Path, time::Duration};

pub(crate) fn open(path: &Path, create: bool) -> rusqlite::Result<Connection> {
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create { flags |= OpenFlags::SQLITE_OPEN_CREATE }
    let db = Connection::open_with_flags(path, flags)?;
    db.busy_timeout(Duration::from_secs(2))?;
    db.set_limit(Limit::SQLITE_LIMIT_LENGTH, 1 << 20)?;
    db.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
    db.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA temp_store=MEMORY; PRAGMA mmap_size=0;
        PRAGMA cache_size=-512; PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;")?;
    Ok(db)
}
