//! ActiveSync state in SQLite (tables `eas_*`, additive): sync keys, what each device holds, the last Sync response and per-device settings.
//! Every function is scoped by (account, device): a device can only ever read or write its own rows.

use crate::store::{Result, Store, now};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;

/// Devices one account may register; a new one over the cap answers status 177.
pub const MAX_DEVICES: i64 = 25;

pub struct Row {
    pub key: i64,
    pub state: String,
    /// The mail age filter the device last asked for (0 = all); Ping must judge "pending" by the same window.
    pub filter: u8,
}

pub fn row(s: &Store, acct: u32, dev: &str, folder: &str) -> Result<Option<Row>> {
    s.read(|c| {
        Ok(c.query_row(
            "SELECT key, state, filter FROM eas_sync WHERE account_id=? AND device_id=? AND folder=?",
            params![acct, dev, folder],
            |r| Ok(Row { key: r.get(0)?, state: r.get(1)?, filter: r.get::<_, i64>(2)? as u8 }),
        )
        .optional()?)
    })
}

pub fn put_row(
    s: &Store,
    acct: u32,
    dev: &str,
    folder: &str,
    key: i64,
    state: &str,
    filter: u8,
) -> Result<()> {
    s.read(|c| {
        c.execute(
            "INSERT INTO eas_sync (account_id, device_id, folder, key, state, filter, updated) VALUES (?,?,?,?,?,?,?)
             ON CONFLICT (account_id, device_id, folder) DO UPDATE SET key=excluded.key, state=excluded.state, filter=excluded.filter, updated=excluded.updated",
            params![acct, dev, folder, key, state, filter, now()],
        )?;
        Ok(())
    })
}

/// Forget a folder's key and what the device holds of it (a full resync starts from nothing). The stored response goes too: its keys are void.
pub fn drop_folder(s: &Store, acct: u32, dev: &str, folder: &str) -> Result<()> {
    s.read(|c| {
        for t in ["eas_sync", "eas_view"] {
            c.execute(
                &format!("DELETE FROM {t} WHERE account_id=? AND device_id=? AND folder=?"),
                params![acct, dev, folder],
            )?;
        }
        c.execute(
            "DELETE FROM eas_replay WHERE account_id=? AND device_id=?",
            params![acct, dev],
        )?;
        Ok(())
    })
}

pub fn view(s: &Store, acct: u32, dev: &str, folder: &str) -> Result<HashSet<String>> {
    s.read(|c| {
        let mut st =
            c.prepare("SELECT item FROM eas_view WHERE account_id=? AND device_id=? AND folder=?")?;
        let rows = st.query_map(params![acct, dev, folder], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    })
}

pub fn view_add(s: &Store, acct: u32, dev: &str, folder: &str, items: &[String]) -> Result<()> {
    s.read(|c| {
        let mut st = c.prepare(
            "INSERT OR IGNORE INTO eas_view (account_id, device_id, folder, item) VALUES (?,?,?,?)",
        )?;
        for i in items {
            st.execute(params![acct, dev, folder, i])?;
        }
        Ok(())
    })
}

pub fn view_remove(s: &Store, acct: u32, dev: &str, folder: &str, items: &[String]) -> Result<()> {
    s.read(|c| {
        let mut st = c.prepare(
            "DELETE FROM eas_view WHERE account_id=? AND device_id=? AND folder=? AND item=?",
        )?;
        for i in items {
            st.execute(params![acct, dev, folder, i])?;
        }
        Ok(())
    })
}

pub fn replay(s: &Store, acct: u32, dev: &str, req: &str) -> Result<Option<Vec<u8>>> {
    s.read(|c| {
        Ok(c.query_row(
            "SELECT response FROM eas_replay WHERE account_id=? AND device_id=? AND req=?",
            params![acct, dev, req],
            |r| r.get(0),
        )
        .optional()?)
    })
}

pub fn put_replay(s: &Store, acct: u32, dev: &str, req: &str, response: &[u8]) -> Result<()> {
    s.read(|c| {
        c.execute(
            "INSERT INTO eas_replay (account_id, device_id, req, response, updated) VALUES (?,?,?,?,?)
             ON CONFLICT (account_id, device_id) DO UPDATE SET req=excluded.req, response=excluded.response, updated=excluded.updated",
            params![acct, dev, req, response, now()],
        )?;
        Ok(())
    })
}

/// Note a request from a device. Err(()) when the account is at its device limit and this one is new.
pub fn touch_device(s: &Store, acct: u32, dev: &str, ty: &str) -> Result<bool> {
    s.read(|c| {
        let known: bool = c.query_row("SELECT EXISTS(SELECT 1 FROM eas_device WHERE account_id=? AND device_id=?)", params![acct, dev], |r| r.get(0))?;
        if !known {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM eas_device WHERE account_id=?", [acct], |r| r.get(0))?;
            if n >= MAX_DEVICES {
                return Ok(false);
            }
            c.execute("INSERT INTO eas_device (account_id, device_id, device_type, first_seen, last_seen) VALUES (?,?,?,?,?)", params![acct, dev, ty, now(), now()])?;
        } else {
            c.execute("UPDATE eas_device SET last_seen=? WHERE account_id=? AND device_id=?", params![now(), acct, dev])?;
        }
        Ok(true)
    })
}

/// (heartbeat seconds, collection ids) the device last pinged with; an empty Ping repeats them.
pub fn ping_settings(s: &Store, acct: u32, dev: &str) -> Result<(u32, Vec<String>)> {
    s.read(|c| {
        let (hb, folders): (i64, String) = c
            .query_row(
                "SELECT heartbeat, ping_folders FROM eas_device WHERE account_id=? AND device_id=?",
                params![acct, dev],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or_default();
        Ok((
            hb.max(0) as u32,
            folders
                .split(',')
                .filter(|f| !f.is_empty())
                .map(String::from)
                .collect(),
        ))
    })
}

pub fn set_ping_settings(
    s: &Store,
    acct: u32,
    dev: &str,
    heartbeat: u32,
    folders: &[String],
) -> Result<()> {
    s.read(|c| {
        c.execute(
            "UPDATE eas_device SET heartbeat=?, ping_folders=? WHERE account_id=? AND device_id=?",
            params![heartbeat, folders.join(","), acct, dev],
        )?;
        Ok(())
    })
}
