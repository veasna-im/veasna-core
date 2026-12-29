//! How far each group was read, on all of the account's devices (PROTOCOL §7.2.1).

use crate::{Core, Result};
use rusqlite::params;

/// A mark dated further ahead than this is ignored (§12).
const MAX_AHEAD_MS: i64 = 10 * 60_000;

impl Core {
    /// Takes a read mark from another device of the account: only forward, and only for a group
    /// known here. True when it moved. Sends nothing.
    pub(crate) fn take_group_read(&self, uid: &[u8; 32], read_ms: i64, now_ms: i64) -> Result<bool> {
        if read_ms > now_ms + MAX_AHEAD_MS {
            return Ok(false);
        }
        let n = self.store.db.execute(
            "UPDATE groups SET my_read_ms = ?2 WHERE uid = ?1 AND my_read_ms < ?2",
            params![&uid[..], read_ms],
        )?;
        Ok(n > 0)
    }
}
