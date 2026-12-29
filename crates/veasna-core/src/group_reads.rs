//! How far each group was read, on all of the account's devices (PROTOCOL §7.2.2). Reading a group
//! here tells the other own devices with a note; taking such a note never sends anything. The marks
//! also travel in the history sync (§7.2.1), for a device that missed a note.

use crate::{Core, Error, Event, Result};
use rusqlite::params;
use veasna_proto::body::Body;
use veasna_proto::group_sync::{GroupRead, MAX_READS};
use veasna_proto::identity::{DeviceCert, PublicKey};

/// Messages and marks dated further ahead than this don't count (§12).
pub(crate) const MAX_AHEAD_MS: i64 = 10 * 60_000;
/// At most one note in this time, with the latest mark of each group.
const EVERY_MS: i64 = 10_000;
const META_SENT: &str = "group_reads_sent_ms";

/// A mark that waits for its note.
struct Mark {
    uid: Vec<u8>,
    read_ms: i64,
}

impl Core {
    /// Marks a group read on this device up to the time `until_ms` of an incoming message, for the next
    /// note to our other devices. Members are told nothing (§4.8.3). A message dated far ahead doesn't
    /// count: a mark for it would hide everything after it.
    pub(crate) fn mark_group_read(&mut self, uid: &[u8; 32], until_ms: i64, now_ms: i64) -> Result<bool> {
        let newest: Option<i64> = self.store.db.query_row(
            "SELECT max(hlc_ms) FROM messages WHERE conv = ?1 AND outgoing = 0 AND hlc_ms <= ?2",
            params![&uid[..], until_ms.min(now_ms + MAX_AHEAD_MS)],
            |r| r.get(0),
        )?;
        let Some(newest) = newest else { return Ok(false) };
        // An earlier version may have stored a mark far ahead: that one goes back.
        let n = self.store.db.execute(
            "UPDATE groups SET my_read_ms = ?2, read_here_ms = ?2, read_at_ms = ?4
             WHERE uid = ?1 AND (my_read_ms < ?2 OR my_read_ms > ?3)",
            params![&uid[..], newest, now_ms + MAX_AHEAD_MS, now_ms],
        )?;
        Ok(n > 0)
    }

    /// What our other devices hear of a mark: never a time later than this device's clock. Then it
    /// is the newest message up to now, and 0 when there is none.
    pub(crate) fn mark_to_tell(&self, uid: &[u8], read_ms: i64, now_ms: i64) -> Result<i64> {
        if read_ms <= now_ms {
            return Ok(read_ms.max(0));
        }
        Ok(self.store.db.query_row(
            "SELECT coalesce(max(hlc_ms), 0) FROM messages WHERE conv = ?1 AND outgoing = 0 AND hlc_ms <= ?2",
            params![uid, now_ms],
            |r| r.get(0),
        )?)
    }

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

    /// Takes the read marks of a note or of a sync from another own device.
    pub(crate) fn take_group_marks(
        &self,
        marks: impl Iterator<Item = ([u8; 32], i64)>,
        now_ms: i64,
    ) -> Result<Event> {
        let mut groups_hex = Vec::new();
        for (uid, read_ms) in marks {
            if self.take_group_read(&uid, read_ms, now_ms)? {
                groups_hex.push(hex::encode(uid));
            }
        }
        Ok(if groups_hex.is_empty() { Event::Ignored } else { Event::GroupsRead { groups_hex } })
    }

    /// A `group_reads` note from another own device, if this one takes groups from it (§7.2.3).
    pub(crate) fn take_group_reads(
        &self,
        reads: &[GroupRead],
        from: &PublicKey,
        now_ms: i64,
    ) -> Result<Event> {
        if !self.takes_groups_from(from)? {
            return Ok(Event::Ignored);
        }
        let marks = reads.iter().take(MAX_READS).filter_map(|r| Some((r.uid().ok()?, r.read_ms)));
        self.take_group_marks(marks, now_ms)
    }

    /// Tells our other devices that may have groups (§7.2.3) what was read here since the last note,
    /// at most every 10 s. The marks count as sent in the same step that queues the note, so a restart
    /// neither loses nor repeats it. Returns whether a note was queued; it sends nothing when nothing was read.
    pub fn send_group_reads(&mut self, now_ms: i64) -> Result<bool> {
        let last = self.store_meta_i64(META_SENT)?;
        if last != 0 && now_ms >= last && now_ms - last < EVERY_MS {
            return Ok(false);
        }
        let mut marks = self.marks_to_send(now_ms)?;
        if marks.is_empty() || self.removed()? {
            return Ok(false);
        }
        let on = self.group_devices()?;
        let mut devices = self.own_others(now_ms)?;
        devices.retain(|c| on.contains(&c.device_sign_pub));
        if devices.is_empty() {
            // Nobody to tell. A device approved later gets the marks with the groups (§7.2.1).
            self.marks_sent(&marks)?;
            return Ok(false);
        }
        let env = loop {
            match self.seal_own(&reads_note(&marks), &devices, false, now_ms) {
                Ok(env) => break env,
                // The rest goes with the next note.
                Err(Error::Protocol(veasna_proto::Error::TooLarge)) if marks.len() > 1 => {
                    marks.truncate(marks.len() / 2);
                }
                Err(e) => return Err(e),
            }
        };
        let tx = self.store.db.unchecked_transaction()?;
        self.queue_own(&env, &devices, now_ms)?;
        self.marks_sent(&marks)?;
        self.set_store_meta_i64(META_SENT, now_ms)?;
        tx.commit()?;
        Ok(true)
    }

    /// The marks set here that no note had yet, at most one note full, the oldest first.
    fn marks_to_send(&self, now_ms: i64) -> Result<Vec<Mark>> {
        let rows: Vec<(Vec<u8>, i64, i64, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT uid, read_here_ms, read_at_ms, read_sent_ms FROM groups WHERE read_here_ms > read_sent_ms
                 ORDER BY read_here_ms, uid",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut out = Vec::new();
        for (uid, here_ms, at_ms, sent_ms) in rows {
            // While the mark is ahead of the clock: up to when it was read, so that a message that
            // came since doesn't make another note.
            let until_ms = if here_ms <= now_ms { now_ms } else { at_ms.min(now_ms) };
            let read_ms = self.mark_to_tell(&uid, here_ms, until_ms)?;
            if read_ms > sent_ms {
                out.push(Mark { uid, read_ms });
            }
            if out.len() == MAX_READS {
                break;
            }
        }
        Ok(out)
    }

    fn marks_sent(&self, marks: &[Mark]) -> Result<()> {
        for m in marks {
            self.store
                .db
                .execute("UPDATE groups SET read_sent_ms = ?2 WHERE uid = ?1", params![m.uid, m.read_ms])?;
        }
        Ok(())
    }

    /// The other devices of this account that aren't removed.
    pub(crate) fn own_others(&self, now_ms: i64) -> Result<Vec<DeviceCert>> {
        let me = self.cert().device_sign_pub;
        Ok(self.devices_of(&self.root(), now_ms)?.into_iter().filter(|c| c.device_sign_pub != me).collect())
    }
}

fn reads_note(marks: &[Mark]) -> Body {
    let reads: Vec<GroupRead> =
        marks.iter().map(|m| GroupRead { group_uid_hex: hex::encode(&m.uid), read_ms: m.read_ms }).collect();
    Body::note(|b| b.group_reads = Some(reads))
}
