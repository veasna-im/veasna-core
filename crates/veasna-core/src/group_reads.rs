//! How far each group was read, on all of the account's devices (PROTOCOL §7.2.2). Reading a group
//! here tells the other own devices with a note; taking such a note never sends anything. The marks
//! also travel in the history sync (§7.2.1), for a device that missed a note.
//!
//! The note goes to the devices on this one's list (§7.2.3), and to one that approved this device
//! without being on the list: that one hears only of the groups whose key it was seen to hold.

use crate::{Core, Error, Event, Result, key32};
use rusqlite::params;
use std::collections::{BTreeMap, HashSet};
use veasna_proto::body::Body;
use veasna_proto::group_sync::{GroupList, GroupRead, MAX_GROUPS, MAX_READS};
use veasna_proto::identity::{DeviceCert, PublicKey};

/// Messages and marks dated further ahead than this don't count (§12).
pub(crate) const MAX_AHEAD_MS: i64 = 10 * 60_000;
/// At most one note in this time, with the latest mark of each group.
const EVERY_MS: i64 = 10_000;
const META_SENT: &str = "group_reads_sent_ms";

/// A mark that waits for its note.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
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

    /// Notes that an own device has a group. Only for one that isn't on our list: one on it gets every
    /// mark anyway.
    pub(crate) fn note_shared(&self, uid: &[u8; 32], device: &PublicKey) -> Result<()> {
        if !self.is_group_device(device)? {
            self.store.db.execute(
                "INSERT OR IGNORE INTO group_shared (uid, device) VALUES (?1, ?2)",
                params![&uid[..], &device[..]],
            )?;
        }
        Ok(())
    }

    /// Notes which groups of a list from an own device it has. Naming one isn't enough: the state held
    /// here has the account in it, and the entry has the same epoch and proves that the device holds its key.
    pub(crate) fn note_shared_list(&self, list: &[GroupList], device: &PublicKey) -> Result<()> {
        if self.is_group_device(device)? {
            return Ok(());
        }
        for l in list.iter().take(MAX_GROUPS) {
            let Ok(uid) = l.uid() else { continue };
            if l.left {
                self.store.db.execute(
                    "DELETE FROM group_shared WHERE uid = ?1 AND device = ?2",
                    params![&uid[..], &device[..]],
                )?;
                continue;
            }
            let Some(epoch) = self.epoch_as_member(&uid)? else { continue };
            let Some(key) = self.group_key(&uid, epoch)? else { continue };
            if l.epoch == epoch && l.proves(&key, &self.root(), device, &self.cert().device_sign_pub) {
                self.note_shared(&uid, device)?;
            }
        }
        Ok(())
    }

    /// The epoch of a group that the account is in now, by the state held here.
    fn epoch_as_member(&self, uid: &[u8; 32]) -> Result<Option<u64>> {
        let me = self.root();
        Ok(self.group_row(uid)?.filter(|g| !g.left && g.members.contains(&me)).map(|g| g.epoch))
    }

    /// Tells our other devices what was read here since the last notes: those that may have groups
    /// (§7.2.3), and those that approved this one, about the groups they have. One round of notes at most
    /// every 10 s, and one note for all that hear the same. The marks count as sent in the same step that
    /// queues the notes, so a restart neither loses nor repeats them. Returns whether one was queued; it
    /// sends nothing when nothing was read.
    pub fn send_group_reads(&mut self, now_ms: i64) -> Result<bool> {
        let last = self.store_meta_i64(META_SENT)?;
        if last != 0 && now_ms >= last && now_ms - last < EVERY_MS {
            return Ok(false);
        }
        let marks = self.marks_to_send(None, now_ms)?;
        let waiting = self.mark_devices()?;
        if (marks.is_empty() && waiting.is_empty()) || self.removed()? {
            return Ok(false);
        }
        let on = self.group_devices()?;
        let (listed, others): (Vec<_>, Vec<_>) =
            self.own_others(now_ms)?.into_iter().partition(|c| on.contains(&c.device_sign_pub));
        // On the list since, removed or expired: nothing waits for it here any more.
        for d in waiting.iter().filter(|d| !others.iter().any(|c| c.device_sign_pub == **d)) {
            self.store.db.execute("DELETE FROM group_shared WHERE device = ?1", params![&d[..]])?;
        }
        // By what they hear: nobody gets the id of a group that isn't meant for them.
        let mut notes: BTreeMap<Vec<Mark>, Vec<DeviceCert>> = BTreeMap::new();
        if listed.is_empty() {
            // Nobody on the list to tell. A device approved later gets the marks with the groups
            // (§7.2.1). What the others weren't told is kept for each of them.
            self.marks_sent(&marks)?;
        } else if !marks.is_empty() {
            notes.insert(marks, listed);
        }
        for c in others.into_iter().filter(|c| waiting.contains(&c.device_sign_pub)) {
            let marks = self.marks_to_send(Some(&c.device_sign_pub), now_ms)?;
            if !marks.is_empty() {
                notes.entry(marks).or_default().push(c);
            }
        }
        if notes.is_empty() {
            return Ok(false);
        }
        let mut sealed = Vec::with_capacity(notes.len());
        for (mut marks, devices) in notes {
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
            sealed.push((env, marks, devices));
        }
        let tx = self.store.db.unchecked_transaction()?;
        for (env, marks, devices) in &sealed {
            self.queue_own(env, devices, now_ms)?;
            for c in devices {
                if on.contains(&c.device_sign_pub) {
                    self.marks_sent(marks)?;
                } else {
                    self.marks_sent_to(&c.device_sign_pub, marks)?;
                }
            }
        }
        self.set_store_meta_i64(META_SENT, now_ms)?;
        tx.commit()?;
        Ok(true)
    }

    /// A device that has just come onto the list was told marks by itself until now. When it is the only
    /// one there that can be told, these count as sent, so it doesn't hear them again.
    pub(crate) fn told_before(&self, device: &PublicKey, now_ms: i64) -> Result<()> {
        let on = self.group_devices()?;
        let mut others = self.own_others(now_ms)?.into_iter().map(|c| c.device_sign_pub);
        if others.any(|d| d != *device && on.contains(&d)) {
            return Ok(());
        }
        self.store.db.execute(
            "UPDATE groups SET read_sent_ms = s.sent_ms FROM group_shared s
             WHERE s.uid = groups.uid AND s.device = ?1 AND s.sent_ms > groups.read_sent_ms",
            params![&device[..]],
        )?;
        Ok(())
    }

    /// The devices with a group that was read here further than they were told, and whose signed approval
    /// of this one is here. It was checked when it came.
    fn mark_devices(&self) -> Result<HashSet<PublicKey>> {
        let mut st = self.store.db.prepare(
            "SELECT DISTINCT s.device FROM group_shared s JOIN groups g ON g.uid = s.uid
             JOIN group_ok o ON o.by_device = s.device AND o.device = ?1 AND o.sig IS NOT NULL
             WHERE g.left = 0 AND g.read_here_ms > s.sent_ms",
        )?;
        let rows = st.query_map(params![&self.cert().device_sign_pub[..]], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|r| key32(&r?)).collect()
    }

    /// The marks set here that no note had yet, at most one note full, the oldest first: those for the
    /// devices on the list, or for one that isn't on it, only of the groups it has.
    fn marks_to_send(&self, to: Option<&PublicKey>, now_ms: i64) -> Result<Vec<Mark>> {
        let rows: Vec<(Vec<u8>, i64, i64, i64)> = {
            let mut st = self.store.db.prepare(match to {
                None => {
                    "SELECT uid, read_here_ms, read_at_ms, read_sent_ms FROM groups
                     WHERE read_here_ms > read_sent_ms AND basis != 2 AND ?1 IS NULL ORDER BY read_here_ms, uid"
                }
                Some(_) => {
                    "SELECT g.uid, g.read_here_ms, g.read_at_ms, s.sent_ms FROM groups g
                     JOIN group_shared s ON s.uid = g.uid
                     WHERE s.device = ?1 AND g.read_here_ms > s.sent_ms ORDER BY g.read_here_ms, g.uid"
                }
            })?;
            let rows = st.query_map(params![to.map(|d| &d[..])], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut out = Vec::new();
        for (uid, here_ms, at_ms, sent_ms) in rows {
            let id = key32(&uid)?;
            if to.is_some() && (self.epoch_as_member(&id)?.is_none() || !self.offers_agree(&id)?) {
                continue;
            }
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

    fn marks_sent_to(&self, device: &PublicKey, marks: &[Mark]) -> Result<()> {
        for m in marks {
            self.store.db.execute(
                "UPDATE group_shared SET sent_ms = ?3 WHERE uid = ?1 AND device = ?2",
                params![m.uid, &device[..], m.read_ms],
            )?;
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
