//! What the app asks about devices that wait for groups (PROTOCOL §7.2.3): each one is asked about
//! once, all that wait at the same time together, and at most once in 24 hours. It is all stored, so
//! a restart asks nothing again. Nothing here is ever sent.

use crate::group_approve::META_SINCE;
use crate::{Core, Event, Late, Result, key32};
use rusqlite::params;
use std::collections::HashMap;
use veasna_proto::identity::PublicKey;

const ASK_EVERY_MS: i64 = 86_400_000;
/// A device is asked about only after this long: the approval that comes with a link may still be
/// on its way.
const SETTLE_MS: i64 = 30_000;
/// The most devices that wait.
const MAX_ASKED_ABOUT: i64 = 100;
/// On a linked device: from when on it asks. No value on any other device.
const META_ASK_FROM: &str = "group_ask_from_ms";
const META_ASKED: &str = "group_asked_ms";
const META_TOLD: &str = "group_wait_told";

/// It is on the list.
const ON: i64 = 0;
/// It waits for an answer.
const WAITING: i64 = 1;
/// "Not now" on this device.
const NOT_NOW: i64 = 2;
/// Not asked about; it is in the list of devices.
const QUIET: i64 = 3;

/// An own device whose groups wait for a tap on this one.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct WaitingDevice {
    /// Its signing key, hex.
    pub device_hex: String,
    /// What it calls itself; empty if not known yet.
    pub name: String,
    /// As in [`crate::OwnDevice`].
    pub kind: String,
    /// When this device first saw it without an approval.
    pub since_ms: i64,
    /// The person said "Not now" here.
    pub not_now: bool,
    /// [`Event::GroupsAsk`] has named it. A question the person hasn't answered yet comes back after a
    /// restart only for these. The others wait for their turn, at most one question in 24 hours.
    pub asked: bool,
}

impl Core {
    /// Brings the devices that wait up to date, and says what the app has to show or to take away:
    /// [`Event::GroupsAsk`], [`Event::GroupsAnswered`] and [`Event::GroupsWait`]. Each comes once.
    /// [`crate::net::Node`] calls this every few seconds.
    pub fn check_group_devices(&mut self, now_ms: i64) -> Result<Vec<Event>> {
        if self.removed()? {
            return Ok(Vec::new());
        }
        let tx = self.store.db.unchecked_transaction()?;
        let mut events = self.update_waiting(now_ms)?;
        events.extend(self.ask_now(now_ms)?);
        let waits = self.groups_wait(now_ms)?;
        if waits != (self.store_meta_i64(META_TOLD)? != 0) {
            self.set_store_meta_i64(META_TOLD, waits.into())?;
            events.push(Event::GroupsWait { waits });
        }
        tx.commit()?;
        Ok(events)
    }

    /// Whether this device's groups wait for a tap on another device of the account. Never on the
    /// device that made the account, and never when no other device is known.
    pub fn groups_wait(&self, now_ms: i64) -> Result<bool> {
        Ok(self.store_meta_i64(META_SINCE)? != 0
            && !self.removed()?
            && !self.own_others(now_ms)?.is_empty()
            && self.approved_by()?.is_empty())
    }

    /// The devices that wait for a tap here, the newest first, also those with a "Not now".
    pub fn waiting_for_groups(&self, now_ms: i64) -> Result<Vec<WaitingDevice>> {
        let on = self.group_devices()?;
        let rows = self.asked_devices()?;
        let mut out = Vec::new();
        for d in self.own_devices(now_ms)? {
            let device = key32(&hex::decode(&d.device_hex).unwrap_or_default())?;
            let Some((state, since_ms, asked)) = rows.get(&device).copied() else { continue };
            if on.contains(&device) || (state != WAITING && state != NOT_NOW) {
                continue;
            }
            let (device_hex, name, kind) = (d.device_hex, d.name, d.kind);
            out.push(WaitingDevice { device_hex, name, kind, since_ms, not_now: state == NOT_NOW, asked });
        }
        out.sort_by_key(|d| std::cmp::Reverse(d.since_ms));
        Ok(out)
    }

    /// "Not now" for a device that waits: it isn't asked about again on this device. It can still be
    /// approved.
    pub fn groups_not_now(&mut self, device: &PublicKey) -> Result<()> {
        self.store.db.execute(
            "UPDATE group_ask SET state = ?2 WHERE device = ?1 AND state = ?3",
            params![&device[..], NOT_NOW, WAITING],
        )?;
        Ok(())
    }

    /// This device was linked (§8). It asks once the device that linked it has passed its approvals on,
    /// or after a day.
    pub(crate) fn ask_after_link(&self) -> Result<()> {
        self.set_store_meta_i64(META_ASK_FROM, self.cert().issued_at_ms.max(1) + ASK_EVERY_MS)
    }

    /// The device that linked this one has passed its approvals on.
    pub(crate) fn ask_from_now(&self) -> Result<()> {
        if self.store_meta_i64(META_ASK_FROM)? > 1 {
            self.set_store_meta_i64(META_ASK_FROM, 1)?;
        }
        Ok(())
    }

    /// The person answered about the device where it says something about groups (§7.2.4). That is an
    /// answer here too, so nothing asks about it again. It stays in the list of devices.
    pub(crate) fn answered_elsewhere(&mut self, device: &PublicKey) -> Result<()> {
        let n = self.store.db.execute(
            "UPDATE group_ask SET state = ?2 WHERE device = ?1 AND state IN (?3, ?4)",
            params![&device[..], QUIET, WAITING, NOT_NOW],
        )?;
        if n > 0 {
            let event = Event::GroupsAnswered { device_hex: hex::encode(device) };
            self.late.push(Late { event, env_id: String::new(), random_id: 0 });
        }
        Ok(())
    }

    /// The device was approved on this one: there is nothing to take away from the screen.
    pub(crate) fn approved_here(&self, device: &PublicKey) -> Result<()> {
        self.set_ask(device, ON, 0)
    }

    /// State, `since_ms` and whether it was asked about, for every own device seen so far.
    fn asked_devices(&self) -> Result<HashMap<PublicKey, (i64, i64, bool)>> {
        let mut st = self.store.db.prepare("SELECT device, state, since_ms, asked_ms != 0 FROM group_ask")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        let mut out = HashMap::new();
        for r in rows {
            let (device, state, since_ms, asked) = r?;
            out.insert(key32(&device)?, (state, since_ms, asked));
        }
        Ok(out)
    }

    fn set_ask(&self, device: &PublicKey, state: i64, since_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO group_ask (device, state, since_ms) VALUES (?1, ?2, ?3)
             ON CONFLICT(device) DO UPDATE SET state = ?2, since_ms = ?3, asked_ms = 0",
            params![&device[..], state, since_ms],
        )?;
        Ok(())
    }

    /// Compares the own devices with the list. Says which ones no longer wait.
    fn update_waiting(&self, now_ms: i64) -> Result<Vec<Event>> {
        let on = self.group_devices()?;
        let rows = self.asked_devices()?;
        let ask_from_ms = self.store_meta_i64(META_ASK_FROM)?;
        // A device set up from the 24 words doesn't ask about devices that were there before it.
        let quiet_before_ms = if ask_from_ms == 0 { self.store_meta_i64(META_SINCE)? } else { 0 };
        let mut events = Vec::new();
        for d in self.former_devices()? {
            let Some((state, ..)) = rows.get(&d) else { continue };
            self.store.db.execute("DELETE FROM group_ask WHERE device = ?1", params![&d[..]])?;
            if *state == WAITING {
                events.push(Event::GroupsAnswered { device_hex: hex::encode(d) });
            }
        }
        let mut new = false;
        for c in self.own_others(now_ms)? {
            let d = c.device_sign_pub;
            let state = rows.get(&d).map(|r| r.0);
            if on.contains(&d) {
                if state != Some(ON) {
                    self.set_ask(&d, ON, now_ms)?;
                }
                if state == Some(WAITING) {
                    events.push(Event::GroupsAnswered { device_hex: hex::encode(d) });
                }
                continue;
            }
            if now_ms < ask_from_ms {
                continue;
            }
            match state {
                // Whoever approved it was removed: it waits again.
                Some(ON) => self.set_ask(&d, WAITING, now_ms)?,
                Some(_) => continue,
                None if c.issued_at_ms < quiet_before_ms || self.said_no(&d)? => {
                    self.set_ask(&d, QUIET, now_ms)?;
                    continue;
                }
                None => self.set_ask(&d, WAITING, now_ms)?,
            }
            new = true;
        }
        if new {
            self.store.db.execute(
                "UPDATE group_ask SET state = ?1 WHERE state IN (?2, ?3) AND device NOT IN
                     (SELECT device FROM group_ask WHERE state IN (?2, ?3)
                      ORDER BY since_ms DESC, rowid DESC LIMIT ?4)",
                params![QUIET, WAITING, NOT_NOW, MAX_ASKED_ABOUT],
            )?;
        }
        Ok(events)
    }

    /// The question about the devices nobody was asked about yet, when it is time for one.
    fn ask_now(&self, now_ms: i64) -> Result<Option<Event>> {
        let last = self.store_meta_i64(META_ASKED)?;
        // A clock that was set back or forward by less than a day brings no question early.
        if last != 0 && (now_ms - last).abs() < ASK_EVERY_MS {
            return Ok(None);
        }
        let due: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare(
                "SELECT device FROM group_ask WHERE state = ?1 AND asked_ms = 0 AND abs(?2 - since_ms) >= ?3
                 ORDER BY since_ms DESC, rowid DESC",
            )?;
            let rows = st.query_map(params![WAITING, now_ms, SETTLE_MS], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if due.is_empty() {
            return Ok(None);
        }
        for d in &due {
            self.store
                .db
                .execute("UPDATE group_ask SET asked_ms = ?2 WHERE device = ?1", params![d, now_ms.max(1)])?;
        }
        self.set_store_meta_i64(META_ASKED, now_ms.max(1))?;
        Ok(Some(Event::GroupsAsk { devices_hex: due.iter().map(hex::encode).collect() }))
    }
}
