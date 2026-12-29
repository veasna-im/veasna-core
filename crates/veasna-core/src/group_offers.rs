//! Groups from an own device that isn't on this one's list (PROTOCOL §7.2.4).
//!
//! What such a device says about a group is kept apart, for each group and device: people, roles, name,
//! relays and keys. The group can be read with it. Nothing is sent because of it, until the person says
//! that the device is theirs, or a member's own event or a device on the list brings the group.

use crate::group_take::NewState;
use crate::groups::{Row, members_json, parse_state, state_json};
use crate::{Core, Error, Event, Late, Result, key32};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;
use veasna_proto::body::Body;
use veasna_proto::envelope::{Envelope, Opened};
use veasna_proto::group::{EpochKey, MemberDevices};
use veasna_proto::group_admin::{Change, Held, Judge, State, heal_delay_ms, judge};
use veasna_proto::group_sync::{GroupState, same_secret};
use veasna_proto::identity::{DeviceCert, PublicKey};

/// `groups.basis`: a member, a device on the list or this device stands for the state.
pub(crate) const PROVED: i64 = 0;
/// Held since before this was kept. It counts, and what is proved replaces it whatever the epoch.
pub(crate) const BEFORE: i64 = 1;
/// The row shows what another own device said, which isn't on the list.
pub(crate) const OFFERED: i64 = 2;

/// Epochs above this are refused: counting up from one that is held can't overflow.
pub(crate) const MAX_EPOCH: u64 = 1 << 62;
/// Own devices whose word about one group is kept apart.
const MAX_GIVERS: usize = 8;
/// In place of a giver, for keys held since before.
const NOBODY: PublicKey = [0; 32];
/// From when on a member's event counts as made after the update; 0: not known yet.
const META_SINCE: &str = "group_basis_ms";

/// `group_said`: the person said that it isn't their device.
const NO: i64 = 1;
/// It is theirs, for what it gave before it was removed.
const ONCE: i64 = 2;

/// What one own device said about a group.
pub(crate) struct Offer {
    pub(crate) giver: PublicKey,
    pub(crate) epoch: u64,
    pub(crate) state: State,
    by: Option<PublicKey>,
    before: Option<State>,
    /// The account left the group, as that device says.
    pub(crate) left: bool,
    first_ms: i64,
    /// Up to this epoch of ours it stays the later one.
    past: u64,
    no: bool,
    gone: bool,
}

impl Offer {
    /// As [`judge`] takes it.
    pub(crate) fn held(&self) -> Held {
        Held { epoch: self.epoch, state: self.state.clone(), by: self.by, before: self.before.clone() }
    }

    /// Whether it says something later than the epoch held.
    fn is_later(&self, held: u64) -> bool {
        self.epoch > held || self.past >= held
    }
}

/// A key to read with, and who may have written with it.
pub(crate) struct ReadKey {
    pub(crate) key: [u8; 32],
    pub(crate) members: Vec<PublicKey>,
    /// Kept apart from a group that rests on something else: `members` counts for old messages too.
    pub(crate) strict: bool,
}

/// The keys for one epoch.
pub(crate) struct ReadKeys {
    pub(crate) keys: Vec<ReadKey>,
    /// There is one, and it is proved: what it doesn't open is refused.
    pub(crate) certain: bool,
}

/// Whether one more device's word about a group has a place.
enum Place {
    Free,
    /// When the word of this one goes.
    InsteadOf(PublicKey),
    Taken,
}

/// A device to ask about before something is sent in a group it gave.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct AskedDevice {
    /// Its signing key, hex.
    pub device_hex: String,
    /// What it calls itself; empty if not known.
    pub name: String,
    /// As in [`crate::OwnDevice`].
    pub kind: String,
    /// When it was added to the account, or was first heard of here.
    pub added_ms: i64,
    /// It was removed from the account since. A yes counts for the groups that only it gave.
    pub removed: bool,
    /// The person said no. They can still say yes.
    pub said_no: bool,
}

/// Why nothing can be sent in a group yet (PROTOCOL §7.2.4).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct GroupQuestion {
    /// The devices the group came from, the one whose word is shown first; or, when the group is proved,
    /// those that say something later about it. When the person said no to all of them the group stays
    /// closed for writing, and there is nothing to ask.
    pub devices: Vec<AskedDevice>,
    /// They say different things about it.
    pub disagree: bool,
    /// The devices changed a group that a member or a device on the list brought. Else it came from them.
    pub changed: bool,
    /// Something isn't shown until the answer: that change, or what members changed since. Ask when the
    /// group is opened, not only before the first thing is sent. False once all of them got a no.
    pub waits: bool,
}

impl Core {
    // -----------------------------------------------------------------------------------------
    // The question

    /// What to ask before the first thing is sent in this group; `None` when nothing stands in the way.
    pub fn group_question(&self, uid: &[u8; 32]) -> Result<Option<GroupQuestion>> {
        let Some(g) = self.group_row(uid)?.filter(|g| !g.left) else { return Ok(None) };
        let open = self.unanswered(uid, &g)?;
        if open.is_empty() {
            return Ok(None);
        }
        let devices = open.iter().map(|o| self.asked_device(o)).collect::<Result<_>>()?;
        let changed = g.basis != OFFERED;
        let waits = open.iter().any(|o| !o.no) && (changed || self.has_waiting_events(uid)?);
        Ok(Some(GroupQuestion { devices, disagree: self.disagree(uid, &open)?, changed, waits }))
    }

    /// The person's answer about a device that groups came from. Yes puts it on the list, whether it can
    /// be reached or not, and all its groups count from now on; a new key that a removal still owes goes
    /// out at once. One that was removed isn't put there, and counts only for groups that nothing else
    /// proves. After a no what it said later about a proved group isn't heeded any more. Nothing else
    /// changes: the app opens the removal, which asks again. Either answer also counts for the question
    /// about older group messages (§7.2.3), and what members changed meanwhile is judged again.
    pub fn answer_group_device(&mut self, device: &PublicKey, yes: bool, now_ms: i64) -> Result<()> {
        if self.removed()? {
            return Err(Error::NotAllowed);
        }
        if !yes {
            if !self.is_group_device(device)? {
                self.say(device, NO)?;
                self.answered_elsewhere(device)?;
                self.refresh_shown(now_ms)?;
                self.retake_events(now_ms)?;
            }
            return Ok(());
        }
        let gone = self.former_devices()?.contains(device);
        let known = self.held_cert(device)?.is_some_and(|c| c.user_root_pub == self.root());
        if known && !gone {
            self.answered_elsewhere(device)?;
            self.approve_for_groups(&[*device], now_ms)?;
        } else {
            let gave: bool = self.store.db.query_row(
                "SELECT EXISTS (SELECT 1 FROM group_offers WHERE giver = ?1)",
                params![&device[..]],
                |r| r.get(0),
            )?;
            if !gave {
                return Err(Error::Invalid("not a device of this account"));
            }
            self.say(device, ONCE)?;
        }
        self.settle_offers(now_ms)?;
        self.run_owed_rekeys(now_ms)?;
        Ok(())
    }

    /// A device that is removed counts as answered with no. `listed`: it was on the list until then.
    pub(crate) fn refuse_offers(&self, device: &PublicKey, listed: bool) -> Result<()> {
        self.say(device, NO)?;
        if listed {
            self.store
                .db
                .execute("UPDATE group_said SET listed = 1 WHERE device = ?1", params![&device[..]])?;
        }
        Ok(())
    }

    /// Before a removal makes a new key for a proved group: a later state that waits for an answer stays
    /// the later one, and if it is taken, its group gets a new key too.
    pub(crate) fn keep_later_offers(&self, uid: &[u8; 32], g: &Row) -> Result<()> {
        let next = self.next_epoch(uid, 0)?;
        for o in self.unanswered(uid, g)? {
            self.stays_later(uid, &o.giver, next)?;
            self.store.db.execute("UPDATE groups SET rekey = 2 WHERE uid = ?1", params![&uid[..]])?;
        }
        Ok(())
    }

    /// Up to this epoch of ours, what the device said stays the later state.
    fn stays_later(&self, uid: &[u8; 32], giver: &PublicKey, epoch: u64) -> Result<()> {
        self.store.db.execute(
            "UPDATE group_offers SET past = ?3 WHERE uid = ?1 AND giver = ?2",
            params![&uid[..], &giver[..], epoch as i64],
        )?;
        Ok(())
    }

    /// The event for an epoch is here, from someone who counts. A state that waits is not the later one
    /// any more when a later one was `accepted`, or when it is that event's and says what is held now. The
    /// key of that epoch may be known to a device removed meanwhile, so the group gets a new one.
    pub(crate) fn close_crossed(&self, uid: &[u8; 32], k: &EpochKey, accepted: bool) -> Result<()> {
        let Some(g) = self.group_row(uid)? else { return Ok(()) };
        let held = g.state();
        for o in self.offers(uid)?.iter().filter(|o| o.past != 0) {
            let same = o.epoch == k.epoch
                && o.state.members == held.members
                && o.state.admins == held.admins
                && o.state.owner == held.owner
                && o.state.title == held.title
                && self.offer_key(uid, &o.giver, k.epoch)?.is_some_and(|key| same_secret(&key, &k.key));
            if same || (accepted && o.epoch < k.epoch) {
                self.stays_later(uid, &o.giver, 0)?;
            }
            if same {
                self.store
                    .db
                    .execute("UPDATE groups SET rekey = 1 WHERE uid = ?1 AND rekey = 2", params![&uid[..]])?;
            }
        }
        Ok(())
    }

    /// Own devices that get no new key of the group from here: those the person is asked about, and those
    /// they said no to, whether these said something about this group or not. The account sync key is left
    /// out with them, also after such a device was removed. One that was on the list until it was removed
    /// isn't among them.
    pub(crate) fn kept_out(&self, uid: &[u8; 32]) -> Result<HashSet<PublicKey>> {
        let Some(g) = self.group_row(uid)? else { return Ok(HashSet::new()) };
        let offers = self.offers(uid)?.into_iter();
        let mut out: HashSet<PublicKey> =
            offers.filter(|o| o.no || o.is_later(g.epoch)).map(|o| o.giver).collect();
        let mut st =
            self.store.db.prepare("SELECT device FROM group_said WHERE answer = ?1 AND listed = 0")?;
        let rows = st.query_map(params![NO], |r| r.get::<_, Vec<u8>>(0))?;
        for r in rows {
            out.insert(key32(&r?)?);
        }
        Ok(out)
    }

    /// A device on the list is one of the person's, whichever device they said so on: a no given here
    /// before doesn't count any more.
    pub(crate) fn end_no(&self, on: &HashSet<PublicKey>) -> Result<()> {
        for d in on {
            self.store.db.execute("DELETE FROM group_said WHERE device = ?1", params![&d[..]])?;
        }
        Ok(())
    }

    /// A new key of the group went out without this own device.
    pub(crate) fn note_left_out(&self, uid: &[u8; 32], device: &PublicKey) -> Result<()> {
        self.store.db.execute(
            "INSERT OR IGNORE INTO group_left_out (uid, device) VALUES (?1, ?2)",
            params![&uid[..], &device[..]],
        )?;
        Ok(())
    }

    /// Groups whose keys a device missed that is on the list by now get a new one, once. The own devices
    /// that left it out wait by their places, as for a healing rekey (§4.8.7), and a later key ends the wait.
    fn heal_left_out(&self, now_ms: i64) -> Result<()> {
        let missed: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare("SELECT DISTINCT device FROM group_left_out")?;
            let rows = st.query_map([], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if missed.is_empty() {
            return Ok(());
        }
        let on = self.group_devices()?;
        for d in missed {
            if !on.contains(&key32(&d)?) {
                continue;
            }
            let uids: Vec<Vec<u8>> = {
                let mut st = self.store.db.prepare(
                    "SELECT uid FROM groups WHERE left = 0 AND basis != ?2 AND uid IN
                         (SELECT uid FROM group_left_out WHERE device = ?1)",
                )?;
                let rows = st.query_map(params![d, OFFERED], |r| r.get(0))?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            let due_ms = now_ms + heal_delay_ms(0, self.own_place(now_ms)?);
            let tx = self.store.db.unchecked_transaction()?;
            for uid in uids {
                let uid = key32(&uid)?;
                self.schedule_heal(&uid, self.highest_epoch(&uid)?, due_ms)?;
            }
            tx.execute("DELETE FROM group_left_out WHERE device = ?1", params![d])?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Whether the person said that it isn't their device.
    pub(crate) fn said_no(&self, device: &PublicKey) -> Result<bool> {
        Ok(self.store.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM group_said WHERE device = ?1 AND answer = ?2)",
            params![&device[..], NO],
            |r| r.get(0),
        )?)
    }

    /// Leaves a group that is closed for writing after a no: only here, and nothing is sent. It isn't
    /// listed any more, until a yes or a member's event brings it back.
    pub(crate) fn hide_group(&self, uid: &[u8; 32], now_ms: i64) -> Result<()> {
        self.store.db.execute(
            "UPDATE groups SET left = 1, hidden = 1, updated_ms = ?2 WHERE uid = ?1",
            params![&uid[..], now_ms],
        )?;
        Ok(())
    }

    fn say(&self, device: &PublicKey, answer: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO group_said (device, answer) VALUES (?1, ?2)
             ON CONFLICT(device) DO UPDATE SET answer = ?2",
            params![&device[..], answer],
        )?;
        Ok(())
    }

    fn asked_device(&self, o: &Offer) -> Result<AskedDevice> {
        let (name, kind) = self.own_label(&o.giver);
        Ok(AskedDevice {
            device_hex: hex::encode(o.giver),
            name,
            kind,
            added_ms: self.held_cert(&o.giver)?.map_or(o.first_ms, |c| c.issued_at_ms),
            removed: o.gone,
            said_no: o.no,
        })
    }

    /// Whose word stands between this device and the first thing it sends in the group. While nothing
    /// is proved, everyone's who gave it, unless nobody else is in it: that reaches no one. Else
    /// those that say something later than what is held, unless the answer was no or they were removed.
    pub(crate) fn unanswered(&self, uid: &[u8; 32], g: &Row) -> Result<Vec<Offer>> {
        if g.basis != OFFERED {
            let mut later = self.offers(uid)?;
            later.retain(|o| !o.no && !o.gone && o.is_later(g.epoch));
            return Ok(later);
        }
        let live = self.live_offers(uid)?;
        let me = self.root();
        Ok(if live.iter().all(|o| o.state.members == [me]) { Vec::new() } else { live })
    }

    /// The group, when this device may do something in it by itself.
    pub(crate) fn acting_group(&self, uid: &[u8; 32]) -> Result<Option<Row>> {
        let Some(g) = self.group_row(uid)?.filter(Row::acts) else { return Ok(None) };
        Ok(self.unanswered(uid, &g)?.is_empty().then_some(g))
    }

    /// Whether something may be sent in the group.
    pub(crate) fn may_write(&self, uid: &[u8; 32], g: &Row) -> Result<()> {
        let open = self.unanswered(uid, g)?;
        if open.is_empty() {
            return Ok(());
        }
        let ask: Vec<String> = open.iter().filter(|o| !o.no).map(|o| hex::encode(o.giver)).collect();
        Err(if ask.is_empty() { Error::GroupNotConfirmed } else { Error::AskAboutDevices(ask) })
    }

    /// Another key for one epoch, or other people or roles at the same one.
    fn disagree(&self, uid: &[u8; 32], live: &[Offer]) -> Result<bool> {
        let live: Vec<&Offer> = live.iter().filter(|o| !o.no).collect();
        for (i, a) in live.iter().enumerate() {
            for b in &live[i + 1..] {
                let states = a.epoch == b.epoch
                    && (a.state.members != b.state.members
                        || a.state.admins != b.state.admins
                        || a.state.owner != b.state.owner);
                let keys: bool = self.store.db.query_row(
                    "SELECT EXISTS (SELECT 1 FROM group_offer_keys x JOIN group_offer_keys y
                         ON y.uid = x.uid AND y.epoch = x.epoch AND y.key != x.key
                         WHERE x.uid = ?1 AND x.giver = ?2 AND y.giver = ?3)",
                    params![&uid[..], &a.giver[..], &b.giver[..]],
                    |r| r.get(0),
                )?;
                if states || keys {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Whether every device that gave this group holds the epoch and key shown here. Always so for a
    /// group that doesn't rest on their word.
    pub(crate) fn offers_agree(&self, uid: &[u8; 32]) -> Result<bool> {
        let Some(g) = self.group_row(uid)?.filter(|g| g.basis == OFFERED) else { return Ok(true) };
        let Some(shown) = self.group_key(uid, g.epoch)? else { return Ok(false) };
        for o in self.live_offers(uid)? {
            let key = self.offer_key(uid, &o.giver, g.epoch)?;
            if o.epoch != g.epoch || !key.is_some_and(|k| same_secret(&k, &shown)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // -----------------------------------------------------------------------------------------
    // What is kept apart

    /// What the own devices said about a group: first those without a no, then those still in the
    /// account, then the one that came first.
    pub(crate) fn offers(&self, uid: &[u8; 32]) -> Result<Vec<Offer>> {
        let gone = self.former_devices()?;
        let mut st = self.store.db.prepare(
            "SELECT o.giver, o.epoch, o.state, o.by_root, o.before, o.left, o.first_ms, coalesce(s.answer, 0),
                 o.past
             FROM group_offers o LEFT JOIN group_said s ON s.device = o.giver
             WHERE o.uid = ?1 ORDER BY o.first_ms, o.giver",
        )?;
        let mut rows = st.query(params![&uid[..]])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let giver = key32(&r.get::<_, Vec<u8>>(0)?)?;
            let Some(state) = parse_state(&r.get::<_, String>(2)?) else { continue };
            out.push(Offer {
                giver,
                epoch: r.get::<_, i64>(1)? as u64,
                state,
                by: r.get::<_, Option<Vec<u8>>>(3)?.and_then(|b| key32(&b).ok()),
                before: parse_state(&r.get::<_, String>(4)?),
                left: r.get(5)?,
                first_ms: r.get(6)?,
                past: r.get::<_, i64>(8)? as u64,
                no: r.get::<_, i64>(7)? == NO,
                gone: gone.contains(&giver),
            });
        }
        out.sort_by_key(|o| (o.no, o.gone));
        Ok(out)
    }

    fn live_offers(&self, uid: &[u8; 32]) -> Result<Vec<Offer>> {
        let mut out = self.offers(uid)?;
        out.retain(|o| !o.left);
        Ok(out)
    }

    pub(crate) fn offer(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<Option<Offer>> {
        Ok(self.offers(uid)?.into_iter().find(|o| o.giver == *giver))
    }

    pub(crate) fn offer_key(
        &self,
        uid: &[u8; 32],
        giver: &PublicKey,
        epoch: u64,
    ) -> Result<Option<[u8; 32]>> {
        let k: Option<Vec<u8>> = self
            .store
            .db
            .query_row(
                "SELECT key FROM group_offer_keys WHERE uid = ?1 AND giver = ?2 AND epoch = ?3",
                params![&uid[..], &giver[..], epoch as i64],
                |r| r.get(0),
            )
            .optional()?;
        k.map(|k| key32(&k)).transpose()
    }

    fn offer_keys(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<Vec<(u64, [u8; 32])>> {
        let mut st = self.store.db.prepare(
            "SELECT epoch, key FROM group_offer_keys WHERE uid = ?1 AND giver = ?2 ORDER BY epoch",
        )?;
        let rows = st.query_map(params![&uid[..], &giver[..]], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|r| r.map_err(Error::from).and_then(|(e, k)| Ok((e, key32(&k)?)))).collect()
    }

    /// The epochs whose key this device gave.
    pub(crate) fn offered_epochs(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<Vec<u64>> {
        Ok(self.offer_keys(uid, giver)?.into_iter().map(|(e, _)| e).collect())
    }

    /// The name the shown device gave for a member.
    pub(crate) fn offered_name(&self, uid: &[u8; 32], g: &Row, root: &PublicKey) -> Result<Option<String>> {
        let Some(giver) = g.given_by.filter(|_| g.basis == OFFERED) else { return Ok(None) };
        let root = hex::encode(root);
        Ok(self.offered_names(uid, &giver)?.into_iter().find(|(r, _)| *r == root).map(|(_, n)| n))
    }

    fn offered_names(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<Vec<(String, String)>> {
        let json: Option<String> = self
            .store
            .db
            .query_row(
                "SELECT names FROM group_offers WHERE uid = ?1 AND giver = ?2",
                params![&uid[..], &giver[..]],
                |r| r.get(0),
            )
            .optional()?;
        Ok(json.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default())
    }

    /// Whether this device's word about the group has a place. Those with a no and those that were removed
    /// take none. When all are taken, the oldest one without an answer goes. A device whose word went
    /// comes back only to a free place, so two devices never take turns.
    fn place(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<Place> {
        let rows: Vec<(Vec<u8>, i64)> = {
            // A device that gave only keys comes first.
            let mut st = self.store.db.prepare(
                "SELECT g.giver, coalesce(s.answer, 0) FROM
                     (SELECT giver, first_ms FROM group_offers WHERE uid = ?1
                      UNION ALL SELECT giver, 0 FROM group_offer_keys WHERE uid = ?1) g
                 LEFT JOIN group_said s ON s.device = g.giver
                 WHERE g.giver NOT IN (?2, ?3) GROUP BY g.giver ORDER BY max(g.first_ms), g.giver",
            )?;
            let rows =
                st.query_map(params![&uid[..], &giver[..], &NOBODY[..]], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let gone = self.former_devices()?;
        let mut others = Vec::new();
        for (d, answer) in rows {
            let d = key32(&d)?;
            if answer != NO && !gone.contains(&d) {
                others.push((d, answer));
            }
        }
        if others.len() < MAX_GIVERS {
            return Ok(Place::Free);
        }
        let dropped: bool = self.store.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM group_dropped WHERE uid = ?1 AND giver = ?2)
                 OR EXISTS (SELECT 1 FROM group_said WHERE device = ?2 AND answer = ?3)",
            params![&uid[..], &giver[..], NO],
            |r| r.get(0),
        )?;
        if dropped {
            return Ok(Place::Taken);
        }
        let on = self.group_devices()?;
        let oldest = others.into_iter().find(|(d, answer)| *answer != ONCE && !on.contains(d));
        Ok(oldest.map_or(Place::Taken, |(d, _)| Place::InsteadOf(d)))
    }

    /// [`Core::place`], for a sync: whether it is worth asking the device.
    pub(crate) fn room_for(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<bool> {
        Ok(!matches!(self.place(uid, giver)?, Place::Taken))
    }

    /// Makes a place for this device's word, in the caller's transaction.
    fn make_place(&self, uid: &[u8; 32], giver: &PublicKey) -> Result<()> {
        let oldest = match self.place(uid, giver)? {
            Place::Free => return Ok(()),
            Place::InsteadOf(d) => d,
            Place::Taken => return Err(Error::Invalid("too many devices say something about this group")),
        };
        for sql in [
            "DELETE FROM group_offers WHERE uid = ?1 AND giver = ?2",
            "DELETE FROM group_offer_keys WHERE uid = ?1 AND giver = ?2",
            "INSERT OR IGNORE INTO group_dropped (uid, giver) VALUES (?1, ?2)",
        ] {
            self.store.db.execute(sql, params![&uid[..], &oldest[..]])?;
        }
        Ok(())
    }

    /// Keeps a key apart. True when it is new.
    pub(crate) fn keep_offer_key(
        &self,
        uid: &[u8; 32],
        giver: &PublicKey,
        epoch: u64,
        key: &[u8; 32],
    ) -> Result<bool> {
        let n = self.store.db.execute(
            "INSERT OR IGNORE INTO group_offer_keys (uid, giver, epoch, key) VALUES (?1, ?2, ?3, ?4)",
            params![&uid[..], &giver[..], epoch as i64, &key[..]],
        )?;
        Ok(n > 0)
    }

    fn put_offer(
        &self,
        uid: &[u8; 32],
        giver: &PublicKey,
        n: &NewState,
        left: bool,
        now_ms: i64,
    ) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO group_offers (uid, giver, epoch, state, by_root, before, left, first_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(uid, giver) DO UPDATE SET epoch = ?3, state = ?4, by_root = ?5, before = ?6, left = ?7",
            params![
                &uid[..],
                &giver[..],
                n.epoch as i64,
                state_json(&n.state),
                n.by.map(|b| b.to_vec()),
                n.before.as_ref().map(state_json).unwrap_or_default(),
                left,
                now_ms
            ],
        )?;
        // Someone never heard here isn't silent: that is counted from now (§4.8.7.1).
        self.heard_from_now(&n.state.members, now_ms)
    }

    pub(crate) fn heard_from_now(&self, members: &[PublicKey], now_ms: i64) -> Result<()> {
        for m in members {
            self.store.db.execute(
                "INSERT OR IGNORE INTO heard (root, hlc_ms) VALUES (?1, ?2)",
                params![&m[..], now_ms],
            )?;
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Taking

    /// A state or keys in a sync with an own device that isn't on the list. Its later epoch replaces what
    /// the same device said before. Returns whether a state came, whether anything was new, and whether
    /// one of the revocations in it is for this device.
    pub(crate) fn take_offered_state(
        &mut self,
        uid: &[u8; 32],
        s: &GroupState,
        giver: &PublicKey,
        now_ms: i64,
    ) -> Result<(bool, bool, bool)> {
        let held = self.offer(uid, giver)?;
        let mut keys = s.epoch_keys();
        let has_key =
            keys.iter().any(|(e, _)| *e == s.epoch) || self.offer_key(uid, giver, s.epoch)?.is_some();
        let new = if s.epoch > held.as_ref().map_or(0, |o| o.epoch) && s.epoch <= MAX_EPOCH {
            self.new_state(s, has_key, true)?
        } else {
            None
        };
        let row = self.group_row(uid)?.filter(|g| !g.left && g.basis != OFFERED).map(|g| g.epoch);
        let known = held.filter(|o| !o.left).map(|o| o.epoch).max(row);
        // Without a state of ours, or one of theirs, a key has no use here.
        let Some(up_to) = new.as_ref().map(|n| n.epoch).max(known) else { return Ok((false, false, false)) };
        if !self.room_for(uid, giver)? {
            return Err(Error::Invalid("too many devices say something about this group"));
        }
        let mut removed = false;
        if let Some(n) = &new {
            // Certificates and revocations prove themselves; relays don't.
            removed = self.keep_member_devices(&n.state.members, &s.devices, false, now_ms)?;
        }
        keys.retain(|(e, _)| *e <= up_to);
        let tx = self.store.db.unchecked_transaction()?;
        self.make_place(uid, giver)?;
        if let Some(n) = &new {
            self.put_offer(uid, giver, n, false, now_ms)?;
            let names: Vec<_> = s
                .names
                .iter()
                .filter(|(r, _)| n.state.members.iter().any(|m| hex::encode(m) == *r))
                .collect();
            let relays: Vec<MemberDevices> = s
                .devices
                .iter()
                .map(|d| MemberDevices { certs_hex: Vec::new(), revocations_hex: Vec::new(), ..d.clone() })
                .collect();
            tx.execute(
                "UPDATE group_offers SET names = ?3, relays = ?4 WHERE uid = ?1 AND giver = ?2",
                params![
                    &uid[..],
                    &giver[..],
                    serde_json::to_string(&names).unwrap_or_default(),
                    serde_json::to_string(&relays).unwrap_or_default()
                ],
            )?;
        }
        let mut fresh = Vec::new();
        for (epoch, key) in &keys {
            if self.keep_offer_key(uid, giver, *epoch, key)? {
                fresh.push(*epoch);
            }
        }
        self.show(uid, now_ms)?;
        tx.commit()?;
        for epoch in &fresh {
            self.retry_waiting(uid, *epoch, true, now_ms)?;
        }
        Ok((new.is_some(), new.is_some() || !fresh.is_empty(), removed))
    }

    /// A `group_event` of the own account from a device that isn't on the list. It is judged against what
    /// that device said before, or against the state held here if that is further, and kept apart.
    pub(crate) fn take_offered_event(&mut self, opened: &Opened, k: &EpochKey, now_ms: i64) -> Result<Event> {
        let (uid, me) = (k.group_uid, self.root());
        let giver = opened.sender_cert.device_sign_pub;
        let said = self.offer(&uid, &giver)?;
        let row = self.group_row(&uid)?;
        let leaves = !k.members.contains(&me);
        if (leaves && row.is_none()) || said.as_ref().is_some_and(|o| o.left && k.epoch <= o.epoch) {
            return Ok(Event::Ignored);
        }
        let said = said.filter(|o| !o.left);
        let ours = row
            .as_ref()
            .filter(|g| !g.left && g.basis != OFFERED && !said.as_ref().is_some_and(|o| o.is_later(g.epoch)))
            .map(Row::held);
        let our_epoch = ours.as_ref().map(|h| h.epoch);
        let mut before =
            ours.or(said.map(|o| Held { epoch: o.epoch, state: o.state, by: o.by, before: o.before }));
        let change = Change {
            sender: me,
            epoch: k.epoch,
            hlc_ms: opened.hlc_ms,
            members: &k.members,
            order: k.order.as_deref(),
            title: &k.title,
            admins: k.admins.as_deref(),
            owner: k.owner,
            succession: k.succession,
            votes: k.votes.as_ref(),
        };
        let mut verdict = judge(before.as_ref(), &change);
        if matches!(verdict, Judge::Refuse) && our_epoch.is_some_and(|e| k.epoch > e) {
            // It rests on something not known here: kept as that device says it.
            before = None;
            verdict = judge(None, &change);
        }
        let tx = self.store.db.unchecked_transaction()?;
        self.make_place(&uid, &giver)?;
        match verdict {
            Judge::Refuse | Judge::Lost => return Ok(Event::Ignored),
            Judge::KeyOnly => {}
            Judge::Accept { mut state, replaces, .. } => {
                if state.title.is_empty() {
                    state.title = row.map(|g| g.title).unwrap_or_default();
                }
                let before = match before {
                    Some(h) if replaces => h.before,
                    h => h.map(|h| h.state),
                };
                let n = NewState { epoch: k.epoch, state, by: Some(me), before, joined: true };
                self.put_offer(&uid, &giver, &n, leaves, now_ms)?;
                if let Some(e) = our_epoch.filter(|_| replaces) {
                    self.stays_later(&uid, &giver, e)?; // It wins over ours for the same epoch.
                }
            }
        }
        self.keep_offer_key(&uid, &giver, k.epoch, &k.key)?;
        self.show(&uid, now_ms)?;
        tx.commit()?;
        self.retry_waiting(&uid, k.epoch, false, now_ms)?;
        Ok(Event::GroupChanged { group_hex: hex::encode(uid) })
    }

    /// The account is out of the group, as someone says: a device of ours that isn't on the list for
    /// itself, or an admin for every device that names them as one.
    pub(crate) fn offers_ended(
        &self,
        uid: &[u8; 32],
        epoch: u64,
        says: impl Fn(&Offer) -> bool,
        now_ms: i64,
    ) -> Result<bool> {
        let mut n = 0;
        for o in self.live_offers(uid)?.iter().filter(|o| o.epoch < epoch && says(o)) {
            n += self.store.db.execute(
                "UPDATE group_offers SET left = 1 WHERE uid = ?1 AND giver = ?2",
                params![&uid[..], &o.giver[..]],
            )?;
        }
        if n > 0 {
            self.show(uid, now_ms)?;
        }
        Ok(n > 0)
    }

    /// Brings the row of a group in line with the first of what the devices said. A row that rests on
    /// something else stays, and so does one that was left here after a no.
    fn show(&self, uid: &[u8; 32], now_ms: i64) -> Result<()> {
        let row = self.group_row(uid)?;
        if row.as_ref().is_some_and(|g| g.basis != OFFERED || g.hidden) {
            return Ok(());
        }
        let Some(o) = self.live_offers(uid)?.into_iter().next() else {
            if row.is_some() {
                self.store.db.execute("UPDATE groups SET left = 1 WHERE uid = ?1", params![&uid[..]])?;
            }
            return Ok(());
        };
        self.store.db.execute(
            "INSERT OR IGNORE INTO groups (uid, title, epoch, members, created_ms, updated_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![&uid[..], o.state.title, o.epoch as i64, members_json(&o.state.members), now_ms],
        )?;
        self.set_group_state(uid, o.epoch, &o.state, o.by, o.before.as_ref(), now_ms)?;
        self.store.db.execute(
            "UPDATE groups SET left = 0, removed = 0, basis = ?2, given_by = ?3, handed = 1 WHERE uid = ?1",
            params![&uid[..], OFFERED, &o.giver[..]],
        )?;
        Ok(())
    }

    /// Shows the word of another device where the one shown was answered with no, or was removed.
    pub(crate) fn refresh_shown(&mut self, now_ms: i64) -> Result<()> {
        let rows: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare("SELECT uid FROM groups WHERE basis = ?1 AND left = 0")?;
            let rows = st.query_map(params![OFFERED], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for uid in rows {
            let uid = key32(&uid)?;
            let first = self.live_offers(&uid)?.first().map(|o| o.giver);
            if first != self.group_row(&uid)?.and_then(|g| g.given_by) {
                self.show(&uid, now_ms)?;
                self.group_changed(&uid);
            }
        }
        Ok(())
    }

    fn group_changed(&mut self, uid: &[u8; 32]) {
        let event = Event::GroupChanged { group_hex: hex::encode(uid) };
        self.late.push(Late { event, env_id: String::new(), random_id: 0 });
    }

    // -----------------------------------------------------------------------------------------
    // Reading

    /// The keys that may open a message of this epoch: the one kept with the group first, then those kept
    /// apart. In a group that rests on something else, those open only what its members wrote.
    pub(crate) fn read_keys(&self, uid: &[u8; 32], epoch: u64, g: &Row) -> Result<ReadKeys> {
        let mut keys = Vec::new();
        let kept = self.kept_key(uid, epoch)?;
        if let Some(key) = kept {
            keys.push(ReadKey { key, members: g.members.clone(), strict: false });
        }
        let offers = self.offers(uid)?;
        let mut st = self.store.db.prepare(
            "SELECT giver, key FROM group_offer_keys WHERE uid = ?1 AND epoch = ?2 ORDER BY rowid",
        )?;
        let mut rows = st.query(params![&uid[..], epoch as i64])?;
        while let Some(r) = rows.next()? {
            let (giver, key) = (key32(&r.get::<_, Vec<u8>>(0)?)?, key32(&r.get::<_, Vec<u8>>(1)?)?);
            if kept.is_some_and(|k| same_secret(&k, &key)) {
                continue;
            }
            let offer = offers.iter().find(|o| o.giver == giver).filter(|_| g.basis == OFFERED);
            let members = offer.map_or_else(|| g.members.clone(), |o| o.state.members.clone());
            keys.push(ReadKey { key, members, strict: g.basis != OFFERED && giver != NOBODY });
        }
        let certain = g.basis == PROVED && kept.is_some() && keys.len() == 1;
        Ok(ReadKeys { keys, certain })
    }

    // -----------------------------------------------------------------------------------------
    // Proved

    /// Clears the way for a proved state, in the caller's transaction: it is stored whatever its epoch.
    /// The keys held so far still open messages.
    pub(crate) fn make_room(&self, uid: &[u8; 32]) -> Result<()> {
        let db = &self.store.db;
        db.execute(
            "INSERT OR IGNORE INTO group_offer_keys (uid, giver, epoch, key)
             SELECT uid, ?2, epoch, key FROM group_keys WHERE uid = ?1",
            params![&uid[..], &NOBODY[..]],
        )?;
        for sql in [
            "DELETE FROM group_keys WHERE uid = ?1",
            "DELETE FROM group_heals WHERE uid = ?1",
            "DELETE FROM group_asks WHERE uid = ?1",
            "DELETE FROM group_votes WHERE uid = ?1",
            "DELETE FROM caps_sent_group WHERE uid = ?1",
            "DELETE FROM group_invites_in WHERE uid = ?1",
            "UPDATE groups SET epoch = 0, notice = '' WHERE uid = ?1",
        ] {
            db.execute(sql, params![&uid[..]])?;
        }
        Ok(())
    }

    pub(crate) fn set_proved(&self, uid: &[u8; 32]) -> Result<()> {
        self.store.db.execute(
            "UPDATE groups SET basis = ?2, given_by = NULL, hidden = 0 WHERE uid = ?1",
            params![&uid[..], PROVED],
        )?;
        Ok(())
    }

    /// What devices said that are on the list by now, or that the person said yes to, counts. After that
    /// what members changed meanwhile is judged again. Sends nothing. Doing it again changes nothing.
    pub(crate) fn settle_offers(&mut self, now_ms: i64) -> Result<()> {
        self.settle_given(now_ms)?;
        self.heal_left_out(now_ms)?;
        self.retake_events(now_ms)
    }

    fn settle_given(&mut self, now_ms: i64) -> Result<()> {
        let given: Vec<(Vec<u8>, Vec<u8>, bool)> = {
            let mut st = self.store.db.prepare(
                "SELECT k.uid, k.giver, coalesce(s.answer = ?1, 0) FROM
                     (SELECT uid, giver, epoch FROM group_offers
                      UNION SELECT uid, giver, 0 FROM group_offer_keys) k
                 LEFT JOIN group_said s ON s.device = k.giver
                 GROUP BY k.uid, k.giver ORDER BY k.uid, max(k.epoch) DESC, k.giver",
            )?;
            let rows = st.query_map(params![ONCE], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if given.is_empty() {
            return Ok(());
        }
        let on = self.group_devices()?;
        for (uid, giver, once) in given {
            let (uid, giver) = (key32(&uid)?, key32(&giver)?);
            if once || on.contains(&giver) {
                self.settle_offer(&uid, &giver, now_ms)?;
            }
        }
        Ok(())
    }

    /// Makes the word of one device about one group count.
    pub(crate) fn settle_offer(&mut self, uid: &[u8; 32], giver: &PublicKey, now_ms: i64) -> Result<()> {
        let row = self.group_row(uid)?;
        let offer = self.offer(uid, giver)?;
        let proved = row.as_ref().is_some_and(|g| g.basis == PROVED);
        if offer.is_none() && !proved {
            return Ok(()); // Only keys: they wait for a state.
        }
        let me = self.root();
        let live = row.as_ref().is_some_and(|g| !g.left && g.members.contains(&me));
        let mut offer = offer;
        if row.as_ref().is_some_and(|g| g.basis != OFFERED) && offer.as_ref().is_some_and(|o| o.gone) {
            offer = None; // Removed: a group that rests on something else doesn't take its state.
        }
        // Ours went on to its epoch after a removal, and it still is the later one.
        let crossed = live
            && row
                .as_ref()
                .zip(offer.as_ref())
                .is_some_and(|(g, o)| o.epoch <= g.epoch && o.is_later(g.epoch));
        if proved && crossed {
            self.store
                .db
                .execute("UPDATE groups SET basis = ?2 WHERE uid = ?1", params![&uid[..], BEFORE])?;
        }
        let proved = proved && !crossed;
        let known = match &row {
            Some(g) if proved && live => g.epoch,
            Some(g) if proved => g.epoch.max(self.highest_epoch(uid)?),
            _ => 0,
        };
        let mut keys = self.offer_keys(uid, giver)?;
        let left = offer.as_ref().is_some_and(|o| o.left);
        let new = offer.filter(|o| o.epoch > known).map(|o| NewState {
            epoch: o.epoch,
            state: o.state,
            by: o.by,
            before: o.before,
            joined: !proved || !live,
        });
        let up_to = new.as_ref().map_or(known, |n| n.epoch);
        keys.retain(|(e, _)| *e <= up_to);
        let names = self.offered_names(uid, giver)?;
        let fresh = if new.is_some() || live {
            self.store_handed(uid, new.as_ref(), &keys, &names, now_ms)?
        } else {
            Vec::new()
        };
        if let Some(n) = &new {
            self.store
                .db
                .execute("UPDATE groups SET rekey = 1 WHERE uid = ?1 AND rekey = 2", params![&uid[..]])?;
            self.keep_offered_relays(uid, giver, &n.state.members)?;
            if left {
                self.store.db.execute("UPDATE groups SET left = 1 WHERE uid = ?1", params![&uid[..]])?;
            }
        }
        // Last: if the app stops before this, all of it is done again.
        let tx = self.store.db.unchecked_transaction()?;
        // Where the key held for an epoch is another one, this one still opens messages.
        tx.execute(
            "INSERT OR IGNORE INTO group_offer_keys (uid, giver, epoch, key)
             SELECT o.uid, ?3, o.epoch, o.key FROM group_offer_keys o
             JOIN group_keys k ON k.uid = o.uid AND k.epoch = o.epoch AND k.key != o.key
             WHERE o.uid = ?1 AND o.giver = ?2",
            params![&uid[..], &giver[..], &NOBODY[..]],
        )?;
        for table in ["group_offers", "group_offer_keys"] {
            tx.execute(
                &format!("DELETE FROM {table} WHERE uid = ?1 AND giver = ?2"),
                params![&uid[..], &giver[..]],
            )?;
        }
        tx.commit()?;
        for epoch in &fresh {
            self.retry_waiting(uid, *epoch, true, now_ms)?;
        }
        self.group_changed(uid);
        Ok(())
    }

    fn keep_offered_relays(
        &mut self,
        uid: &[u8; 32],
        giver: &PublicKey,
        members: &[PublicKey],
    ) -> Result<()> {
        let json: String = self.store.db.query_row(
            "SELECT relays FROM group_offers WHERE uid = ?1 AND giver = ?2",
            params![&uid[..], &giver[..]],
            |r| r.get(0),
        )?;
        let list: Vec<MemberDevices> = serde_json::from_str(&json).unwrap_or_default();
        self.keep_member_devices(members, &list, true, 0)?;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // The update

    /// Once, on a device that held groups before it was kept what stands for them, and which epochs this
    /// device handed out. Set up from the 24 words, it may have them from a device that isn't on its list.
    /// Those count as before, so nobody is kept from writing, and the first proved state replaces them. On
    /// other devices all are proved.
    pub(crate) fn first_basis(&self) -> Result<()> {
        if self.store.meta(META_SINCE)?.is_some() {
            return Ok(());
        }
        let uids: Vec<(Vec<u8>, bool)> = {
            let mut st = self.store.db.prepare("SELECT uid, left FROM groups")?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let words = self.is_from_words()?;
        let tx = self.store.db.unchecked_transaction()?;
        for (uid, left) in &uids {
            let uid = key32(uid)?;
            let events = self.stored_events(&uid)?;
            let own = self.cert().device_sign_pub;
            for (_, k) in events.iter().filter(|(by, _)| by.device_sign_pub == own) {
                self.note_used(&uid, k.epoch)?;
            }
            if words && !left && !self.has_members_event(&uid, &events)? {
                tx.execute("UPDATE groups SET basis = ?2 WHERE uid = ?1", params![&uid[..], BEFORE])?;
            }
        }
        self.set_store_meta_i64(META_SINCE, 0)?;
        tx.commit()?;
        Ok(())
    }

    /// A new account has nothing to look through.
    pub(crate) fn no_groups_before(&self) -> Result<()> {
        self.set_store_meta_i64(META_SINCE, 0)
    }

    /// The stored events of a group that this device can open, with who signed them.
    fn stored_events(&self, uid: &[u8; 32]) -> Result<Vec<(DeviceCert, EpochKey)>> {
        let mut out = Vec::new();
        let mut st =
            self.store.db.prepare("SELECT json FROM envelopes WHERE conv = ?1 AND group_epoch IS NULL")?;
        let mut rows = st.query(params![&uid[..]])?;
        while let Some(r) = rows.next()? {
            let Ok(env) = Envelope::from_json(&r.get::<_, String>(0)?) else { continue };
            let Ok(opened) = env.open(&self.dev, env.hlc_ms, &[]) else { continue };
            let Some(ev) = Body::parse(&opened.body_json).group_event else { continue };
            let Ok(k) = ev.check() else { continue };
            if k.group_uid == *uid && k.epoch <= MAX_EPOCH {
                out.push((opened.sender_cert, k));
            }
        }
        Ok(out)
    }

    /// Whether another member's stored event says exactly what is held: epoch, key and people.
    fn has_members_event(&self, uid: &[u8; 32], events: &[(DeviceCert, EpochKey)]) -> Result<bool> {
        let Some(g) = self.group_row(uid)? else { return Ok(false) };
        let Some(key) = self.kept_key(uid, g.epoch)? else { return Ok(false) };
        Ok(events.iter().any(|(by, k)| {
            by.user_root_pub != self.root()
                && k.epoch == g.epoch
                && k.members == g.members
                && same_secret(&k.key, &key)
        }))
    }

    /// From now on a member's event shows whether what was held before still holds.
    pub(crate) fn note_basis_time(&self, now_ms: i64) -> Result<()> {
        if self.store_meta_i64(META_SINCE)? == 0 {
            self.set_store_meta_i64(META_SINCE, now_ms.max(1))?;
        }
        Ok(())
    }

    /// Whether an event signed at `hlc_ms` was made after the update.
    pub(crate) fn after_update(&self, hlc_ms: i64) -> Result<bool> {
        let since = self.store_meta_i64(META_SINCE)?;
        Ok(since != 0 && hlc_ms > since)
    }

    // -----------------------------------------------------------------------------------------
    // After a removal

    /// A new key that a removal still owes: once for each group, as soon as nothing is unanswered there and
    /// this account may change it.
    pub(crate) fn run_owed_rekeys(&mut self, now_ms: i64) -> Result<usize> {
        let due: Vec<Vec<u8>> = {
            let mut st = self
                .store
                .db
                .prepare("SELECT uid FROM groups WHERE rekey = 1 AND basis != ?1 AND left = 0")?;
            let rows = st.query_map(params![OFFERED], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut n = 0;
        for uid in due {
            n += usize::from(self.run_owed_rekey(&key32(&uid)?, now_ms)?);
        }
        Ok(n)
    }

    /// The new key that this group is owed, if it is, before anything else is sent in it.
    pub(crate) fn run_owed_rekey(&mut self, uid: &[u8; 32], now_ms: i64) -> Result<bool> {
        let owed: bool = self.store.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM groups WHERE uid = ?1 AND rekey = 1)",
            params![&uid[..]],
            |r| r.get(0),
        )?;
        if !owed || self.acting_group(uid)?.is_none() {
            return Ok(false);
        }
        self.retake_events(now_ms)?; // What members changed meanwhile comes before it.
        self.store.db.execute("UPDATE groups SET rekey = 0 WHERE uid = ?1", params![&uid[..]])?;
        match self.update_group(uid, None, None, now_ms) {
            Ok(_) => Ok(true),
            Err(Error::Store(e)) => Err(e.into()),
            Err(e) => {
                tracing::info!("group {}: no new key after a removal: {e}", hex::encode(&uid[..4]));
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests;
