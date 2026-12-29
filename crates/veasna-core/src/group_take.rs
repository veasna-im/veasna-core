//! Taking groups from another device of the account (PROTOCOL §7.2.1): the state as that device
//! holds it, the keys missing here, and read marks. None of it sends anything. Afterwards this
//! device makes itself known, once, to the devices of members who aren't contacts (§4.8.6).

use crate::group_offers::{MAX_EPOCH, OFFERED, PROVED};
use crate::groups::members_json;
use crate::{Core, Error, Event, Result, key32};
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeSet;
use veasna_proto::body::Body;
use veasna_proto::envelope::DEFAULT_TTL_MS;
use veasna_proto::group_admin::State;
use veasna_proto::group_sync::{GroupPart, GroupState, MAX_GROUPS, MAX_STATE_JSON, StateFields, same_secret};
use veasna_proto::identity::PublicKey;

/// A state that is taken over: it replaces what is held.
pub(crate) struct NewState {
    pub(crate) epoch: u64,
    pub(crate) state: State,
    pub(crate) by: Option<PublicKey>,
    pub(crate) before: Option<State>,
    /// This device wasn't in the group before: members don't know it yet.
    pub(crate) joined: bool,
}

/// What a state brought.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Brought {
    changed: bool,
    /// The state was taken over, not only keys.
    state: bool,
    /// One of the revocations in it is for this device.
    removed: bool,
}

impl Core {
    /// Takes the states, keys and read marks of a sync message from the own device `from`; the caller
    /// checked who it is. Says what changed.
    pub(crate) fn take_group_part(
        &mut self,
        part: &GroupPart,
        from: &PublicKey,
        now_ms: i64,
    ) -> Result<Vec<Event>> {
        let mut changed = BTreeSet::new();
        for s in part.states.iter().take(MAX_GROUPS) {
            match self.take_group_state(s, from, now_ms) {
                Ok(b) if b.removed => return Ok(vec![Event::DeviceRemoved]),
                Ok(b) if b.changed => {
                    let uid = s.uid()?;
                    if b.state && self.gave_our_key(&uid, s)? {
                        self.note_shared(&uid, from)?;
                    }
                    changed.insert(s.group_uid_hex.to_ascii_lowercase());
                }
                Ok(_) => {}
                Err(Error::Store(e)) => return Err(e.into()),
                Err(e) => tracing::debug!("a group from another device of ours is not taken: {e}"),
            }
        }
        let mut events: Vec<Event> =
            changed.into_iter().map(|group_hex| Event::GroupChanged { group_hex }).collect();
        let reads = part.reads.iter().filter_map(|r| Some((r.uid().ok()?, r.read_ms)));
        let read = self.take_group_marks(reads.take(MAX_GROUPS), now_ms)?;
        events.extend(Some(read).filter(|e| *e != Event::Ignored));
        Ok(events)
    }

    /// One group. A state with a later epoch than the one held replaces it; for the same or an
    /// earlier epoch only missing keys are kept. After leaving, only an epoch above every one known
    /// here brings the group back. From a device that isn't on the list all of it is kept apart (§7.2.4),
    /// and what rests on such a device's word is replaced whatever its epoch.
    fn take_group_state(&mut self, s: &GroupState, from: &PublicKey, now_ms: i64) -> Result<Brought> {
        if serde_json::to_string(s).map_or(true, |j| j.len() > MAX_STATE_JSON) {
            return Err(Error::Invalid("group state too large"));
        }
        let uid = s.uid()?;
        if !self.is_group_device(from)? {
            let (state, changed, removed) = self.take_offered_state(&uid, s, from, now_ms)?;
            return Ok(Brought { changed, state, removed });
        }
        let me = self.root();
        let row = self.group_row(&uid)?;
        let replaces = row.as_ref().is_some_and(|g| g.basis != PROVED);
        let held = row.filter(|g| g.basis == PROVED);
        let live = held.as_ref().filter(|g| !g.left && g.members.contains(&me));
        let known = match (&held, live) {
            (_, Some(g)) => g.epoch,
            (Some(g), None) => g.epoch.max(self.highest_epoch(&uid)?),
            (None, None) => 0,
        };
        let new = if s.epoch > known && s.epoch <= MAX_EPOCH {
            let has_key = s.epoch_keys().iter().any(|(e, _)| *e == s.epoch)
                || (!replaces && self.kept_key(&uid, s.epoch)?.is_some());
            self.new_state(s, has_key, live.is_none())?
        } else {
            None
        };
        // Without a state of ours, or of theirs we take, a key has no use here.
        let Some(up_to) = new.as_ref().map(|n| n.epoch).or(live.map(|g| g.epoch)) else {
            return Ok(Brought::default());
        };
        let mut removed = false;
        if let Some(n) = &new {
            // Before the state is stored: if the app stops in between, all of it comes again.
            removed = self.keep_member_devices(&n.state.members, &s.devices, true, now_ms)?;
        }
        let keys: Vec<_> = s.epoch_keys().into_iter().filter(|(e, _)| *e <= up_to).collect();
        let fresh = self.store_handed(&uid, new.as_ref(), &keys, &s.names, now_ms)?;
        for epoch in &fresh {
            self.retry_waiting(&uid, *epoch, true, now_ms)?;
        }
        Ok(Brought { changed: new.is_some() || !fresh.is_empty(), state: new.is_some(), removed })
    }

    /// Whether `s` has the key of its epoch, and it is the one held here.
    fn gave_our_key(&self, uid: &[u8; 32], s: &GroupState) -> Result<bool> {
        let given = s.epoch_keys().into_iter().find(|(e, _)| *e == s.epoch);
        let held = self.group_key(uid, s.epoch)?;
        Ok(given.zip(held).is_some_and(|((_, k), held)| same_secret(&k, &held)))
    }

    /// The state in `s`, if it can be used here: well formed, with this account in it, and with the
    /// key of its epoch (`has_key`).
    pub(crate) fn new_state(&self, s: &GroupState, has_key: bool, joined: bool) -> Result<Option<NewState>> {
        let Some(fields) = &s.state else { return Ok(None) };
        let state = fields.check()?;
        if !state.members.contains(&self.root()) || !has_key {
            return Ok(None);
        }
        let by = s.by_hex.as_deref().and_then(|h| hex::decode(h).ok()).and_then(|b| key32(&b).ok());
        let before = s.before.as_ref().map(StateFields::check).transpose()?;
        Ok(Some(NewState { epoch: s.epoch, state, by, before, joined }))
    }

    /// Stores a state and keys from another own device at once, and says for which epochs a key is
    /// new. A key held stays (§4.8.2 step 5), if it is proved.
    pub(crate) fn store_handed(
        &self,
        uid: &[u8; 32],
        new: Option<&NewState>,
        keys: &[(u64, [u8; 32])],
        names: &[(String, String)],
        now_ms: i64,
    ) -> Result<Vec<u64>> {
        let tx = self.store.db.unchecked_transaction()?;
        if let Some(n) = new {
            if self.group_row(uid)?.is_some_and(|g| g.basis != PROVED) {
                self.make_room(uid)?;
            }
            tx.execute(
                "INSERT OR IGNORE INTO groups (uid, title, epoch, members, created_ms, updated_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
                params![&uid[..], n.state.title, n.epoch as i64, members_json(&n.state.members), now_ms],
            )?;
            self.set_group_state(uid, n.epoch, &n.state, n.by, n.before.as_ref(), now_ms)?;
            tx.execute("UPDATE groups SET left = 0, removed = 0 WHERE uid = ?1", params![&uid[..]])?;
            self.set_proved(uid)?;
            // Someone never heard here isn't silent: that is counted from now (§4.8.7.1).
            self.heard_from_now(&n.state.members, now_ms)?;
            for m in &n.state.members {
                let hex = hex::encode(m);
                if let Some((_, name)) = names.iter().find(|(root, _)| *root == hex) {
                    self.keep_group_name(m, name, false)?;
                }
            }
        }
        let mut fresh = Vec::new();
        for (epoch, key) in keys {
            let n = tx.execute(
                "INSERT OR IGNORE INTO group_keys (uid, epoch, key) VALUES (?1, ?2, ?3)",
                params![&uid[..], *epoch as i64, &key[..]],
            )?;
            if n > 0 {
                fresh.push(*epoch);
            }
        }
        if new.is_some_and(|n| n.joined) {
            tx.execute("UPDATE groups SET handed = 1 WHERE uid = ?1", params![&uid[..]])?;
            // Joined on another device: an invite that waits here has nothing to ask any more.
            tx.execute("DELETE FROM group_invites_in WHERE uid = ?1", params![&uid[..]])?;
        }
        tx.commit()?;
        Ok(fresh)
    }

    /// Makes this device known to the devices of members who aren't contacts, for the groups
    /// another own device handed over: a `group_devices` note with only our entry (§4.8.6), once
    /// per device. Contacts hear of it with §4.7. Returns how many notes were queued.
    pub(crate) fn tell_new_groups(&mut self, now_ms: i64) -> Result<usize> {
        let me = self.root();
        let groups: Vec<Vec<u8>> = {
            let mut st = self
                .store
                .db
                .prepare("SELECT uid FROM groups WHERE handed = 1 AND left = 0 AND basis != ?1")?;
            let rows = st.query_map(params![OFFERED], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if groups.is_empty() || self.removed()? {
            return Ok(0);
        }
        let contacts = self.approved_roots()?;
        let mut sent = 0;
        for uid in groups {
            let uid = key32(&uid)?;
            let Some(g) = self.acting_group(&uid)?.filter(|g| g.members.contains(&me)) else { continue };
            for m in g.members.iter().filter(|m| **m != me && !contacts.contains(m)) {
                if self.is_blocked(m)? {
                    continue;
                }
                let mut devices = self.devices_of(m, now_ms)?;
                let told = self.group_told()?;
                devices.retain(|d| !told.contains(&d.device_sign_pub));
                if devices.is_empty() {
                    continue;
                }
                let keys: Vec<PublicKey> = devices.iter().map(|d| d.device_sign_pub).collect();
                let note = self.member_devices(&uid, &[me], now_ms)?;
                let json = Body { group_devices: Some(note), ..Body::default() }.to_json();
                self.hand_out_to(&uid, m, &json, DEFAULT_TTL_MS, devices, now_ms)?;
                for d in &keys {
                    self.store.db.execute(
                        "INSERT OR IGNORE INTO group_told (device, told_ms) VALUES (?1, ?2)",
                        params![&d[..], now_ms],
                    )?;
                }
                sent += 1;
            }
        }
        Ok(sent)
    }

    /// The devices that got this device's note.
    fn group_told(&self) -> Result<BTreeSet<PublicKey>> {
        let mut st = self.store.db.prepare("SELECT device FROM group_told")?;
        let rows = st.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = BTreeSet::new();
        for r in rows {
            out.insert(key32(&r?)?);
        }
        Ok(out)
    }

    /// How often something about groups changed here: a key, an epoch, a message, a read mark, a
    /// group joined or left.
    pub(crate) fn group_changes(&self) -> Result<i64> {
        Ok(self
            .store
            .db
            .query_row("SELECT n FROM group_change WHERE id = 1", [], |r| r.get(0))
            .optional()?
            .unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const T0: i64 = 1_767_225_600_000;

    fn core() -> Core {
        Core::create(Store::open(":memory:", &[7; 32]).expect("store"), "Alice", T0).expect("account")
    }

    const UID: [u8; 32] = [5; 32];
    const BOB: PublicKey = [2; 32];

    /// The group as another own device would hand it over.
    fn state(c: &Core, title: &str, epoch: u64, key: u8) -> GroupState {
        let members = vec![c.root(), BOB];
        let st = State {
            order: members.clone(),
            members,
            admins: vec![BOB],
            owner: Some(BOB),
            title: title.into(),
            succession: None,
        }
        .tidy();
        GroupState {
            group_uid_hex: hex::encode(UID),
            epoch,
            state: Some(StateFields::from(&st)),
            by_hex: Some(hex::encode(BOB)),
            before: Some(StateFields::from(&State { title: "Before".into(), ..st })),
            keys: vec![(epoch, hex::encode([key; 32]))],
            ..GroupState::default()
        }
    }

    fn take(c: &mut Core, s: GroupState) -> Vec<Event> {
        let part = GroupPart { states: vec![s], ..GroupPart::marker() };
        // A device is always on its own list.
        let from = c.cert().device_sign_pub;
        c.take_group_part(&part, &from, T0 + 10).expect("take")
    }

    fn count(c: &Core, table: &str) -> i64 {
        c.store.db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).expect("count")
    }

    fn title(c: &Core) -> Option<(String, u64)> {
        c.group_row(&UID).expect("row").map(|g| (g.title, g.epoch))
    }

    #[test]
    fn the_higher_epoch_wins_and_the_same_one_stays() {
        let mut c = core();
        let changed = [Event::GroupChanged { group_hex: hex::encode(UID) }];
        let s = state(&c, "Trip", 2, 1);
        assert_eq!(take(&mut c, s), changed);
        assert_eq!(title(&c), Some(("Trip".into(), 2)));

        // Another change for the same epoch: what is held stays, the key too, and no rekey follows.
        let s = state(&c, "Other", 2, 9);
        assert!(take(&mut c, s).is_empty());
        assert_eq!(title(&c), Some(("Trip".into(), 2)));
        assert_eq!(c.group_key(&UID, 2).expect("key"), Some([1; 32]));

        // An earlier epoch: only its key, which was missing.
        let s = state(&c, "Older", 1, 7);
        assert_eq!(take(&mut c, s), changed);
        assert_eq!(title(&c), Some(("Trip".into(), 2)));
        assert_eq!(c.group_key(&UID, 1).expect("key"), Some([7; 32]));
        let s = state(&c, "Older", 1, 8);
        assert!(take(&mut c, s).is_empty());
        assert_eq!(c.group_key(&UID, 1).expect("key"), Some([7; 32]));

        let s = state(&c, "Newer", 3, 3);
        assert_eq!(take(&mut c, s), changed);
        assert_eq!(title(&c), Some(("Newer".into(), 3)));
        // Nothing was queued for anyone, and no rekey or vote is planned.
        for table in ["outbox", "own_mail", "group_heals", "group_asks", "group_votes"] {
            assert_eq!(count(&c, table), 0, "{table}");
        }
    }

    #[test]
    fn a_state_that_cannot_be_used_is_ignored() {
        let mut c = core();
        // Without this account in it.
        let mut s = state(&c, "Trip", 1, 1);
        let me = hex::encode(c.root());
        if let Some(st) = &mut s.state {
            st.members_hex.retain(|m| *m != me);
        }
        assert!(take(&mut c, s).is_empty());
        // Without the key of its epoch.
        let mut s = state(&c, "Trip", 2, 1);
        s.keys = vec![(1, hex::encode([1; 32]))];
        assert!(take(&mut c, s).is_empty());
        // Only keys, for a group that isn't here.
        let mut s = state(&c, "Trip", 1, 1);
        s.state = None;
        assert!(take(&mut c, s).is_empty());
        // Over 64 KiB.
        let mut s = state(&c, "Trip", 1, 1);
        s.names = vec![(me, "x".repeat(MAX_STATE_JSON))];
        assert!(take(&mut c, s).is_empty());
        assert_eq!((title(&c), count(&c, "group_keys")), (None, 0));
    }

    #[test]
    fn after_leaving_only_a_newer_key_brings_it_back() {
        let mut c = core();
        let s = state(&c, "Trip", 2, 1);
        take(&mut c, s);
        c.store.db.execute("UPDATE groups SET left = 1", []).expect("left");
        let s = state(&c, "Trip", 2, 1);
        assert!(take(&mut c, s).is_empty());
        assert!(!c.is_group(&UID).expect("left"));
        let s = state(&c, "Trip", 3, 3);
        assert_eq!(take(&mut c, s).len(), 1);
        assert!(c.is_group(&UID).expect("back"));
    }

    #[test]
    fn marks_only_move_forward_and_not_far_ahead() {
        let mut c = core();
        let s = state(&c, "Trip", 1, 1);
        take(&mut c, s);
        let mark = |c: &Core, uid: [u8; 32], ms: i64| {
            let ev = c.take_group_marks(std::iter::once((uid, ms)), T0).expect("mark");
            usize::from(ev == Event::GroupsRead { groups_hex: vec![hex::encode(uid)] })
        };
        assert_eq!(mark(&c, UID, T0 - 5), 1);
        assert_eq!(mark(&c, UID, T0 - 5), 0);
        assert_eq!(mark(&c, UID, T0 - 9), 0);
        assert_eq!(mark(&c, UID, T0 + 11 * 60_000), 0, "too far ahead");
        assert_eq!(mark(&c, [8; 32], T0), 0, "not known here");
        assert_eq!(mark(&c, UID, T0), 1);
    }

    /// A state counts as shared only with the key of its epoch, the one that is held here (§7.2.2). Only
    /// a device that isn't on the list is noted.
    #[test]
    fn a_state_without_our_key_does_not_make_the_group_shared() {
        for (given, shared) in [(Some(1), 1), (Some(8), 0), (None, 0)] {
            let mut c = core();
            let held = state(&c, "Trip", 2, 1);
            assert_eq!(take(&mut c, held).len(), 1);
            assert_eq!(count(&c, "group_shared"), 0, "on the list");
            let mut s = state(&c, "Trip", 2, given.unwrap_or(1));
            if given.is_none() {
                s.keys.clear();
            }
            let part = GroupPart { states: vec![s], ..GroupPart::marker() };
            c.take_group_part(&part, &[9; 32], T0 + 20).expect("take");
            assert_eq!(title(&c), Some(("Trip".into(), 2)));
            assert_eq!(count(&c, "group_shared"), shared, "{given:?}");
        }
    }

    /// A group with 1,200 keys arrives whole on another device: the newest 1,000 of them, and then
    /// nothing more is given.
    #[test]
    fn a_very_large_group_arrives_in_steps() {
        let mut a = core();
        let store = Store::open(":memory:", &[7; 32]).expect("store");
        let mut b = Core::restore(store, &a.phrase(), "Alice", T0).expect("restore");
        b.store_cert(a.cert()).expect("store");
        b.approve_for_groups(&[a.cert().device_sign_pub], T0 + 1).expect("approve");
        let s = state(&a, "Large", 1200, 1);
        take(&mut a, s);
        a.store
            .db
            .execute(
                "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < 1199)
                 INSERT INTO group_keys (uid, epoch, key) SELECT ?1, i, randomblob(32) FROM k",
                params![&UID[..]],
            )
            .expect("keys");
        let mut rounds = 0;
        loop {
            let (list, more) = b.group_list(&a.cert().device_sign_pub, T0 + 20).expect("list");
            let given = a.answer_list(&list, more, 12 << 20, T0 + 20).expect("answer");
            if given.part.states.is_empty() {
                assert!(!given.part.more);
                break;
            }
            assert_eq!(
                b.take_group_part(&given.part, &a.cert().device_sign_pub, T0 + 20).expect("take").len(),
                1
            );
            rounds += 1;
            assert!(rounds < 10);
        }
        assert_eq!(title(&b), Some(("Large".into(), 1200)));
        assert_eq!(count(&b, "group_keys"), 1000);
        assert!(
            b.group_key(&UID, 201).expect("key").is_some() && b.group_key(&UID, 200).expect("key").is_none()
        );
    }
}
