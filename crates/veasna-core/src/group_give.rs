//! What another device of the account learns of our groups (PROTOCOL §7.2.1): the list of what is
//! held here, and the states, keys and messages the other device lacks. Reads only.

use crate::group_offers::{OFFERED, PROVED};
use crate::groups::Row;
use crate::{Core, Result, key32};
use rusqlite::{OptionalExtension, params};
use std::collections::{HashMap, HashSet};
use veasna_proto::envelope::Envelope;
use veasna_proto::group_sync::{
    GroupList, GroupPart, GroupRead, GroupState, MAX_GROUPS, MAX_IDS, MAX_IDS_ALL, MAX_KEYS, MAX_STATE_JSON,
    StateFields, key_proof, ranges,
};
use veasna_proto::identity::PublicKey;

/// The most one group takes of a round, in bytes.
const MAX_GROUP_BYTES: usize = 4 << 20;
/// What one key takes in a state: its epoch, 64 hex digits and the punctuation.
const KEY_JSON: usize = 90;
/// A state holds devices up to this size, then names, then keys, up to [`MAX_STATE_JSON`].
const DEVICES_UP_TO: usize = 44 * 1024;
const NAMES_UP_TO: usize = 52 * 1024;

/// A group as the list shows it.
pub(crate) struct HeldGroup {
    pub(crate) uid: [u8; 32],
    /// The newest epoch known here.
    pub(crate) epoch: u64,
    /// Left, or the account isn't in it any more.
    pub(crate) left: bool,
    pub(crate) read_ms: i64,
    /// What it rests on (§7.2.4).
    pub(crate) basis: i64,
}

/// A stored group message: envelope id, `hlc_ms`, epoch.
type HeldMessage = (String, i64, u64);

/// An answer to a list.
#[derive(Default)]
pub(crate) struct Given {
    pub(crate) part: GroupPart,
    pub(crate) envelopes: Vec<Envelope>,
    pub(crate) want: Vec<String>,
}

fn json_len<T: serde::Serialize>(v: &T) -> usize {
    serde_json::to_string(v).map_or(usize::MAX / 2, |j| j.len())
}

/// How many messages each group may list: at most [`MAX_IDS`], and [`MAX_IDS_ALL`] in all. Small
/// groups list everything, and the large ones share what is left.
fn shares(held: &[usize]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..held.len()).collect();
    order.sort_by_key(|i| held[*i]);
    let mut out = vec![0; held.len()];
    let mut room = MAX_IDS_ALL;
    for (done, i) in order.iter().enumerate() {
        let share = held[*i].min(MAX_IDS).min(room / (held.len() - done));
        out[*i] = share;
        room -= share;
    }
    out
}

impl Core {
    /// Every group known here: those the account is in first, the most recent first. Without those that
    /// only devices which aren't on the list gave (§7.2.4).
    pub(crate) fn held_groups(&self) -> Result<Vec<HeldGroup>> {
        let uids: Vec<(Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT uid, my_read_ms FROM groups ORDER BY max(updated_ms, coalesce(
                     (SELECT max(m.hlc_ms) FROM messages m WHERE m.conv = groups.uid), 0)) DESC, uid",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut out = Vec::with_capacity(uids.len());
        for (uid, read_ms) in uids {
            let uid = key32(&uid)?;
            let Some(g) = self.group_row(&uid)?.filter(|g| g.basis != OFFERED) else { continue };
            let left = g.left || !g.members.contains(&self.root());
            let epoch = if left { g.epoch.max(self.highest_epoch(&uid)?) } else { g.epoch };
            out.push(HeldGroup { uid, epoch, left, read_ms, basis: g.basis });
        }
        out.sort_by_key(|g| g.left);
        Ok(out)
    }

    /// The list for the own device `to`, and whether more groups are held than it names. A group that
    /// isn't proved isn't named, so the other device gives it whole.
    pub(crate) fn group_list(&self, to: &PublicKey, now_ms: i64) -> Result<(Vec<GroupList>, bool)> {
        let mut groups = self.held_groups()?;
        groups.retain(|g| g.basis == PROVED);
        let more = groups.len() > MAX_GROUPS;
        groups.truncate(MAX_GROUPS);
        let mut held = Vec::with_capacity(groups.len());
        for g in &groups {
            held.push(if g.left { 0 } else { self.count_messages(&g.uid)? });
        }
        let mut skips = MAX_IDS_ALL;
        let mut out = Vec::with_capacity(groups.len());
        for (g, share) in groups.iter().zip(shares(&held)) {
            let mut l = GroupList {
                group_uid_hex: hex::encode(g.uid),
                epoch: g.epoch,
                left: g.left,
                ..GroupList::default()
            };
            if !g.left {
                l.keys = ranges(&self.key_epochs(&g.uid, g.epoch)?);
                let mut ids = self.held_messages(&g.uid, share + 1)?;
                if ids.len() > share {
                    ids.truncate(share);
                    l.from_ms = ids.last().map_or(i64::MAX, |m| m.1);
                }
                l.skip = self.not_taken(&g.uid, l.from_ms, skips.min(MAX_IDS))?;
                skips -= l.skip.len();
                l.read_ms = self.mark_to_tell(&g.uid, g.read_ms, now_ms)?;
                l.key_proof = self.group_key(&g.uid, g.epoch)?.map(|k| {
                    let me = self.cert().device_sign_pub;
                    hex::encode(key_proof(&k, &self.root(), &g.uid, g.epoch, &me, to))
                });
                (l.ids, l.hlcs) = ids.into_iter().map(|m| (m.0, m.1)).unzip();
            }
            out.push(l);
        }
        Ok((out, more))
    }

    /// What the device that sent `list` lacks, as far as `room` (bytes) allows, and what this device
    /// lacks itself. `more`: the list leaves out groups the other device holds.
    pub(crate) fn answer_list(
        &self,
        list: &[GroupList],
        more: bool,
        mut room: usize,
        now_ms: i64,
    ) -> Result<Given> {
        let theirs: HashMap<[u8; 32], &GroupList> =
            list.iter().take(MAX_GROUPS).filter_map(|l| Some((l.uid().ok()?, l))).collect();
        let mine = self.held_groups()?;
        let mut out = Given { part: GroupPart::marker(), ..Given::default() };
        for g in mine.iter().filter(|g| !g.left) {
            let their = theirs.get(&g.uid).copied();
            if their.is_none_or(|t| t.left && t.epoch >= g.epoch) && (their.is_some() || more) {
                continue;
            }
            if g.basis != PROVED && their.is_some_and(|t| !t.left) {
                continue; // It has the group: what it holds comes here first.
            }
            self.give_group(g, their, &mut room, &mut out, now_ms)?;
        }
        (out.part.ask, out.want) = self.ask_list(list, &mine, None)?;
        Ok(out)
    }

    /// What this device lacks of a list, for a device that gets no groups from here (§7.2.3): it says
    /// nothing about groups, epochs or keys that the list doesn't name itself.
    /// What it said before is kept apart (§7.2.4), and isn't asked for again.
    pub(crate) fn only_ask(&self, list: &[GroupList], from: &PublicKey) -> Result<Given> {
        let (mut ask, want) = self.ask_list(list, &self.held_with(list, from)?, Some(from))?;
        for a in &mut ask {
            let Some(their) = list.iter().find(|l| l.group_uid_hex == a.group_uid_hex) else { continue };
            let mut shared = a.newest_epochs();
            shared.retain(|e| their.has_key(*e));
            a.keys = ranges(&shared);
            a.epoch = a.epoch.min(their.epoch);
            a.left = false;
        }
        Ok(Given { part: GroupPart { ask, ..GroupPart::marker() }, want, ..Given::default() })
    }

    /// The groups held here, together with what `from` said about those in its list.
    fn held_with(&self, list: &[GroupList], from: &PublicKey) -> Result<Vec<HeldGroup>> {
        let mut held = self.held_groups()?;
        for uid in list.iter().take(MAX_GROUPS).filter_map(|l| l.uid().ok()) {
            let offer = self.offer(&uid, from)?;
            let place = held.iter_mut().find(|g| g.uid == uid);
            match (offer, place) {
                (Some(o), Some(g)) => {
                    g.left &= o.left || o.epoch <= g.epoch;
                    g.epoch = g.epoch.max(o.epoch);
                }
                (Some(o), None) => {
                    held.push(HeldGroup { uid, epoch: o.epoch, left: o.left, read_ms: 0, basis: OFFERED });
                }
                (None, _) => {}
            }
        }
        Ok(held)
    }

    /// The states and keys, and the messages, that a list names and this device lacks. `apart`: the list
    /// is from this device, whose word is kept apart.
    fn ask_list(
        &self,
        list: &[GroupList],
        mine: &[HeldGroup],
        apart: Option<&PublicKey>,
    ) -> Result<(Vec<GroupList>, Vec<String>)> {
        // From a device on the list, a proved state is worth asking for whatever is held without.
        let counts = |g: &&HeldGroup| apart.is_some() || g.basis == PROVED;
        let mine: HashMap<[u8; 32], &HeldGroup> = mine.iter().filter(counts).map(|g| (g.uid, g)).collect();
        let theirs: HashMap<[u8; 32], &GroupList> =
            list.iter().take(MAX_GROUPS).filter_map(|l| Some((l.uid().ok()?, l))).collect();
        let (mut ask, mut want) = (Vec::new(), Vec::new());
        for (uid, their) in theirs.iter().filter(|(_, t)| !t.left) {
            let held = mine.get(uid).copied();
            if let Some(from) = apart
                && !self.room_for(uid, from)?
            {
                continue;
            }
            ask.extend(self.ask_for(their, held, apart)?);
            let room = MAX_IDS_ALL.saturating_sub(want.len());
            want.extend(self.want_of(uid, their, held, room)?);
        }
        Ok((ask, want))
    }

    /// Adds what the other device lacks of one group.
    fn give_group(
        &self,
        g: &HeldGroup,
        their: Option<&GroupList>,
        room: &mut usize,
        out: &mut Given,
        now_ms: i64,
    ) -> Result<()> {
        if out.part.states.len() >= MAX_GROUPS {
            out.part.more = true;
            return Ok(());
        }
        let start = (*room).min(MAX_GROUP_BYTES);
        let mut left = start;
        let (state, cut) = self.state_for(&g.uid, their, &mut left, now_ms)?;
        out.part.more |= cut;
        if state.is_none() && (their.is_none() || (cut && their.is_some_and(|t| t.left))) {
            return Ok(());
        }
        let read_ms = self.mark_to_tell(&g.uid, g.read_ms, now_ms)?;
        if read_ms > their.map_or(0, |t| t.read_ms) {
            out.part.reads.push(GroupRead { group_uid_hex: hex::encode(g.uid), read_ms });
        }
        let cut = self.messages_for(&g.uid, their, state.as_ref(), &mut left, &mut out.envelopes)?;
        out.part.more |= cut;
        out.part.states.extend(state);
        *room -= start - left;
        Ok(())
    }

    /// The group as held here, for a device that holds what `their` says: the whole state when its
    /// epoch is older or it has none, and the keys it lacks. `None` when it lacks nothing. The flag
    /// says that something didn't fit and has to come later.
    pub(crate) fn state_for(
        &self,
        uid: &[u8; 32],
        their: Option<&GroupList>,
        room: &mut usize,
        now_ms: i64,
    ) -> Result<(Option<GroupState>, bool)> {
        let me = self.root();
        let Some(g) =
            self.group_row(uid)?.filter(|g| g.basis != OFFERED && !g.left && g.members.contains(&me))
        else {
            return Ok((None, false));
        };
        let whole = their.is_none_or(|t| t.epoch < g.epoch);
        let mut keys = self.keys_to_give(uid, g.epoch)?;
        keys.retain(|(e, _)| their.is_none_or(|t| !t.has_key(*e) && !t.too_old(*e)));
        if !whole && keys.is_empty() {
            return Ok((None, false));
        }
        let mut st = GroupState { group_uid_hex: hex::encode(uid), epoch: g.epoch, ..GroupState::default() };
        let mut keys = keys.into_iter().map(|(e, k)| (e, hex::encode(k)));
        // The key of the newest epoch first: without it the state can't be used.
        st.keys.extend(keys.next());
        if whole {
            self.fill_state(&mut st, uid, &g, now_ms)?;
        }
        let mut size = json_len(&st);
        let mut cut = false;
        for k in keys {
            if size + KEY_JSON > MAX_STATE_JSON {
                cut = true;
                break;
            }
            size += KEY_JSON;
            st.keys.push(k);
        }
        if size > *room {
            return Ok((None, true));
        }
        *room -= size;
        Ok((Some(st), cut))
    }

    /// Name, members, roles, and as much of the members' devices and names as fits.
    fn fill_state(&self, st: &mut GroupState, uid: &[u8; 32], g: &Row, now_ms: i64) -> Result<()> {
        st.state = Some(StateFields::from(&g.state()));
        st.by_hex = g.by.map(hex::encode);
        st.before = g.before.as_ref().map(StateFields::from);
        if json_len(st) > DEVICES_UP_TO {
            st.before = None;
        }
        // The devices of contacts come with the contacts (§7.1), so the others go first.
        let contacts = self.approved_roots()?;
        let mut members = g.members.clone();
        members.sort_by_key(|m| contacts.contains(m));
        let mut size = json_len(st);
        for m in self.member_devices(uid, &members, now_ms)?.members {
            let n = json_len(&m) + 1;
            if size + n <= DEVICES_UP_TO {
                size += n;
                st.devices.push(m);
            }
        }
        for m in &members {
            let Some(name) = self.group_name(m)? else { continue };
            let entry = (hex::encode(m), name);
            let n = json_len(&entry) + 1;
            if size + n <= NAMES_UP_TO {
                size += n;
                st.names.push(entry);
            }
        }
        Ok(())
    }

    /// Adds the messages the other device doesn't list, the newest first, as far as `room` allows.
    /// Only messages whose key it holds, or gets with `state`. True when some didn't fit.
    fn messages_for(
        &self,
        uid: &[u8; 32],
        their: Option<&GroupList>,
        state: Option<&GroupState>,
        room: &mut usize,
        out: &mut Vec<Envelope>,
    ) -> Result<bool> {
        let listed: HashSet<&str> =
            their.iter().flat_map(|t| t.ids.iter().chain(&t.skip)).map(String::as_str).collect();
        let from_ms = their.map_or(0, |t| t.from_ms);
        let given: HashSet<u64> = state.iter().flat_map(|s| s.keys.iter().map(|k| k.0)).collect();
        for (id, hlc_ms, epoch) in self.held_messages(uid, MAX_IDS)? {
            if from_ms > 0 && hlc_ms <= from_ms {
                break;
            }
            let opens = given.contains(&epoch) || their.is_some_and(|t| t.has_key(epoch));
            if !opens || listed.contains(id.as_str()) {
                continue;
            }
            if !self.give_message(&id, room, out)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Adds one stored group message. False when `room` doesn't allow it.
    fn give_message(&self, env_id: &str, room: &mut usize, out: &mut Vec<Envelope>) -> Result<bool> {
        let json: String = self.store.db.query_row(
            "SELECT json FROM envelopes WHERE env_id = ?1 AND group_epoch IS NOT NULL",
            params![env_id],
            |r| r.get(0),
        )?;
        if json.len() + 1 > *room {
            return Ok(false);
        }
        *room -= json.len() + 1;
        out.push(Envelope::from_json(&json)?);
        Ok(true)
    }

    /// The group messages of `want`, as far as `room` allows and at most [`MAX_GROUP_BYTES`] for one
    /// group. True when some didn't fit.
    pub(crate) fn give_group_messages(
        &self,
        want: &[String],
        room: &mut usize,
        out: &mut Vec<Envelope>,
    ) -> Result<bool> {
        let mut per_group: HashMap<Vec<u8>, usize> = HashMap::new();
        let mut cut = false;
        for id in want {
            let uid: Option<Vec<u8>> = self
                .store
                .db
                .query_row(
                    "SELECT conv FROM envelopes WHERE env_id = ?1 AND group_epoch IS NOT NULL",
                    params![id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(uid) = uid else { continue };
            let uid32 = key32(&uid)?;
            if !self.is_group(&uid32)? || self.group_row(&uid32)?.is_some_and(|g| g.basis == OFFERED) {
                continue;
            }
            let group = per_group.entry(uid).or_insert(MAX_GROUP_BYTES);
            let mut left = (*group).min(*room);
            let start = left;
            cut |= !self.give_message(id, &mut left, out)?;
            *group -= start - left;
            *room -= start - left;
        }
        Ok(cut)
    }

    /// How far a group was read here, for a device that gets its state.
    pub(crate) fn read_to_give(&self, uid: &[u8; 32], now_ms: i64) -> Result<Option<GroupRead>> {
        let held: Option<i64> = self
            .store
            .db
            .query_row("SELECT my_read_ms FROM groups WHERE uid = ?1", params![&uid[..]], |r| r.get(0))
            .optional()?;
        let read_ms = self.mark_to_tell(uid, held.unwrap_or(0), now_ms)?;
        Ok((read_ms > 0).then(|| GroupRead { group_uid_hex: hex::encode(uid), read_ms }))
    }

    /// Asks for a group this device lacks, holds at an older epoch, or lacks keys of.
    fn ask_for(
        &self,
        their: &GroupList,
        held: Option<&HeldGroup>,
        apart: Option<&PublicKey>,
    ) -> Result<Option<GroupList>> {
        let mut ask = GroupList { group_uid_hex: their.group_uid_hex.clone(), ..GroupList::default() };
        let Some(g) = held else { return Ok(Some(ask)) };
        ask.epoch = g.epoch;
        ask.left = g.left;
        if g.left {
            return Ok((their.epoch > g.epoch).then_some(ask));
        }
        let mut mine = self.key_epochs(&g.uid, g.epoch)?;
        if let Some(from) = apart {
            mine.extend(self.offered_epochs(&g.uid, from)?);
            mine.sort_by_key(|e| std::cmp::Reverse(*e));
            mine.dedup();
        }
        let known: HashSet<u64> = mine.iter().copied().collect();
        let lacks_key = their.newest_epochs().iter().any(|e| *e <= their.epoch && !known.contains(e));
        ask.keys = ranges(&mine);
        Ok((their.epoch > g.epoch || lacks_key).then_some(ask))
    }

    /// The listed messages this device doesn't have, at most `room`.
    fn want_of(
        &self,
        uid: &[u8; 32],
        their: &GroupList,
        held: Option<&HeldGroup>,
        room: usize,
    ) -> Result<Vec<String>> {
        let mut out = Vec::new();
        if held.is_some_and(|g| g.left && their.epoch <= g.epoch) || their.ids.len() != their.hlcs.len() {
            return Ok(out);
        }
        // Nothing older than the newest messages kept in step here.
        let mine = self.held_messages(uid, MAX_IDS)?;
        let from_ms = if mine.len() < MAX_IDS { 0 } else { mine.last().map_or(0, |m| m.1) };
        for (id, hlc_ms) in their.ids.iter().zip(&their.hlcs).take(MAX_IDS) {
            if out.len() >= room {
                break;
            }
            if *hlc_ms > from_ms && !self.has_or_refused(id)? {
                out.push(id.clone());
            }
        }
        Ok(out)
    }

    /// Whether an envelope is stored here, waits here, or was refused.
    fn has_or_refused(&self, env_id: &str) -> Result<bool> {
        let stored = self
            .store
            .db
            .query_row("SELECT 1 FROM envelopes WHERE env_id = ?1", params![env_id], |_| Ok(()))
            .optional()?;
        Ok(stored.is_some() || self.is_waiting(env_id)? || self.skipped(env_id)?)
    }

    fn count_messages(&self, uid: &[u8; 32]) -> Result<usize> {
        let n: i64 = self.store.db.query_row(
            "SELECT count(*) FROM envelopes WHERE conv = ?1 AND group_epoch IS NOT NULL",
            params![&uid[..]],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as usize)
    }

    /// The newest group messages stored (messages, edits, deletes, reactions and notes), the newest
    /// first. Group events aren't among them.
    fn held_messages(&self, uid: &[u8; 32], max: usize) -> Result<Vec<HeldMessage>> {
        let mut st = self.store.db.prepare(
            "SELECT env_id, hlc_ms, group_epoch FROM envelopes WHERE conv = ?1 AND group_epoch IS NOT NULL
             ORDER BY hlc_ms DESC, env_id DESC LIMIT ?2",
        )?;
        let rows = st.query_map(params![&uid[..], max as i64], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Messages of a group later than `from_ms` that wait here, or that this device was given and
    /// doesn't take.
    fn not_taken(&self, uid: &[u8; 32], from_ms: i64, max: usize) -> Result<Vec<String>> {
        let mut st = self.store.db.prepare(
            "SELECT id FROM (
                 SELECT env_id AS id, hlc_ms FROM group_waiting WHERE uid = ?1
                 UNION
                 SELECT s.env_id, s.hlc_ms FROM history_skip s WHERE s.conv = ?1
                 AND (s.held = 0 OR EXISTS (SELECT 1 FROM pq_held h WHERE h.env_id = s.env_id))
             ) n WHERE hlc_ms > ?2 AND NOT EXISTS (SELECT 1 FROM envelopes e WHERE e.env_id = n.id)
             ORDER BY hlc_ms DESC LIMIT ?3",
        )?;
        let rows = st.query_map(params![&uid[..], from_ms, max as i64], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The epochs up to `epoch` whose key is held, the newest first.
    fn key_epochs(&self, uid: &[u8; 32], epoch: u64) -> Result<Vec<u64>> {
        let mut st = self.store.db.prepare(
            "SELECT epoch FROM group_keys WHERE uid = ?1 AND epoch BETWEEN 1 AND ?2 ORDER BY epoch DESC",
        )?;
        let rows = st.query_map(params![&uid[..], epoch as i64], |r| Ok(r.get::<_, i64>(0)? as u64))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The keys of the newest [`MAX_KEYS`] epochs up to `epoch`, the newest first.
    fn keys_to_give(&self, uid: &[u8; 32], epoch: u64) -> Result<Vec<(u64, [u8; 32])>> {
        let mut st = self.store.db.prepare(
            "SELECT epoch, key FROM group_keys WHERE uid = ?1 AND epoch BETWEEN 1 AND ?2
             ORDER BY epoch DESC LIMIT ?3",
        )?;
        let rows = st.query_map(params![&uid[..], epoch as i64, MAX_KEYS as i64], |r| {
            Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (e, k) = r?;
            out.push((e, key32(&k)?));
        }
        Ok(out)
    }

    /// The name a member last sent in a group.
    fn group_name(&self, root: &PublicKey) -> Result<Option<String>> {
        Ok(self
            .store
            .db
            .query_row("SELECT name FROM group_names WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const HOUR: i64 = 3_600_000;

    #[test]
    fn small_groups_list_everything_and_large_ones_share() {
        assert_eq!(shares(&[10, 5000, 3]), vec![10, MAX_IDS, 3]);
        assert_eq!(shares(&[]), Vec::<usize>::new());
        // Six large groups and a small one share 16,000.
        let s = shares(&[9000, 9000, 9000, 100, 9000, 9000, 9000]);
        assert_eq!(s[3], 100);
        assert!(s.iter().sum::<usize>() <= MAX_IDS_ALL);
        assert!(s.iter().enumerate().all(|(i, n)| i == 3 || *n == 2650));
        // 500 groups: each one lists something.
        assert!(shares(&vec![4000; MAX_GROUPS]).iter().all(|n| *n == MAX_IDS_ALL / MAX_GROUPS));
    }
    const T0: i64 = 1_767_225_600_000;

    /// A device in one group, and a stored message to copy.
    fn device() -> (Core, [u8; 32], Envelope) {
        let mut c =
            Core::create(Store::open(":memory:", &[7; 32]).expect("store"), "Alice", T0).expect("account");
        let uid = [1; 32];
        group(&c, &uid, 1);
        c.send_text(&uid, "hello", None, T0 + 1).expect("send");
        let id = c.messages(&uid, 1).expect("m")[0].env_id.clone();
        let json: String = c
            .store
            .db
            .query_row("SELECT json FROM envelopes WHERE env_id = ?1", params![id], |r| r.get(0))
            .expect("stored");
        (c, uid, Envelope::from_json(&json).expect("envelope"))
    }

    /// A group with only us in it, with a key for each epoch up to `epoch`.
    fn group(c: &Core, uid: &[u8; 32], epoch: u64) {
        let me = c.root();
        let st = veasna_proto::group_admin::State {
            members: vec![me],
            order: vec![me],
            admins: vec![me],
            owner: Some(me),
            title: "Trip".into(),
            succession: None,
        }
        .tidy();
        let db = &c.store.db;
        db.execute(
            "INSERT INTO groups (uid, epoch, members, created_ms, updated_ms) VALUES (?1, 1, '[]', ?2, ?2)",
            params![&uid[..], T0],
        )
        .expect("group");
        c.set_group_state(uid, epoch, &st, Some(me), None, T0).expect("state");
        db.execute(
            "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < ?2)
             INSERT INTO group_keys (uid, epoch, key) SELECT ?1, i, randomblob(32) FROM k",
            params![&uid[..], epoch as i64],
        )
        .expect("keys");
    }

    /// Stores `n` more messages like `env`, a second apart, each with `pad` more hex digits.
    fn messages(c: &Core, uid: &[u8; 32], env: &Envelope, n: i64, pad: usize) {
        let mut env = env.clone();
        env.ciphertext.push_str(&"0".repeat(pad));
        for i in 0..n {
            env.id = format!("{i:032x}{}", hex::encode(&uid[..16]));
            env.hlc_ms = T0 + 1000 * (i + 1);
            c.store
                .db
                .execute(
                    "INSERT INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                    params![env.id, &uid[..], env.hlc_ms, env.to_json()],
                )
                .expect("insert");
        }
    }

    #[test]
    fn a_list_names_the_newest_messages_and_how_far_back_it_goes() {
        let (c, uid, env) = device();
        messages(&c, &uid, &env, 4100, 0);
        let (list, more) = c.group_list(&[9; 32], T0 + HOUR).expect("list");
        assert!(!more && list.len() == 1);
        let l = &list[0];
        assert_eq!((l.ids.len(), l.hlcs.len()), (MAX_IDS, MAX_IDS));
        assert_eq!(l.hlcs[0], T0 + 1000 * 4100, "the newest first");
        assert_eq!(l.from_ms, l.hlcs[MAX_IDS - 1]);
        // A device that holds as much as it lists isn't given what is older.
        let given = c.answer_list(&list, false, 12 << 20, T0 + HOUR).expect("answer");
        assert!(given.envelopes.is_empty() && given.want.is_empty() && given.part == GroupPart::marker());
        // Another four large groups: 16,000 ids in all.
        for g in 2..=5 {
            group(&c, &[g; 32], 1);
            messages(&c, &[g; 32], &env, 4100, 0);
        }
        let (list, _) = c.group_list(&[9; 32], T0 + HOUR).expect("list");
        assert_eq!(list.iter().map(|l| l.ids.len()).sum::<usize>(), MAX_IDS_ALL);
        assert!(list.iter().all(|l| l.from_ms > 0 && l.ids.len() == MAX_IDS_ALL / 5));
    }

    #[test]
    fn a_list_names_500_groups_and_says_that_there_are_more() {
        let (c, uid, _) = device();
        for g in 0..505u32 {
            let mut other = [2; 32];
            other[..4].copy_from_slice(&g.to_be_bytes());
            group(&c, &other, 1);
        }
        let (list, more) = c.group_list(&[9; 32], T0 + HOUR).expect("list");
        assert_eq!((list.len(), more), (MAX_GROUPS, true));
        // The other device holds the rest too as far as we know, so it isn't given.
        let given = c.answer_list(&list, more, 12 << 20, T0 + HOUR).expect("answer");
        assert!(given.part.states.is_empty());
        // A new device gets 500 at most in one answer, and hears that there are more.
        let given = c.answer_list(&[], false, 64 << 20, T0 + HOUR).expect("answer");
        assert_eq!((given.part.states.len(), given.part.more), (MAX_GROUPS, true));
        assert!(list.iter().any(|l| l.group_uid_hex == hex::encode(uid)), "the most recent is there");
    }

    #[test]
    fn one_group_takes_4_mib_of_an_answer_and_all_of_them_the_room_there_is() {
        let (c, uid, env) = device();
        messages(&c, &uid, &env, 100, 50_000);
        let size = |g: &Given| {
            g.envelopes.iter().map(|e| e.to_json().len()).sum::<usize>()
                + g.part.states.iter().map(json_len).sum::<usize>()
        };
        let one = c.answer_list(&[], false, 12 << 20, T0 + HOUR).expect("answer");
        assert!(one.part.more && one.part.states.len() == 1);
        assert!(size(&one) <= MAX_GROUP_BYTES && size(&one) > MAX_GROUP_BYTES - 128 * 1024);
        assert_eq!(one.envelopes[0].hlc_ms, T0 + 100_000, "the newest first");
        for g in 2..=5 {
            group(&c, &[g; 32], 1);
            messages(&c, &[g; 32], &env, 100, 50_000);
        }
        let all = c.answer_list(&[], false, 10 << 20, T0 + HOUR).expect("answer");
        assert!(all.part.more && size(&all) <= 10 << 20);
        // What was asked for by id has the same limits.
        let want: Vec<String> = c.held_messages(&uid, 200).expect("held").into_iter().map(|m| m.0).collect();
        let (mut room, mut out) = (12 << 20, Vec::new());
        assert!(c.give_group_messages(&want, &mut room, &mut out).expect("give"));
        assert!(out.iter().map(|e| e.to_json().len()).sum::<usize>() <= MAX_GROUP_BYTES);
    }

    #[test]
    fn a_state_stays_under_64_kib_and_the_other_keys_follow() {
        let (c, uid, _) = device();
        let many = [6; 32];
        group(&c, &many, 1200);
        let mut their = GroupList { group_uid_hex: hex::encode(many), ..GroupList::default() };
        let mut keys: Vec<u64> = Vec::new();
        let mut rounds = 0;
        loop {
            let mut room = 12 << 20;
            let (st, cut) = c.state_for(&many, Some(&their), &mut room, T0 + HOUR).expect("state");
            let Some(st) = st else { break };
            assert!(json_len(&st) <= MAX_STATE_JSON);
            assert_eq!(st.state.is_some(), rounds == 0, "the state once, then only keys");
            keys.extend(st.keys.iter().map(|k| k.0));
            their.epoch = st.epoch;
            their.keys = ranges(&keys);
            rounds += 1;
            assert_eq!(cut, keys.len() < MAX_KEYS);
        }
        assert_eq!(keys, (201..=1200).rev().collect::<Vec<u64>>(), "the newest 1,000, each once");
        assert!(rounds > 1);
        assert!(c.is_group(&uid).expect("group"));
    }
}
