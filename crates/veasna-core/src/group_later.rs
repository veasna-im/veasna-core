//! What members change in a group while the state it rests on waits here for an answer (PROTOCOL
//! §7.2.4). Their event doesn't fit what this device holds, but it fits what an own device said that
//! isn't on the list. It is kept, and judged again after the answer, or when the group is proved
//! another way. Local only: nothing is sent.

use crate::group_offers::{BEFORE, MAX_EPOCH, OFFERED, Offer};
use crate::group_wait::Route;
use crate::groups::Row;
use crate::{ContactState, Core, Error, Event, Late, Result, key32};
use rusqlite::params;
use std::collections::HashMap;
use veasna_proto::body::Body;
use veasna_proto::envelope::{Envelope, Opened};
use veasna_proto::group::{EpochKey, GroupEvent};
use veasna_proto::group_admin::{Change, Held, Judge, judge};
use veasna_proto::identity::PublicKey;

/// How long an event waits: as long as a sender keeps trying to deliver one.
const WAIT_MS: i64 = 30 * 86_400_000;
/// How many wait of one sender in one group, for one group, and for all. Those for the lowest epochs, and
/// the oldest, go first.
const ONE_SENDER: i64 = 8;
const ONE_GROUP: i64 = 32;
const ALL_GROUPS: i64 = 128;
/// The largest one that is kept.
const MAX_JSON: usize = 128 << 10;

/// `group_events_waiting.tried`: judged, and it still waits. Any other value: it is due.
const WAITS: i64 = 1;
const IN_HAND: i64 = 2;

/// What an event is worth against the state held now.
enum Worth {
    Counts,
    Loses,
    Refused,
}

/// An event as [`judge`] takes it.
pub(crate) fn change_of<'a>(sender: &PublicKey, hlc_ms: i64, k: &'a EpochKey) -> Change<'a> {
    Change {
        sender: *sender,
        epoch: k.epoch,
        hlc_ms,
        members: &k.members,
        order: k.order.as_deref(),
        title: &k.title,
        admins: k.admins.as_deref(),
        owner: k.owner,
        succession: k.succession,
        votes: k.votes.as_ref(),
    }
}

impl Core {
    /// Keeps a member's event that would be refused now and rests on a state that waits for an answer.
    /// True when it waits.
    pub(crate) fn event_waits(
        &self,
        env: &Envelope,
        opened: &Opened,
        ev: &GroupEvent,
        now_ms: i64,
    ) -> Result<bool> {
        let Ok(k) = ev.check() else { return Ok(false) };
        let (uid, me) = (k.group_uid, self.root());
        let sender = opened.sender_cert.user_root_pub;
        if uid != opened.conv_uid || k.epoch > MAX_EPOCH || !k.members.contains(&me) {
            return Ok(false);
        }
        let Some(g) = self.group_row(&uid)?.filter(|g| !g.left) else { return Ok(false) };
        if self.is_blocked(&sender)?
            || (sender == me && !self.is_group_device(&opened.sender_cert.device_sign_pub)?)
        {
            return Ok(false);
        }
        let mut open = self.unanswered(&uid, &g)?;
        let change = change_of(&sender, opened.hlc_ms, &k);
        match self.worth(&g, &change)? {
            Worth::Counts => return Ok(false),
            // The event of the state that waits isn't kept: it settles whether that is still the later one.
            Worth::Loses => open.retain(|o| o.epoch < k.epoch),
            Worth::Refused => {}
        }
        if !self.rests_on(&uid, &open, &change)? {
            return Ok(false);
        }
        self.keep_event(env, &uid, &change, &opened.body_json, now_ms)?;
        Ok(true)
    }

    /// What [`Core::take_group_event`] makes of the change against what is held now.
    fn worth(&self, g: &Row, c: &Change<'_>) -> Result<Worth> {
        let judged = || match judge(Some(&g.held()), c) {
            Judge::Refuse => Worth::Refused,
            Judge::Lost => Worth::Loses,
            _ => Worth::Counts,
        };
        if c.sender == self.root() {
            return Ok(if g.basis == OFFERED { Worth::Counts } else { judged() });
        }
        let contact = self.contact_state(&c.sender)? == Some(ContactState::Approved);
        let proves = contact && c.members.contains(&c.sender);
        if g.basis == OFFERED {
            return Ok(if proves { Worth::Counts } else { Worth::Refused });
        }
        if g.basis == BEFORE && proves && self.after_update(c.hlc_ms)? {
            return Ok(Worth::Counts);
        }
        let may = g.members.contains(&c.sender) || (g.basis == BEFORE && contact);
        Ok(if may { judged() } else { Worth::Refused })
    }

    /// Whether the change fits what one of these devices said, or what members changed after that and
    /// waits here too.
    pub(crate) fn rests_on(&self, uid: &[u8; 32], offers: &[Offer], c: &Change<'_>) -> Result<bool> {
        if offers.is_empty() {
            return Ok(false);
        }
        let fits = |h: &Held| {
            h.state.members.contains(&c.sender) && !matches!(judge(Some(h), c), Judge::Refuse | Judge::Lost)
        };
        let events = self.waiting_events(uid)?;
        for o in offers {
            let mut h = o.held();
            if fits(&h) {
                return Ok(true);
            }
            for (sender, hlc_ms, k) in &events {
                if !h.state.members.contains(sender) {
                    continue;
                }
                let Judge::Accept { state, replaces, .. } = judge(Some(&h), &change_of(sender, *hlc_ms, k))
                else {
                    continue;
                };
                let before = if replaces { h.before } else { Some(h.state) };
                h = Held { epoch: k.epoch, state, by: Some(*sender), before };
                if fits(&h) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Who signed the events that wait for a group, when, and what they say, by epoch.
    fn waiting_events(&self, uid: &[u8; 32]) -> Result<Vec<(PublicKey, i64, EpochKey)>> {
        let mut st = self.store.db.prepare(
            "SELECT sender, hlc_ms, body FROM group_events_waiting WHERE uid = ?1 ORDER BY epoch, hlc_ms",
        )?;
        let mut rows = st.query(params![&uid[..]])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let sender = key32(&r.get::<_, Vec<u8>>(0)?)?;
            let Some(ev) = Body::parse(&r.get::<_, String>(2)?).group_event else { continue };
            if let Ok(k) = ev.check() {
                out.push((sender, r.get(1)?, k));
            }
        }
        Ok(out)
    }

    /// Whether events of members wait for this group.
    pub(crate) fn has_waiting_events(&self, uid: &[u8; 32]) -> Result<bool> {
        Ok(self.store.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM group_events_waiting WHERE uid = ?1)",
            params![&uid[..]],
            |r| r.get(0),
        )?)
    }

    fn keep_event(
        &self,
        env: &Envelope,
        uid: &[u8; 32],
        c: &Change<'_>,
        body: &str,
        now_ms: i64,
    ) -> Result<()> {
        let json = env.to_json();
        if json.len() > MAX_JSON {
            tracing::debug!("{} rests on a state that waits and is too large to keep", env.id);
            return Ok(());
        }
        let tx = self.store.db.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO group_events_waiting (env_id, uid, epoch, sender, hlc_ms, body, json, stored_ms, tried)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(env_id) DO UPDATE SET tried = ?9",
            params![env.id, &uid[..], c.epoch as i64, &c.sender[..], c.hlc_ms, body, json, now_ms, WAITS],
        )?;
        tx.execute("DELETE FROM group_events_waiting WHERE stored_ms < ?1", params![now_ms - WAIT_MS])?;
        tx.execute(
            "DELETE FROM group_events_waiting WHERE uid = ?1 AND sender = ?2 AND env_id NOT IN
                 (SELECT env_id FROM group_events_waiting WHERE uid = ?1 AND sender = ?2
                  ORDER BY epoch DESC, hlc_ms DESC LIMIT ?3)",
            params![&uid[..], &c.sender[..], ONE_SENDER],
        )?;
        tx.execute(
            "DELETE FROM group_events_waiting WHERE uid = ?1 AND env_id NOT IN
                 (SELECT env_id FROM group_events_waiting WHERE uid = ?1
                  ORDER BY epoch DESC, hlc_ms DESC LIMIT ?2)",
            params![&uid[..], ONE_GROUP],
        )?;
        tx.execute(
            "DELETE FROM group_events_waiting WHERE env_id NOT IN
                 (SELECT env_id FROM group_events_waiting ORDER BY stored_ms DESC, rowid DESC LIMIT ?1)",
            params![ALL_GROUPS],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Takes the events that waited, as if they had just arrived, once something they rest on has
    /// changed: an answer, a state, or who is a contact. What still waits stays. After those that are
    /// refused the group gets one healing key, above all of them (§4.8.7). Nothing is lost if
    /// the app stops in between: an event that was taken is known the next time.
    pub(crate) fn retake_events(&mut self, now_ms: i64) -> Result<()> {
        let due: Vec<(String, String, Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT env_id, json, uid, epoch FROM group_events_waiting WHERE tried != ?1
                 ORDER BY uid, epoch, hlc_ms",
            )?;
            let rows = st.query_map(params![WAITS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        // The highest epoch of each group among those that don't wait any more.
        let mut judged: HashMap<Vec<u8>, i64> = HashMap::new();
        for (id, json, uid, epoch) in due {
            self.store.db.execute(
                "UPDATE group_events_waiting SET tried = ?2 WHERE env_id = ?1",
                params![id, IN_HAND],
            )?;
            if let Ok(env) = Envelope::from_json(&json) {
                match self.take(&env, now_ms, Route::default()) {
                    // The database failed, not the envelope: it stays for the next try.
                    Err(Error::Store(e)) => {
                        tracing::warn!("a group event that waited is not taken yet: {e}");
                        continue;
                    }
                    Err(e) => tracing::debug!("{id} waited for an answer and is refused: {e}"),
                    Ok(Event::Ignored | Event::Duplicate) => {}
                    Ok(event) => self.late.push(Late { event, env_id: String::new(), random_id: 0 }),
                }
            }
            // One that waits again was marked so.
            let gone = self.store.db.execute(
                "DELETE FROM group_events_waiting WHERE env_id = ?1 AND tried != ?2",
                params![id, WAITS],
            )?;
            if gone > 0 {
                let top = judged.entry(uid).or_insert(epoch);
                *top = epoch.max(*top);
            }
        }
        for (uid, epoch) in judged {
            self.heal_above(&key32(&uid)?, epoch as u64, now_ms)?;
        }
        Ok(())
    }
}
