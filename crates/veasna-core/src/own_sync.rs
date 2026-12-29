//! One sync between two devices of the account, step by step (PROTOCOL §7.2 and §7.2.1). The network
//! layer carries the messages; what is in them, and whether another round follows, is decided here.
//!
//! The groups' part goes only to a device that has said it takes groups, and only when something
//! about groups changed here since the last complete round with it, or once a day.

use crate::history::MAX_REPLY_BYTES;
use crate::{Core, Event, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::envelope::Envelope;
use veasna_proto::frames::{BlobWant, SyncChat};
use veasna_proto::group_sync::{GroupPart, MAX_GROUPS};
use veasna_proto::identity::{DeviceCert, PublicKey};

/// A device that has nothing new still compares groups this often.
const AGAIN_MS: i64 = 86_400_000;

/// What the dialing device opens a sync with: `sync_offer`.
#[derive(Clone, Debug)]
pub struct SyncOpening {
    pub chats: Vec<SyncChat>,
    pub groups: Option<GroupPart>,
    /// Kept by the dialing device until the sync ends.
    pub round: SyncRound,
}

/// How a sync goes, on the dialing device.
#[derive(Clone, Copy, Debug, Default)]
pub struct SyncRound {
    /// [`Core::group_changes`] when the list was made.
    change: i64,
    /// The offer listed our groups.
    listed: bool,
    /// The other device said for the first time that it takes groups.
    met: bool,
    /// Something was held back for the next round.
    more: bool,
    took: bool,
}

/// The answer to an offer: `sync_reply`.
#[derive(Clone, Debug, Default)]
pub struct SyncAnswer {
    pub envelopes: Vec<Envelope>,
    pub want: Vec<String>,
    pub groups: Option<GroupPart>,
    /// What the offer changed here.
    pub events: Vec<Event>,
}

/// What `sync_wanted` carries.
pub type SyncRest = (Vec<Envelope>, Option<GroupPart>);

/// What one message of a sync brought.
#[derive(Clone, Debug, Default)]
pub struct SyncTaken {
    /// Envelopes that were new.
    pub count: u32,
    /// Their events. They are old messages: nothing to notify about.
    pub events: Vec<Event>,
    /// What changed about groups and about this device.
    pub group_events: Vec<Event>,
}

impl Core {
    /// Opens a sync with another own device.
    pub fn sync_open(&self, device: &PublicKey, now_ms: i64) -> Result<SyncOpening> {
        let chats = self.sync_offer_to(device, 0)?;
        let mut round = SyncRound { change: self.group_changes()?, ..SyncRound::default() };
        let mut groups = GroupPart::marker();
        if self.is_own_device(device, now_ms)? && self.group_round_due(device, now_ms)? {
            match self.group_list(now_ms) {
                Ok((list, more)) => {
                    groups.list = Some(list);
                    groups.more = more;
                    round.listed = true;
                }
                // The chats with contacts go on without the groups.
                Err(e) => tracing::warn!("groups for another device of ours: {e}"),
            }
        }
        Ok(SyncOpening { chats, groups: Some(groups), round })
    }

    /// Answers another own device's offer.
    pub fn sync_respond(
        &mut self,
        chats: &[SyncChat],
        since_ms: i64,
        groups: Option<&GroupPart>,
        peer: &DeviceCert,
        now_ms: i64,
    ) -> Result<SyncAnswer> {
        let (envelopes, want, bytes) = self.answer_chats(chats, since_ms, peer)?;
        let mut out = SyncAnswer { envelopes, want, ..SyncAnswer::default() };
        let known = self.is_group_peer(peer, now_ms)?;
        let Some(theirs) = groups.filter(|_| known) else {
            self.note_takes_groups(&peer.device_sign_pub, false)?;
            return Ok(out);
        };
        self.note_takes_groups(&peer.device_sign_pub, true)?;
        let room = MAX_REPLY_BYTES.saturating_sub(bytes);
        out.groups = Some(GroupPart::marker());
        let Some(list) = &theirs.list else { return Ok(out) };
        let marks = list.iter().take(MAX_GROUPS).filter_map(|l| Some((l.uid().ok()?, l.read_ms)));
        let given = self
            .take_group_marks(marks, now_ms)
            .and_then(|read| Ok((read, self.answer_list(list, theirs.more, room, now_ms)?)));
        match given {
            Ok((read, given)) => {
                out.envelopes.extend(given.envelopes);
                out.want.extend(given.want);
                out.groups = Some(given.part);
                out.events.extend(Some(read).filter(|e| *e != Event::Ignored));
            }
            Err(e) => tracing::warn!("groups for another device of ours: {e}"),
        }
        Ok(out)
    }

    /// Takes the answer to our offer.
    pub fn sync_take_reply(
        &mut self,
        round: &mut SyncRound,
        envelopes: &[Envelope],
        groups: Option<&GroupPart>,
        peer: &DeviceCert,
        now_ms: i64,
    ) -> Result<SyncTaken> {
        let known = self.is_group_peer(peer, now_ms)?;
        let groups = groups.filter(|_| known);
        let before = self.group_changes()?;
        if groups.is_some() && !self.takes_groups(&peer.device_sign_pub)? {
            round.met = !round.listed;
        }
        self.note_takes_groups(&peer.device_sign_pub, groups.is_some())?;
        round.listed &= groups.is_some();
        let listed = round.listed;
        round.more |= groups.is_some_and(|g| g.more);
        let taken = self.take_sync(envelopes, groups.filter(|_| listed), peer, now_ms)?;
        round.took = self.group_changes()? != before;
        Ok(taken)
    }

    /// What the other device asked for in its answer (`sync_wanted`); `None` when there is nothing
    /// to give.
    pub fn sync_rest(
        &self,
        round: &mut SyncRound,
        want: &[String],
        groups: Option<&GroupPart>,
        peer: &DeviceCert,
        now_ms: i64,
    ) -> Result<Option<SyncRest>> {
        if peer.user_root_pub != self.root() {
            return Err(crate::Error::NotAllowed);
        }
        let mut room = MAX_REPLY_BYTES;
        let (mut envelopes, cut) = self.give_chats(want, peer, &mut room)?;
        let Some(theirs) = groups.filter(|_| round.listed) else {
            return Ok((!envelopes.is_empty()).then_some((envelopes, None)));
        };
        let mut part = GroupPart { more: cut, ..GroupPart::marker() };
        for ask in theirs.ask.iter().take(MAX_GROUPS) {
            let Ok(uid) = ask.uid() else { continue };
            let (state, cut) = self.state_for(&uid, Some(ask), &mut room, now_ms)?;
            part.more |= cut;
            part.states.extend(state);
        }
        part.more |= self.give_group_messages(want, &mut room, &mut envelopes)?;
        round.more |= part.more;
        let nothing = envelopes.is_empty() && part.states.is_empty();
        Ok((!nothing).then_some((envelopes, Some(part))))
    }

    /// Takes what we asked for in our answer.
    pub fn sync_take_rest(
        &mut self,
        envelopes: &[Envelope],
        groups: Option<&GroupPart>,
        peer: &DeviceCert,
        now_ms: i64,
    ) -> Result<SyncTaken> {
        let known = self.is_group_peer(peer, now_ms)? && self.takes_groups(&peer.device_sign_pub)?;
        self.take_sync(envelopes, groups.filter(|_| known), peer, now_ms)
    }

    /// Ends a sync on the dialing device, after everything went through. `accepted`: what the other
    /// device took of what we gave. True when another round has to follow at once: the other device
    /// just said it takes groups, or something was taken, or held back while things still move.
    pub fn sync_done(
        &mut self,
        round: &SyncRound,
        accepted: u32,
        device: &PublicKey,
        now_ms: i64,
    ) -> Result<bool> {
        let moves = round.took || (round.more && accepted > 0);
        if round.listed && !(round.more && moves) {
            self.store.db.execute(
                "UPDATE group_sync SET stamp = ?2, done_ms = ?3 WHERE device = ?1",
                params![&device[..], round.change, now_ms],
            )?;
        }
        Ok(round.met || (round.listed && moves))
    }

    /// Files to ask this own device for: those of groups only when it takes groups.
    pub fn sync_blobs(&self, peer: &DeviceCert) -> Result<Vec<BlobWant>> {
        self.missing_blobs_of(self.takes_groups(&peer.device_sign_pub)?)
    }

    /// States and marks first, so the messages after them can be opened and are quiet.
    fn take_sync(
        &mut self,
        envelopes: &[Envelope],
        groups: Option<&GroupPart>,
        peer: &DeviceCert,
        now_ms: i64,
    ) -> Result<SyncTaken> {
        let group_events = match groups {
            Some(part) => self.take_group_part(part, now_ms)?,
            None => Vec::new(),
        };
        let (count, events) = self.take_history(envelopes, peer, now_ms);
        Ok(SyncTaken { count, events, group_events })
    }

    /// Whether groups may be shared with this device: a known one of this account that isn't
    /// removed.
    fn is_group_peer(&self, peer: &DeviceCert, now_ms: i64) -> Result<bool> {
        Ok(peer.user_root_pub == self.root()
            && !self.removed()?
            && self.admits(peer)?
            && self.is_own_device(&peer.device_sign_pub, now_ms)?)
    }

    /// Whether this own device has said that it takes groups, and not taken it back since.
    pub(crate) fn takes_groups(&self, device: &PublicKey) -> Result<bool> {
        let takes: Option<bool> = self
            .store
            .db
            .query_row("SELECT takes FROM group_sync WHERE device = ?1", params![&device[..]], |r| r.get(0))
            .optional()?;
        Ok(takes.unwrap_or(false))
    }

    /// Remembers whether a device takes groups. One that stopped starts from the beginning later.
    fn note_takes_groups(&self, device: &PublicKey, takes: bool) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO group_sync (device, takes) VALUES (?1, ?2) ON CONFLICT(device) DO UPDATE SET
                 takes = ?2, stamp = CASE WHEN ?2 THEN stamp ELSE -1 END WHERE takes != ?2",
            params![&device[..], takes],
        )?;
        Ok(())
    }

    /// Whether our groups go into the next offer to this device.
    fn group_round_due(&self, device: &PublicKey, now_ms: i64) -> Result<bool> {
        let row: Option<(i64, i64)> = self
            .store
            .db
            .query_row(
                "SELECT stamp, done_ms FROM group_sync WHERE device = ?1 AND takes = 1",
                params![&device[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((stamp, done_ms)) = row else { return Ok(false) };
        Ok(stamp != self.group_changes()? || now_ms - done_ms >= AGAIN_MS || now_ms < done_ms)
    }
}
