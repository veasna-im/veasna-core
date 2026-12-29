//! Polls (PROTOCOL §4.9): making one, voting, closing it, and what the app shows.
//!
//! Every vote and close is kept by the poll it names, also before the poll is here, and the result is
//! counted from them each time it is shown. So the order they come in never matters. Taking one sends
//! nothing. Only a tap does: at once, or for a vote given within 3 seconds of the last one, from
//! [`Core::ballot_tasks`].

use crate::{ContactState, Core, Error, Event, Message, Result, key32};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;
use veasna_proto::ballot::{self, Ballot, BallotChoice, BallotResult, Counted};
use veasna_proto::body::Body;
use veasna_proto::envelope::{DEFAULT_TTL_MS, Envelope, Kind, Opened};
use veasna_proto::identity::{PublicKey, dm_conv_uid};

/// At most one vote in a poll goes out in this time, with the last choice.
const VOTE_EVERY_MS: i64 = 3_000;
/// Closes sent again after a device was removed: the newest ones.
const MAX_AGAIN: usize = 100;
/// Envelopes from before the update read in one step, at most, and how long a step may take. The rest of
/// the app waits meanwhile.
const READ_STEP: i64 = 300;
const READ_FOR: Duration = Duration::from_millis(50);
/// Tries to seal a vote whose envelope id is greater than the last one's, at the greatest time.
const MAX_SEALS: usize = 200;
/// No envelope id was greater than the last one's in that many tries.
const NO_GREATER_ID: &str = "this vote can't be changed any more";
const META_SHOWN: &str = "polls_shown";

/// A poll with its votes, as the app shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Poll {
    pub question: String,
    /// Several answers may be chosen.
    pub several: bool,
    pub answers: Vec<PollAnswer>,
    /// How many people's votes count.
    pub people: u32,
    pub closed: bool,
    /// The person may vote, change their vote or take it back.
    pub can_vote: bool,
    /// The person made this poll and may close it.
    pub can_close: bool,
    /// Closed, and the vote this device knows of its own account isn't in the result.
    pub my_vote_missing: bool,
    /// Closed, and the result has another vote of this account.
    pub my_vote_differs: bool,
    /// Open, and nobody can close it: who made it isn't in the group any more.
    pub author_gone: bool,
    /// Closed, and the result has votes of people who aren't in the group any more.
    pub includes_left: bool,
    /// Someone else here has an app that isn't known to support polls.
    pub some_cannot_vote: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollAnswer {
    pub text: String,
    /// This account chose it.
    pub mine: bool,
    /// Who chose it, by root key.
    pub voters: Vec<PollVoter>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollVoter {
    pub root_hex: String,
    pub name: String,
}

/// A poll that is here and not deleted.
struct Held {
    conv: [u8; 32],
    asker: PublicKey,
    message_id: i64,
    ballot: Ballot,
}

/// A vote the person tapped that hasn't gone out.
struct Tap {
    picks: Vec<u32>,
    /// When they tapped, as the vote will say.
    at_ms: i64,
    /// It never goes out: a close came first, or it can't be sent any more.
    late: bool,
}

impl Tap {
    /// Whether it is still what the person chose last. Another device of theirs may have sent a later
    /// vote. At the greatest time the envelope ids decide, so there it is worth a try.
    fn is_last(&self, sent: Option<&BallotChoice>) -> bool {
        self.at_ms == ballot::MAX_AT_MS || sent.is_none_or(|v| v.at_ms < self.at_ms)
    }
}

/// The time of a vote tapped now, after the one that counts so far (§4.9).
fn tap_time(last: Option<&BallotChoice>, now_ms: i64) -> i64 {
    let after = last.map_or(1, |v| v.at_ms.saturating_add(1));
    now_ms.max(after).min(ballot::MAX_AT_MS)
}

fn picks_of(vote: Option<&BallotChoice>) -> Vec<u32> {
    let mut picks = vote.map(|v| v.picks.clone()).unwrap_or_default();
    picks.sort_unstable();
    picks
}

/// Words in Unicode form NFC, with one space for each run of white space.
fn tidy(words: &str) -> String {
    let words: String = words.nfc().collect();
    words.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A poll from what a person typed.
fn new_ballot(question: &str, answers: &[String], several: bool) -> Result<Ballot> {
    let question = tidy(question);
    let answers: Vec<String> = answers.iter().map(|a| tidy(a)).filter(|a| !a.is_empty()).collect();
    if question.is_empty() {
        return Err(Error::Invalid("the question is empty"));
    }
    if !(ballot::MIN_ANSWERS..=ballot::MAX_ANSWERS).contains(&answers.len()) {
        return Err(Error::Invalid("a poll has 2 to 10 answers"));
    }
    let same: Vec<String> = answers.iter().map(|a| a.to_lowercase()).collect();
    if same.iter().enumerate().any(|(i, a)| same[..i].contains(a)) {
        return Err(Error::Invalid("two answers are the same"));
    }
    if question.chars().count() > ballot::MAX_ASK
        || answers.iter().any(|a| a.chars().count() > ballot::MAX_ANSWER)
    {
        return Err(Error::Invalid("the question or an answer is too long"));
    }
    Ballot::new(&question, &answers, several).ok_or(Error::Invalid("the poll has unusable characters"))
}

/// Whether the database as a whole can't work now (no space, busy), and not only one row in it.
fn is_about_the_database(e: &Error) -> bool {
    use rusqlite::ErrorCode as C;
    let Error::Store(e) = e else { return false };
    matches!(
        e.sqlite_error_code(),
        Some(
            C::DiskFull
                | C::SystemIoFailure
                | C::DatabaseBusy
                | C::DatabaseLocked
                | C::OutOfMemory
                | C::ReadOnly
                | C::CannotOpen
                | C::OperationInterrupted
        )
    )
}

/// Keeps a vote or a close, by the poll it names. False when it is neither.
fn keep_note(
    db: &Connection,
    env_id: &str,
    conv: &[u8; 32],
    sender: &PublicKey,
    device: &PublicKey,
    body: &Body,
) -> Result<bool> {
    let (asker, message_id, closes, at_ms) = match (&body.ballot_choice, &body.ballot_result) {
        (Some(v), None) => {
            let asker = hex::decode(&v.asker_hex).map_err(|_| Error::Invalid("asker"))?;
            (asker, &v.message_id, false, v.at_ms)
        }
        // Only the author closes a poll, so it names the sender's own.
        (None, Some(r)) => (sender.to_vec(), &r.message_id, true, r.at_ms),
        _ => return Ok(false),
    };
    let message_id: i64 = message_id.parse().map_err(|_| Error::Invalid("message id"))?;
    let note = Body {
        ballot_choice: body.ballot_choice.clone(),
        ballot_result: body.ballot_result.clone(),
        ..Body::default()
    };
    db.execute(
        "INSERT OR IGNORE INTO ballot_notes
             (env_id, conv, asker, message_id, closes, sender, at_ms, device, note)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            env_id,
            &conv[..],
            asker,
            message_id,
            closes,
            &sender[..],
            at_ms,
            &device[..],
            note.to_json()
        ],
    )?;
    Ok(true)
}

impl Core {
    /// Tells others that this app shows polls (`ballots` in `device_caps`, §4.8.10). An app calls it at
    /// every start once it has the screens. Until then others are told that this person can't vote.
    pub fn set_shows_polls(&self, shows: bool) -> Result<()> {
        self.set_store_meta_i64(META_SHOWN, i64::from(shows))
    }

    pub(crate) fn shows_polls(&self) -> Result<bool> {
        Ok(self.store_meta_i64(META_SHOWN)? != 0)
    }

    /// Whether to offer making a poll in this chat: the contact's app is known to show polls, or that of
    /// at least one other member of the group. The others see the poll as text.
    pub fn can_show_polls(&self, chat: &PublicKey) -> Result<bool> {
        let me = self.root();
        let others = match self.group_row(chat)? {
            Some(g) if g.left || !g.members.contains(&me) => return Ok(false),
            Some(g) => g.members,
            None if self.contact_state(chat)? == Some(ContactState::Approved) => vec![*chat],
            None => return Ok(false),
        };
        for o in others.iter().filter(|o| **o != me) {
            if self.supports_cap(o, ballot::CAP_BALLOTS)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Sends a poll to a contact or group. Answers left empty are skipped.
    pub fn create_poll(
        &mut self,
        to: &PublicKey,
        question: &str,
        answers: &[String],
        several: bool,
        reply_to_id: Option<i64>,
        now_ms: i64,
    ) -> Result<Message> {
        self.post_ballot(to, new_ballot(question, answers, several)?, reply_to_id, now_ms)
    }

    /// Sends the poll of this message on as a new one, without its votes. The words stay as they are,
    /// also when a person couldn't type them so ("Pizza" and "pizza").
    pub fn forward_poll(&mut self, env_id: &str, to: &PublicKey, now_ms: i64) -> Result<Message> {
        let p = self.held_poll(env_id)?.ok_or(Error::Invalid("no such poll"))?;
        self.post_ballot(to, p.ballot, None, now_ms)
    }

    fn post_ballot(
        &mut self,
        to: &PublicKey,
        ballot: Ballot,
        reply_to_id: Option<i64>,
        now_ms: i64,
    ) -> Result<Message> {
        self.require_approved(to)?;
        let mut body = Body::poll(ballot, Some(self.name()));
        body.reply_to_id = self.wire_reply(to, reply_to_id)?;
        let env = self.send(to, Kind::Message, &body, true, now_ms)?;
        // The poll is out by now. Without the note it can only be closed later.
        if let Err(e) = self.store.db.execute(
            "INSERT INTO ballot_new (env_id) SELECT ?1 WHERE EXISTS (SELECT 1 FROM ballot_reading)",
            params![env.id],
        ) {
            tracing::warn!("a poll isn't noted as new: {e}");
        }
        self.message_by_env(&env.id)?.ok_or(Error::Invalid("message not stored"))
    }

    /// Votes, votes again, or with no `picks` takes the vote back. `env_id` is the poll's message.
    pub fn vote(&mut self, env_id: &str, picks: &[u32], now_ms: i64) -> Result<()> {
        let p = self.held_poll(env_id)?.ok_or(Error::Invalid("no such poll"))?;
        let chat = self.peer_of_conv(&p.conv)?.ok_or(Error::NotAContact)?;
        self.require_approved(&chat)?;
        if self.decided(&p)?.is_some() {
            return Err(Error::Invalid("the poll is closed"));
        }
        if !p.ballot.allows(picks) {
            return Err(Error::Invalid("not an answer of this poll"));
        }
        let mut picks = picks.to_vec();
        picks.sort_unstable();
        let here = params![&p.conv[..], &p.asker[..], p.message_id];
        let last = self.my_vote(&p)?.map(|(_, v)| v);
        if picks == picks_of(last.as_ref()) {
            // What was sent last is what they want: one held back since isn't needed any more.
            return self.drop_tap(&p);
        }
        // The time of the tap, also when the vote goes out later.
        let at_ms = tap_time(last.as_ref(), now_ms);
        let sent: i64 = self
            .store
            .db
            .query_row(
                "SELECT sent_ms FROM ballot_mine WHERE conv = ?1 AND asker = ?2 AND message_id = ?3",
                here,
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        if (sent..sent.saturating_add(VOTE_EVERY_MS)).contains(&now_ms) {
            self.store.db.execute(
                "UPDATE ballot_mine SET picks = ?4, at_ms = ?5, late = 0
                 WHERE conv = ?1 AND asker = ?2 AND message_id = ?3",
                params![
                    &p.conv[..],
                    &p.asker[..],
                    p.message_id,
                    serde_json::to_string(&picks).unwrap_or_default(),
                    at_ms
                ],
            )?;
            return Ok(());
        }
        self.send_vote(&p, &chat, picks, at_ms, now_ms)
    }

    /// Closes a poll this account made, with the votes that are here. It can't be opened again. After the
    /// update that brought polls it is [`Error::StillReading`] while a vote in this poll may be among the
    /// envelopes stored before.
    pub fn close_poll(&mut self, env_id: &str, now_ms: i64) -> Result<()> {
        let p = self.held_poll(env_id)?.ok_or(Error::Invalid("no such poll"))?;
        let chat = self.peer_of_conv(&p.conv)?.ok_or(Error::NotAContact)?;
        self.require_approved(&chat)?;
        if p.asker != self.root() {
            return Err(Error::Invalid("only who made the poll can close it"));
        }
        if self.decided(&p)?.is_some() {
            return Ok(());
        }
        // A vote that isn't read yet would be missing from the result for good.
        if self.votes_unread(env_id, &p.conv)? {
            return Err(Error::StillReading);
        }
        // The own vote that was held back goes first, so it counts.
        let last = self.my_vote(&p)?.map(|(_, v)| v);
        if let Some(tap) = self.tap(&p)?.filter(|t| !t.late && t.is_last(last.as_ref())) {
            match self.send_vote(&p, &chat, tap.picks, tap.at_ms, now_ms) {
                // The one sent before counts, and the poll can be closed all the same.
                Err(Error::Invalid(NO_GREATER_ID)) => self.stop_vote(&p.conv, &p.asker, p.message_id)?,
                out => out?,
            }
        }
        let counted = self.counted(&p)?;
        if counted.len() > ballot::MAX_COUNTED {
            return Err(Error::Invalid("more than 200 people voted, so the poll can't be closed"));
        }
        let result = BallotResult::new(p.message_id, counted, now_ms.clamp(1, ballot::MAX_AT_MS));
        self.send_ballot_note(&chat, &Body::note(|b| b.ballot_result = Some(result)), None, now_ms, |_| Ok(0))
    }

    /// What polls need from time to time: sends votes that were held back and closes that have to go
    /// again, and reads what an earlier version stored. Returns what changed on screen, and whether
    /// something was queued. When one of the three fails, the others are done all the same.
    pub fn ballot_tasks(&mut self, now_ms: i64) -> Result<(Vec<Event>, bool)> {
        let events = self.read_stored_ballots(now_ms).unwrap_or_else(|e| {
            tracing::warn!("reading polls from before the update: {e}");
            Vec::new()
        });
        if self.removed()? {
            return Ok((events, false));
        }
        let mut sent = false;
        for out in [self.send_held_back(now_ms), self.send_closes_again(now_ms)] {
            match out {
                Ok(some) => sent |= some,
                Err(e) => tracing::warn!("votes and closes that wait: {e}"),
            }
        }
        Ok((events, sent))
    }

    // -----------------------------------------------------------------------------------------
    // Taking them

    /// Keeps a vote or a close. `None` when the envelope is neither.
    pub(crate) fn take_ballot_note(
        &self,
        opened: &Opened,
        conv: &[u8; 32],
        body: &Body,
    ) -> Result<Option<Event>> {
        let cert = &opened.sender_cert;
        if opened.kind != Kind::Edit
            || !keep_note(&self.store.db, &opened.id, conv, &cert.user_root_pub, &cert.device_sign_pub, body)?
        {
            return Ok(None);
        }
        Ok(Some(self.poll_changed(&opened.id)?.unwrap_or(Event::Ignored)))
    }

    /// The poll on screen that a stored vote or close belongs to, if it is here.
    fn poll_changed(&self, note_env_id: &str) -> Result<Option<Event>> {
        let id: Option<String> = self
            .store
            .db
            .query_row(
                "SELECT m.env_id FROM ballot_notes n JOIN messages m
                 ON m.sender_root = n.asker AND m.conv = n.conv AND m.random_id = n.message_id
                 WHERE n.env_id = ?1 AND m.deleted = 0",
                params![note_env_id],
                |r| r.get(0),
            )
            .optional()?;
        id.map_or(Ok(None), |id| self.updated_event(&id))
    }

    /// A message whose id is taken by another one of the same sender, which only a changed app makes. A
    /// poll replaces an ordinary message, and the smaller envelope id decides between two polls. One that
    /// was deleted stays so. True when the message changed.
    pub(crate) fn keep_poll(
        &self,
        sender: &PublicKey,
        conv: &[u8; 32],
        env: &Envelope,
        body: &Body,
    ) -> Result<bool> {
        if body.ballot.is_none() {
            return Ok(false);
        }
        let held: Option<(String, bool, String)> = self
            .store
            .db
            .query_row(
                "SELECT env_id, deleted, body FROM messages
                 WHERE sender_root = ?1 AND conv = ?2 AND random_id = ?3",
                params![&sender[..], &conv[..], env.random_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((old, deleted, old_body)) = held else { return Ok(false) };
        if deleted || (Body::parse(&old_body).ballot.is_some() && old <= env.id) {
            return Ok(false);
        }
        self.store.db.execute(
            "UPDATE messages SET env_id = ?2, hlc_ms = ?3, text = ?4, body = ?5,
             edited = 0, edited_ms = 0, edited_by = '' WHERE env_id = ?1",
            params![old, env.id, env.hlc_ms, body.text.clone().unwrap_or_default(), body.to_json()],
        )?;
        if old != env.id {
            self.store.db.execute(
                "UPDATE OR IGNORE reactions SET target_env_id = ?2 WHERE target_env_id = ?1",
                params![old, env.id],
            )?;
        }
        Ok(true)
    }

    /// Whether a vote in the poll of this message may be among the envelopes from before the update that
    /// aren't read yet. Not for a poll that this device made since: every vote in it came later, and was
    /// read when it came. For another, any unread note of its chat may be one, whatever its date says.
    fn votes_unread(&self, env_id: &str, conv: &[u8; 32]) -> Result<bool> {
        Ok(self.store.db.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM ballot_new WHERE env_id = ?1)
                 AND EXISTS (SELECT 1 FROM ballot_reading r JOIN envelopes e ON e.env_id > r.after_id
                     WHERE e.conv = ?2
                       AND CASE WHEN json_valid(e.json) THEN json_extract(e.json, '$.kind') END = 'edit')",
            params![env_id, &conv[..]],
            |r| r.get(0),
        )?)
    }

    /// An earlier version kept polls, votes and closes in their envelopes, and read nothing in them.
    /// Reads those once, a part at a time. Whether each was allowed was settled when it came. One that
    /// can't be read is skipped.
    fn read_stored_ballots(&self, now_ms: i64) -> Result<Vec<Event>> {
        let db = &self.store.db;
        let Some(after) =
            db.query_row("SELECT after_id FROM ballot_reading", [], |r| r.get::<_, String>(0)).optional()?
        else {
            return Ok(Vec::new());
        };
        let ids: Vec<String> = {
            let mut st =
                db.prepare("SELECT env_id FROM envelopes WHERE env_id > ?1 ORDER BY env_id LIMIT ?2")?;
            st.query_map(params![after, READ_STEP], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
        };
        let started = Instant::now();
        let mut events = Vec::new();
        let mut last = None;
        let tx = db.unchecked_transaction()?;
        for id in &ids {
            match self.read_stored(id, now_ms) {
                Ok(Some(ev)) if !events.contains(&ev) => events.push(ev),
                Ok(_) => {}
                // Nothing is lost: this step is done again later.
                Err(e) if is_about_the_database(&e) => return Err(e),
                Err(e) => tracing::warn!("{id} from before the update can't be read for polls: {e}"),
            }
            last = Some(id);
            if started.elapsed() >= READ_FOR {
                break;
            }
        }
        match last {
            Some(id) => {
                tx.execute("UPDATE ballot_reading SET after_id = ?1", params![id])?;
            }
            None => tx.execute_batch("DELETE FROM ballot_reading; DELETE FROM ballot_new;")?,
        }
        tx.commit()?;
        Ok(events)
    }

    fn read_stored(&self, env_id: &str, now_ms: i64) -> Result<Option<Event>> {
        let json: String = self.store.db.query_row(
            "SELECT json FROM envelopes WHERE env_id = ?1",
            params![env_id],
            |r| r.get(0),
        )?;
        let Ok(env) = Envelope::from_json(&json) else { return Ok(None) };
        if !matches!(env.kind(), Ok(Kind::Message | Kind::Edit)) {
            return Ok(None);
        }
        // Certificates count as they did when it was signed.
        let clock = env.hlc_ms.min(now_ms);
        let opened = match env.group_of() {
            Ok(Some((uid, epoch))) => match self.group_key(&uid, epoch)? {
                Some(key) => env.open_group(&key, clock, &[]),
                None => return Ok(None),
            },
            Ok(None) => env.open(&self.dev, clock, &[]).or_else(|_| env.open(&self.sync_keys(), clock, &[])),
            Err(_) => return Ok(None),
        };
        let Ok(opened) = opened else { return Ok(None) };
        let (conv, me) = (opened.conv_uid, self.root());
        // The account's notes to its own devices are no chat.
        if conv == dm_conv_uid(&me, &me) {
            return Ok(None);
        }
        let body = Body::parse(&opened.body_json);
        if opened.kind == Kind::Message {
            let changed = self.keep_poll(&opened.sender_cert.user_root_pub, &conv, &env, &body)?;
            return if changed { self.updated_event(&env.id) } else { Ok(None) };
        }
        Ok(self.take_ballot_note(&opened, &conv, &body)?.filter(|e| *e != Event::Ignored))
    }

    // -----------------------------------------------------------------------------------------
    // Counting

    fn held_poll(&self, env_id: &str) -> Result<Option<Held>> {
        let row: Option<(Vec<u8>, Vec<u8>, i64, String)> = self
            .store
            .db
            .query_row(
                "SELECT conv, sender_root, random_id, body FROM messages
                 WHERE env_id = ?1 AND deleted = 0 AND json_extract(body, '$.ballot') IS NOT NULL",
                params![env_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((conv, asker, message_id, body)) = row else { return Ok(None) };
        let Some(ballot) = Body::parse(&body).ballot else { return Ok(None) };
        let (conv, asker) = (key32(&conv)?, key32(&asker)?);
        Ok(Some(Held { conv, asker, message_id, ballot }))
    }

    /// The vote of this person that counts: its envelope id and itself. It may be empty: taken back.
    /// Reads the newest first and stops at the first that fits the poll.
    fn vote_of(&self, p: &Held, sender: &[u8]) -> Result<Option<(String, BallotChoice)>> {
        let mut st = self.store.db.prepare_cached(
            "SELECT env_id, note FROM ballot_notes
             WHERE conv = ?1 AND asker = ?2 AND message_id = ?3 AND closes = 0 AND sender = ?4
             ORDER BY at_ms DESC, env_id DESC",
        )?;
        let mut rows = st.query(params![&p.conv[..], &p.asker[..], p.message_id, sender])?;
        while let Some(r) = rows.next()? {
            let (id, note): (String, String) = (r.get(0)?, r.get(1)?);
            if let Some(v) = Body::parse(&note).ballot_choice.filter(|v| p.ballot.allows(&v.picks)) {
                return Ok(Some((id, v)));
            }
        }
        Ok(None)
    }

    /// The votes that count now, whether the poll is closed or not.
    fn counted(&self, p: &Held) -> Result<Counted> {
        let people: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare_cached(
                "SELECT DISTINCT sender FROM ballot_notes
                 WHERE conv = ?1 AND asker = ?2 AND message_id = ?3 AND closes = 0",
            )?;
            st.query_map(params![&p.conv[..], &p.asker[..], p.message_id], |r| r.get(0))?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut votes = Vec::with_capacity(people.len());
        for who in &people {
            if let Some((id, vote)) = self.vote_of(p, who)? {
                votes.push((hex::encode(who), id, vote));
            }
        }
        Ok(p.ballot.count(votes.iter().map(|(who, id, v)| (who.as_str(), id.as_str(), v))))
    }

    /// This account's vote that counts.
    fn my_vote(&self, p: &Held) -> Result<Option<(String, BallotChoice)>> {
        self.vote_of(p, &self.root())
    }

    /// The close that decides, and whether only devices the author has removed signed one. Reads the
    /// earliest first, up to the time of the first that counts and is from a device that stays.
    fn decided(&self, p: &Held) -> Result<Option<(bool, BallotResult)>> {
        let mut st = self.store.db.prepare_cached(
            "SELECT at_ms, device, note FROM ballot_notes
             WHERE conv = ?1 AND asker = ?2 AND message_id = ?3 AND closes = 1 AND sender = ?2
             ORDER BY at_ms",
        )?;
        let of_poll = params![&p.conv[..], &p.asker[..], p.message_id];
        if !st.exists(of_poll)? {
            return Ok(None);
        }
        let gone = self.revocations(&p.asker)?;
        let two = if self.knows_group(&p.conv)? {
            None
        } else {
            self.peer_of_conv(&p.conv)?.map(|c| [hex::encode(self.root()), hex::encode(c)])
        };
        let mut found: Vec<(bool, BallotResult)> = Vec::new();
        let mut until = i64::MAX;
        let mut rows = st.query(of_poll)?;
        while let Some(row) = rows.next()? {
            let (at_ms, device, note): (i64, Vec<u8>, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
            if at_ms > until {
                break;
            }
            if let Some(close) = Body::parse(&note).ballot_result {
                let removed = gone.iter().any(|r| r.revoked_device_sign_pub[..] == device[..]);
                if p.ballot.best_close([(removed, &close)], two.as_ref()).is_some() {
                    if !removed {
                        until = at_ms;
                    }
                    found.push((removed, close));
                }
            }
        }
        let best = p.ballot.best_close(found.iter().map(|(removed, r)| (*removed, r)), two.as_ref());
        Ok(best.map(|(removed, r)| (removed, r.clone())))
    }

    /// What the app shows of the poll in this message, or `None` when it holds none.
    pub(crate) fn poll_of(&self, env_id: &str) -> Result<Option<Poll>> {
        let Some(p) = self.held_poll(env_id)? else { return Ok(None) };
        let me = self.root();
        let me_hex = hex::encode(me);
        let chat = self.peer_of_conv(&p.conv)?;
        let group = self.group_row(&p.conv)?;
        let may_write = match (&group, &chat) {
            (Some(g), _) => !g.left && g.members.contains(&me),
            (None, Some(c)) => self.contact_state(c)? == Some(ContactState::Approved),
            (None, None) => false,
        };
        let close = self.decided(&p)?;
        let closed = close.is_some();
        // What the person tapped last, also when it hasn't gone out yet or came too late.
        let sent = self.my_vote(&p)?.map(|(_, v)| v);
        let wanted = match self.tap(&p)? {
            Some(tap) if (closed || !tap.late) && tap.is_last(sent.as_ref()) => tap.picks,
            _ => picks_of(sent.as_ref()),
        };
        let counted = match close {
            Some((_, r)) => r.counted,
            None => {
                let mut now = self.counted(&p)?;
                now.retain(|(who, _)| *who != me_hex);
                if !wanted.is_empty() {
                    now.push((me_hex.clone(), wanted.clone()));
                    now.sort();
                }
                now
            }
        };
        let in_result = counted.iter().find(|(who, _)| *who == me_hex).map(|(_, picks)| picks.as_slice());
        let is_member =
            |who: &str| group.as_ref().is_none_or(|g| g.members.iter().any(|m| hex::encode(m) == who));
        let mut answers: Vec<PollAnswer> = p
            .ballot
            .answers
            .iter()
            .map(|a| PollAnswer { text: a.clone(), mine: false, voters: Vec::new() })
            .collect();
        for (who, picks) in &counted {
            let name = if *who == me_hex {
                self.name().to_owned()
            } else {
                self.display_name_of(&key32(&hex::decode(who).unwrap_or_default())?)?
            };
            for a in picks {
                // Checked when counting.
                let Some(a) = answers.get_mut(*a as usize) else { continue };
                a.mine |= *who == me_hex;
                a.voters.push(PollVoter { root_hex: who.clone(), name: name.clone() });
            }
        }
        let others: Vec<PublicKey> = match &group {
            Some(g) => g.members.iter().filter(|m| **m != me).copied().collect(),
            None => chat.into_iter().collect(),
        };
        let mut some_cannot_vote = false;
        if !closed && may_write {
            for o in &others {
                some_cannot_vote |= !self.supports_cap(o, ballot::CAP_BALLOTS)?;
            }
        }
        Ok(Some(Poll {
            question: p.ballot.ask.clone(),
            several: p.ballot.pick_many,
            answers,
            people: counted.len() as u32,
            closed,
            can_vote: !closed && may_write,
            can_close: !closed && may_write && p.asker == me,
            my_vote_missing: closed && !wanted.is_empty() && in_result.is_none(),
            my_vote_differs: closed && in_result.is_some_and(|picks| picks != wanted),
            author_gone: !closed && !is_member(&hex::encode(p.asker)),
            includes_left: closed && counted.iter().any(|(who, _)| !is_member(who)),
            some_cannot_vote,
        }))
    }

    // -----------------------------------------------------------------------------------------
    // Sending them

    /// The vote tapped on this device that hasn't gone out.
    fn tap(&self, p: &Held) -> Result<Option<Tap>> {
        let row: Option<(String, i64, bool)> = self
            .store
            .db
            .query_row(
                "SELECT picks, at_ms, late FROM ballot_mine
                 WHERE conv = ?1 AND asker = ?2 AND message_id = ?3 AND picks IS NOT NULL",
                params![&p.conv[..], &p.asker[..], p.message_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row.and_then(|(picks, at_ms, late)| {
            Some(Tap { picks: serde_json::from_str(&picks).ok()?, at_ms, late })
        }))
    }

    /// Forgets the vote held back: the person chose something else since.
    fn drop_tap(&self, p: &Held) -> Result<()> {
        self.store.db.execute(
            "UPDATE ballot_mine SET picks = NULL WHERE conv = ?1 AND asker = ?2 AND message_id = ?3",
            params![&p.conv[..], &p.asker[..], p.message_id],
        )?;
        Ok(())
    }

    fn send_vote(
        &mut self,
        p: &Held,
        chat: &PublicKey,
        picks: Vec<u32>,
        at_ms: i64,
        now_ms: i64,
    ) -> Result<()> {
        // At the greatest time the envelope id has to decide.
        let beats = self.my_vote(p)?.filter(|(_, v)| v.at_ms == at_ms).map(|(id, _)| id);
        let vote = BallotChoice::new(&hex::encode(p.asker), p.message_id, picks, at_ms);
        let (conv, asker, message_id) = (p.conv, p.asker, p.message_id);
        self.send_ballot_note(
            chat,
            &Body::note(|b| b.ballot_choice = Some(vote)),
            beats.as_deref(),
            now_ms,
            |db| {
                db.execute(
                    "INSERT INTO ballot_mine (conv, asker, message_id, sent_ms) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(conv, asker, message_id)
                     DO UPDATE SET sent_ms = ?4, picks = NULL, late = 0",
                    params![&conv[..], &asker[..], message_id, now_ms],
                )
            },
        )
    }

    /// Seals a vote or a close, and keeps and queues it in one step with `mark`. `beats`: the envelope
    /// id has to be greater than this one.
    fn send_ballot_note(
        &mut self,
        chat: &PublicKey,
        body: &Body,
        beats: Option<&str>,
        now_ms: i64,
        mark: impl FnOnce(&Connection) -> rusqlite::Result<usize>,
    ) -> Result<()> {
        let group = self.is_group(chat)?;
        let conv = self.conv_of(chat)?;
        for _ in 0..MAX_SEALS {
            let (env, devices) = if group {
                let (env, devices, _) = self.seal_to_group(chat, Kind::Edit, body, now_ms)?;
                (env, devices)
            } else {
                self.seal_to_contact(chat, Kind::Edit, body, DEFAULT_TTL_MS, now_ms)?
            };
            if beats.is_some_and(|b| env.id.as_str() <= b) {
                continue;
            }
            let tx = self.store.db.unchecked_transaction()?;
            self.queue_rows(&env, &conv, &devices, now_ms)?;
            keep_note(&tx, &env.id, &conv, &self.root(), &self.cert().device_sign_pub, body)?;
            mark(&tx)?;
            tx.commit()?;
            return Ok(());
        }
        Err(Error::Invalid(NO_GREATER_ID))
    }

    /// Sends the votes held back for a moment. One whose poll was closed meanwhile never goes out.
    fn send_held_back(&mut self, now_ms: i64) -> Result<bool> {
        let due: Vec<(String, Vec<u8>, Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT m.env_id, b.conv, b.asker, b.message_id FROM ballot_mine b JOIN messages m
                 ON m.sender_root = b.asker AND m.conv = b.conv AND m.random_id = b.message_id
                 WHERE b.picks IS NOT NULL AND b.late = 0 AND (b.sent_ms > ?1 OR b.sent_ms <= ?2)",
            )?;
            st.query_map(params![now_ms, now_ms - VOTE_EVERY_MS], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<std::result::Result<_, _>>()?
        };
        let mut sent = false;
        for (env_id, conv, asker, message_id) in due {
            match self.send_tap(&env_id, (&conv, &asker, message_id), now_ms) {
                Ok(went) => sent |= went,
                // It stays for the next time, and the others go.
                Err(e) => tracing::debug!("a vote waits: {e}"),
            }
        }
        Ok(sent)
    }

    /// Sends the vote held back in the poll of this message, if it still may go. True when it went.
    fn send_tap(&mut self, env_id: &str, poll: (&[u8], &[u8], i64), now_ms: i64) -> Result<bool> {
        let (conv, asker, message_id) = poll;
        let Some(p) = self.held_poll(env_id)? else {
            self.stop_vote(conv, asker, message_id)?;
            return Ok(false);
        };
        let (Some(tap), None) = (self.tap(&p)?.filter(|t| !t.late), self.decided(&p)?) else {
            self.stop_vote(conv, asker, message_id)?;
            return Ok(false);
        };
        let last = self.my_vote(&p)?.map(|(_, v)| v);
        if !tap.is_last(last.as_ref()) {
            self.drop_tap(&p)?;
            return Ok(false);
        }
        let out = match self.peer_of_conv(&p.conv)? {
            Some(chat) => self
                .require_approved(&chat)
                .and_then(|()| self.send_vote(&p, &chat, tap.picks, tap.at_ms, now_ms)),
            None => Err(Error::NotAContact),
        };
        match out {
            Ok(()) => Ok(true),
            // Left the group, blocked the person, or no envelope id was great enough: it can't go any more.
            Err(Error::NotAContact | Error::Blocked | Error::Invalid(NO_GREATER_ID)) => {
                self.stop_vote(conv, asker, message_id)?;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    fn stop_vote(&self, conv: &[u8], asker: &[u8], message_id: i64) -> Result<()> {
        self.store.db.execute(
            "UPDATE ballot_mine SET late = 1 WHERE conv = ?1 AND asker = ?2 AND message_id = ?3",
            params![conv, asker, message_id],
        )?;
        Ok(())
    }

    /// Notes which closes have to go once more: those that decide a poll and that only removed devices
    /// of this account signed. Called in the step that removes a device.
    pub(crate) fn note_closes_again(&self) -> Result<()> {
        let mut found: Vec<(i64, Held)> = Vec::new();
        for env_id in self.my_closed()? {
            match self.closed_by_removed(&env_id) {
                Ok(some) => found.extend(some),
                Err(e) => tracing::warn!("a closed poll can't be read: {e}"),
            }
        }
        found.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        for (_, p) in found.iter().take(MAX_AGAIN) {
            self.store.db.execute(
                "INSERT OR IGNORE INTO ballot_again (conv, message_id) VALUES (?1, ?2)",
                params![&p.conv[..], p.message_id],
            )?;
        }
        Ok(())
    }

    /// The poll of this message when only removed devices signed the close that decides, with its time.
    fn closed_by_removed(&self, env_id: &str) -> Result<Option<(i64, Held)>> {
        let Some(p) = self.held_poll(env_id)? else { return Ok(None) };
        Ok(self.decided(&p)?.filter(|(removed, _)| *removed).map(|(_, r)| (r.at_ms, p)))
    }

    /// The messages with this account's polls for which a close is here.
    fn my_closed(&self) -> Result<Vec<String>> {
        let mut st = self.store.db.prepare(
            "SELECT DISTINCT m.env_id FROM ballot_notes n JOIN messages m
             ON m.sender_root = n.asker AND m.conv = n.conv AND m.random_id = n.message_id
             WHERE n.asker = ?1 AND n.closes = 1",
        )?;
        let rows = st.query_map(params![&self.root()[..]], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Sends the closes noted by [`Core::note_closes_again`], each once, as they were.
    pub(crate) fn send_closes_again(&mut self, now_ms: i64) -> Result<bool> {
        let again: Vec<(Vec<u8>, i64, Option<String>)> = {
            let mut st = self.store.db.prepare(
                "SELECT a.conv, a.message_id, m.env_id FROM ballot_again a LEFT JOIN messages m
                 ON m.sender_root = ?1 AND m.conv = a.conv AND m.random_id = a.message_id",
            )?;
            st.query_map(params![&self.root()[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<_, _>>()?
        };
        let mut sent = false;
        for (conv, message_id, env_id) in again {
            match self.send_close_again(&conv, message_id, env_id.as_deref(), now_ms) {
                Ok(went) => sent |= went,
                // It stays for the next time, and the others go.
                Err(e) => tracing::debug!("a close waits: {e}"),
            }
        }
        Ok(sent)
    }

    fn send_close_again(
        &mut self,
        conv: &[u8],
        message_id: i64,
        env_id: Option<&str>,
        now_ms: i64,
    ) -> Result<bool> {
        const DONE: &str = "DELETE FROM ballot_again WHERE conv = ?1 AND message_id = ?2";
        let p = env_id.map_or(Ok(None), |id| self.held_poll(id))?;
        let still = match &p {
            Some(p) => self.decided(p)?.filter(|(removed, _)| *removed).map(|(_, r)| r),
            None => None,
        };
        let chat = self.peer_of_conv(&key32(conv)?)?;
        let (Some(result), Some(chat)) = (still, chat) else {
            self.store.db.execute(DONE, params![conv, message_id])?;
            return Ok(false);
        };
        let body = Body::note(|b| b.ballot_result = Some(result));
        let out = self.require_approved(&chat).and_then(|()| {
            self.send_ballot_note(&chat, &body, None, now_ms, |db| {
                db.execute(DONE, params![conv, message_id])
            })
        });
        match out {
            Ok(()) => Ok(true),
            Err(Error::NotAContact | Error::Blocked) => {
                self.store.db.execute(DONE, params![conv, message_id])?;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
#[path = "poll_tests.rs"]
mod settle_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn answers(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn words_are_tidied_before_sending() {
        let b = new_ballot(" Where\n to? ", &answers(&["  Cafe\u{301} ", "", "Tea\t house"]), false)
            .expect("poll");
        assert_eq!((b.ask.as_str(), b.answers), ("Where to?", answers(&["Caf\u{e9}", "Tea house"])));
    }

    #[test]
    fn polls_nobody_could_use_are_refused() {
        for (q, a) in [
            ("", vec!["a", "b"]),
            ("q", vec!["a"]),
            ("q", vec!["Pizza", "pizza "]),
            ("q", vec!["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"]),
            ("q", vec!["a", "b\u{7}"]),
        ] {
            assert!(new_ballot(q, &answers(&a), false).is_err(), "{q} {a:?}");
        }
        assert!(new_ballot(&"q".repeat(301), &answers(&["a", "b"]), false).is_err());
    }
}
