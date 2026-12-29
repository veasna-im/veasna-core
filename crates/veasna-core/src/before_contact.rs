//! Mail that arrives before this device knows the contact it belongs to.
//!
//! The contact list comes from the account's other devices (PROTOCOL §7.1), so a newly linked
//! device may be sent mail first. Taking mail clears it from the relay mailbox (§9.2) and from the
//! sender's queue, so it is kept here, checked but not shown, until the contacts arrive.
//!
//! Strangers can write too, under as many names as they like. So their mail is kept only while this
//! device still waits for its first contact list. That list decides: mail from the people on it goes
//! in, everyone else's is dropped, and from then on a stranger's mail is refused at once. What our
//! own devices wrote is kept at any time, under a limit of its own.
//!
//! The other case is someone this account asked to chat (§3.3): they accept and write at once, and the
//! message can be here before the accept. Their mail is kept while the request is open and goes in when
//! they accept. It is dropped when they are blocked or the request is gone.
//!
//! Nothing is sent because of it except the delivery report every message gets once.

use crate::group_wait::Route;
use crate::{ContactState, Core, Event, Result, file_parts, key32};
use rusqlite::params;
use std::collections::{HashMap, HashSet};
use veasna_proto::body::Body;
use veasna_proto::envelope::Envelope;
use veasna_proto::identity::PublicKey;

const DAY_MS: i64 = 86_400_000;
/// A device restored without another one gets no contact list: it stops waiting after this.
const LOADING_MS: i64 = 7 * DAY_MS;
/// What our own devices wrote: as long as a sender or a relay would have kept it.
const KEEP_OWN_MS: i64 = 30 * DAY_MS;
/// Mail from someone we asked: as long as its sender would have tried.
const KEEP_ASKED_MS: i64 = 30 * DAY_MS;
/// The contacts (`c`) that this account asked itself, with [`Core::add_contact`] or a pairing code.
const ASKED: &str = "(c.state = 'requested_out' OR (c.state = 'approved'
    AND EXISTS (SELECT 1 FROM meta m WHERE m.k = 'request_out:' || lower(hex(c.root)))))";
/// The first contact list was taken.
const META_LOADED: &str = "contacts_loaded";

/// How much may wait: messages and their bytes.
struct Quota {
    count: i64,
    bytes: i64,
}

const ONE_SENDER: Quota = Quota { count: 200, bytes: 4 << 20 };
const ALL_SENDERS: Quota = Quota { count: 1000, bytes: 16 << 20 };
const OWN_DEVICES: Quota = Quota { count: 2000, bytes: 32 << 20 };

/// A message that arrived before this device knew its sender as a contact. It was kept until the
/// contact list or their accept came, and is in its chat now. This is what the app needs to show it
/// and what the delivery report to its sender names.
#[derive(Clone, Debug)]
pub struct Late {
    /// What putting it into the chat changed, as if it had just arrived.
    pub event: Event,
    /// The envelope's id, for the delivery report.
    pub env_id: String,
    /// The sender's own id for the message, which the report carries too.
    pub random_id: i64,
}

impl Core {
    /// Whether this device still waits for its first contact list from another own device.
    fn loading_contacts(&self, now_ms: i64) -> Result<bool> {
        if self.store.meta(META_LOADED)?.is_some() {
            return Ok(false);
        }
        let linked = self.store.meta("linked_at")?.and_then(|b| Some(i64::from_be_bytes(b.try_into().ok()?)));
        Ok(linked.is_some_and(|at| now_ms < at + LOADING_MS))
    }

    /// Keeps an envelope that passed every check but whose chat isn't known here. `conv` is the
    /// chat it waits for. False when it isn't kept: refuse it as before.
    pub(crate) fn keep_until_contact(
        &self,
        env: &Envelope,
        conv: &[u8; 32],
        sender: &PublicKey,
        now_ms: i64,
    ) -> Result<bool> {
        self.tidy_waiting(now_ms)?;
        let own = *sender == self.root();
        let asked = self.is_asked(sender)?;
        if !own && !asked && !self.loading_contacts(now_ms)? {
            return Ok(false);
        }
        if asked && self.store.meta(&format!("request_out:{}", hex::encode(sender)))?.is_none() {
            // Another own device asked. Once they are a contact, this tells that we did.
            self.note_request_sent(sender, "", now_ms, 0, now_ms)?;
        }
        if self.is_kept(&env.id)? {
            return Ok(true);
        }
        let json = env.to_json();
        let size = json.len() as i64;
        if !self.has_room(sender, size)? {
            tracing::debug!("{} from someone not known yet is refused: the limit is reached", env.id);
            return Ok(false);
        }
        self.store.db.execute(
            "INSERT OR IGNORE INTO contact_waiting (env_id, conv, sender, hlc_ms, json, bytes, stored_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![env.id, &conv[..], &sender[..], env.hlc_ms, json, size, now_ms],
        )?;
        Ok(true)
    }

    /// Our request to this person is open.
    pub(crate) fn is_asked(&self, root: &PublicKey) -> Result<bool> {
        Ok(self.contact_state(root)? == Some(ContactState::RequestedOut))
    }

    fn is_kept(&self, env_id: &str) -> Result<bool> {
        let kept = "SELECT EXISTS (SELECT 1 FROM contact_waiting WHERE env_id = ?1)";
        Ok(self.store.db.query_row(kept, params![env_id], |r| r.get(0))?)
    }

    /// Whether a push from someone we asked must come again, after its mail was received: a file only
    /// comes with a push of its message and isn't taken from someone who hasn't accepted, or there was no
    /// room to keep a message. The sender then tries again as after a lost connection, and doesn't
    /// take it for delivered.
    pub(crate) fn must_come_again(&self, sender: &PublicKey, mail: &[Envelope], now_ms: i64) -> Result<bool> {
        if !self.is_asked(sender)? {
            return Ok(false);
        }
        for env in mail {
            if self.is_kept(&env.id)? {
                let Ok(open) = env.open(&self.dev, now_ms, &[]) else { continue };
                let body = Body::parse(&open.body_json);
                if file_parts(&body).is_some() || body.profile.is_some_and(|p| p.avatar.is_some()) {
                    return Ok(true);
                }
                continue;
            }
            let known = "SELECT EXISTS (SELECT 1 FROM envelopes WHERE env_id = ?1)";
            let known: bool = self.store.db.query_row(known, params![env.id], |r| r.get(0))?;
            if !known && !self.has_room(sender, env.to_json().len() as i64)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn has_room(&self, sender: &PublicKey, size: i64) -> Result<bool> {
        if *sender == self.root() {
            return self.fits_in("sender = ?1", sender, size, &OWN_DEVICES);
        }
        Ok(self.fits_in("sender = ?1", sender, size, &ONE_SENDER)?
            && self.fits_in("sender != ?1", &self.root(), size, &ALL_SENDERS)?)
    }

    fn fits_in(&self, whose: &str, root: &PublicKey, size: i64, quota: &Quota) -> Result<bool> {
        let (count, bytes): (i64, i64) = self.store.db.query_row(
            &format!("SELECT count(*), coalesce(sum(bytes), 0) FROM contact_waiting WHERE {whose}"),
            params![&root[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(count < quota.count && bytes + size <= quota.bytes)
    }

    /// Drops what has waited too long.
    pub(crate) fn tidy_waiting(&self, now_ms: i64) -> Result<()> {
        let me = self.root();
        self.store.db.execute(
            "DELETE FROM contact_waiting WHERE sender = ?1 AND stored_ms < ?2",
            params![&me[..], now_ms - KEEP_OWN_MS],
        )?;
        if !self.loading_contacts(now_ms)? {
            self.store.db.execute(
                &format!(
                    "DELETE FROM contact_waiting WHERE sender != ?1
                     AND (stored_ms < ?2 OR sender NOT IN (SELECT c.root FROM contacts c WHERE {ASKED}))"
                ),
                params![&me[..], now_ms - KEEP_ASKED_MS],
            )?;
        }
        Ok(())
    }

    /// Drops what someone sent who is blocked now.
    pub(crate) fn drop_waiting(&self, sender: &PublicKey) -> Result<()> {
        self.store.db.execute("DELETE FROM contact_waiting WHERE sender = ?1", params![&sender[..]])?;
        Ok(())
    }

    /// Takes the mail of the people we asked who are contacts now, with every check for live mail once
    /// more. Called when an accept comes, and each round in case the app stopped in between.
    pub(crate) fn take_from_accepted(&mut self, now_ms: i64) -> Result<()> {
        let waiting: Vec<(String, String)> = {
            let mut st = self.store.db.prepare(&format!(
                "SELECT w.env_id, w.json FROM contact_waiting w JOIN contacts c ON c.root = w.sender
                 WHERE c.state = 'approved' AND {ASKED} ORDER BY w.hlc_ms"
            ))?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (id, json) in waiting {
            self.take_waiting(&id, &json, now_ms)?;
        }
        Ok(())
    }

    /// [`Core::take_from_accepted`] where the accept itself must count whatever happens. The next round
    /// tries again.
    pub(crate) fn let_waiting_in(&mut self, now_ms: i64) {
        if let Err(e) = self.take_from_accepted(now_ms) {
            tracing::warn!("mail that came before an accept: {e}");
        }
    }

    /// Takes one kept envelope as if it had just arrived.
    fn take_waiting(&mut self, id: &str, json: &str, now_ms: i64) -> Result<()> {
        if let Ok(env) = Envelope::from_json(json) {
            match self.take(&env, now_ms, Route::default()) {
                Ok(Event::Ignored | Event::Duplicate) => {}
                Ok(event) => {
                    self.late.push(Late { event, env_id: env.id.clone(), random_id: env.random_id });
                }
                Err(e) => tracing::debug!("kept envelope {id} is not taken: {e}"),
            }
        }
        // After it was taken: if the app stops in between, it is a duplicate next time.
        self.store.db.execute("DELETE FROM contact_waiting WHERE env_id = ?1", params![id])?;
        Ok(())
    }

    /// Another own device sent its contact list, and it is stored: takes the mail of the people on
    /// it, with every check for live mail once more, and drops what strangers sent. Someone who asked
    /// and was accepted on this device doesn't count, so old mail can't come up that way.
    ///
    /// `whole` is false for a list with nobody on it: that device is as new as this one.
    pub(crate) fn contacts_came(
        &mut self,
        approved: &HashSet<PublicKey>,
        whole: bool,
        now_ms: i64,
    ) -> Result<()> {
        let me = self.root();
        let waiting: Vec<(String, Vec<u8>, String)> = {
            let mut st = self.store.db.prepare(
                "SELECT w.env_id, w.sender, w.json FROM contact_waiting w JOIN contacts c ON c.conv = w.conv
                 WHERE c.state = 'approved' OR w.sender = ?1 ORDER BY w.hlc_ms",
            )?;
            let rows = st.query_map(params![&me[..]], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (id, sender, json) in waiting {
            let sender = key32(&sender)?;
            if sender != me && !approved.contains(&sender) {
                continue;
            }
            self.take_waiting(&id, &json, now_ms)?;
        }
        if whole {
            self.store.set_meta(META_LOADED, b"1")?;
        }
        self.tidy_waiting(now_ms)
    }

    /// What came out of waiting since the last call, for the app and for the delivery reports.
    pub fn take_late(&mut self) -> Vec<Late> {
        std::mem::take(&mut self.late)
    }

    /// Reports the late messages delivered (§4.5) and returns the events for the app.
    pub(crate) fn settle_late(&mut self, via: &str, device_name: &str, now_ms: i64) -> Vec<Event> {
        let me = self.root();
        let late = self.take_late();
        // One note for each person, not one for each message.
        let mut reached: HashMap<PublicKey, Vec<(String, i64)>> = HashMap::new();
        for l in &late {
            let Event::MessageAdded { contact_hex, message_id } = &l.event else { continue };
            // Not our own words from another device, and a file only once it is here.
            let incoming = self.message(*message_id).ok().flatten().is_some_and(|m| !m.outgoing);
            if !incoming || self.file_missing(&l.env_id) {
                continue;
            }
            let Some(root) = hex::decode(contact_hex).ok().and_then(|b| key32(&b).ok()) else { continue };
            if root == me {
                continue;
            }
            reached.entry(root).or_default().push((l.env_id.clone(), l.random_id));
        }
        for (root, items) in reached {
            if let Err(e) = self.report_delivered(&root, &items, via, device_name, now_ms) {
                tracing::debug!("delivery report for {} messages: {e}", items.len());
            }
        }
        late.into_iter().map(|l| l.event).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const T0: i64 = 1_767_225_600_000;

    fn store() -> Store {
        Store::open(":memory:", &[7; 32]).expect("store")
    }

    /// A device linked at T0 that waits for its contacts, and some envelope.
    fn waiting() -> (Core, Envelope) {
        let mut bob = Core::create(store(), "Bob", T0).expect("bob");
        let phone = Core::create(store(), "Alice", T0).expect("phone");
        let laptop = Core::restore(store(), &phone.phrase(), "Alice", T0).expect("laptop");
        let link = laptop.card_link("https://relay.example.org/", &[], T0).expect("link");
        let root = bob.add_paired(&link, T0).expect("add");
        bob.send_text(&root, &"x".repeat(1000), None, T0).expect("send");
        let mut mail = bob.due(T0).expect("due").into_iter().flat_map(|o| o.envelopes);
        let env = mail.find(|e| e.kind == "message").expect("message");
        (laptop, env)
    }

    fn put(c: &Core, env: &Envelope, n: u32, from: [u8; 32], now: i64) -> bool {
        let mut e = env.clone();
        e.id = format!("{n}-{}", hex::encode(from));
        c.keep_until_contact(&e, &[1; 32], &from, now).expect("wait")
    }

    fn stranger(n: u32) -> [u8; 32] {
        let mut k = [0xee; 32];
        k[..4].copy_from_slice(&n.to_be_bytes());
        k
    }

    fn rows(c: &Core) -> i64 {
        c.store.db.query_row("SELECT count(*) FROM contact_waiting", [], |r| r.get(0)).expect("count")
    }

    #[test]
    fn quotas_count_messages_and_bytes_and_ours_is_separate() {
        let (laptop, mut env) = waiting();
        println!("a text of 1000 letters takes {} bytes", env.to_json().len());
        env.ciphertext.clear();
        for n in 0..ONE_SENDER.count as u32 {
            assert!(put(&laptop, &env, n, stranger(1), T0 + 1));
        }
        assert!(!put(&laptop, &env, 9999, stranger(1), T0 + 1), "one sender has used up its quota");
        let mut n = 0;
        while put(&laptop, &env, n, stranger(1000 + n), T0 + 1) {
            n += 1;
            assert!(n <= ALL_SENDERS.count as u32);
        }
        let bytes: i64 = laptop
            .store
            .db
            .query_row("SELECT sum(bytes) FROM contact_waiting", [], |r| r.get(0))
            .expect("sum");
        assert!(rows(&laptop) <= ALL_SENDERS.count && bytes <= ALL_SENDERS.bytes);
        assert!(
            put(&laptop, &env, 1, laptop.root(), T0 + 1),
            "strangers don't use up the quota of our own devices"
        );

        // Few but big.
        let (laptop, mut env) = waiting();
        env.ciphertext = "A".repeat(700_000);
        let kept = (0..10).filter(|n| put(&laptop, &env, *n, stranger(1), T0 + 1)).count();
        assert_eq!(kept, 5, "4 MiB from one sender");
    }

    #[test]
    fn strangers_wait_only_until_the_contacts_come() {
        let (mut laptop, env) = waiting();
        assert!(put(&laptop, &env, 1, stranger(1), T0 + 1));
        laptop.contacts_came(&HashSet::new(), false, T0 + 2).expect("an empty list");
        assert_eq!(rows(&laptop), 1, "another new device doesn't end it");
        laptop.contacts_came(&HashSet::from([stranger(5)]), true, T0 + 3).expect("list");
        assert_eq!(rows(&laptop), 0);
        assert!(!put(&laptop, &env, 2, stranger(1), T0 + 4));
        assert!(put(&laptop, &env, 3, laptop.root(), T0 + 4), "our own devices' mail still waits");
    }

    #[test]
    fn it_stops_waiting_after_a_week() {
        let (laptop, env) = waiting();
        assert!(put(&laptop, &env, 1, stranger(1), T0 + 1));
        assert!(!put(&laptop, &env, 2, stranger(1), T0 + LOADING_MS));
        assert_eq!(rows(&laptop), 0);
        assert!(put(&laptop, &env, 3, laptop.root(), T0 + LOADING_MS));
        laptop.tidy_waiting(T0 + LOADING_MS + KEEP_OWN_MS + 1).expect("tidy");
        assert_eq!(rows(&laptop), 0);
    }

    #[test]
    fn someone_accepted_here_brings_up_nothing_old() {
        let (mut laptop, env) = waiting();
        let bob = env.open(&laptop.dev, T0, &[]).expect("open").sender_cert.user_root_pub;
        assert_eq!(laptop.receive(&env, T0 + 1).expect("receive"), Event::Ignored);
        assert_eq!(rows(&laptop), 1);
        laptop.upsert_contact(&bob, Some("Bob"), ContactState::Approved, "", T0 + 2).expect("accept");
        laptop.contacts_came(&HashSet::from([stranger(5)]), true, T0 + 3).expect("list");
        assert!(laptop.messages(&bob, 10).expect("messages").is_empty());
        assert_eq!(rows(&laptop), 0);
    }

    /// Alice, who asked Bob, and a message he wrote before she has his accept.
    fn asked() -> (Core, Core, Envelope) {
        let mut alice = Core::create(store(), "Alice", T0).expect("alice");
        let mut bob = Core::create(store(), "Bob", T0).expect("bob");
        let link = alice.card_link("https://relay.example.org/", &[], T0).expect("link");
        bob.add_paired(&link, T0).expect("bob has her");
        let link = bob.card_link("https://relay.example.org/", &[], T0).expect("link");
        alice.add_contact(&link, "", T0).expect("ask");
        bob.send_text(&alice.root(), "early", None, T0).expect("send");
        let mut mail = bob.due(T0).expect("due").into_iter().flat_map(|o| o.envelopes);
        let env = mail.find(|e| e.kind == "message").expect("message");
        (alice, bob, env)
    }

    #[test]
    fn someone_we_asked_has_limits_too() {
        let (alice, bob, mut env) = asked();
        env.ciphertext.clear();
        for n in 0..ONE_SENDER.count as u32 {
            assert!(put(&alice, &env, n, bob.root(), T0 + 1));
        }
        assert!(put(&alice, &env, 0, bob.root(), T0 + 1), "the same one again takes no room");
        assert!(!put(&alice, &env, 9999, bob.root(), T0 + 1));
        assert_eq!(rows(&alice), ONE_SENDER.count);
        assert!(!put(&alice, &env, 1, stranger(1), T0 + 1), "no room for strangers");

        // What didn't fit isn't confirmed.
        env.id = "one too many".into();
        assert!(alice.must_come_again(&bob.root(), &[env], T0 + 1).expect("again"));

        alice.tidy_waiting(T0 + KEEP_ASKED_MS + 2).expect("tidy");
        assert_eq!(rows(&alice), 0, "not for ever");
    }

    #[test]
    fn a_blocked_person_has_nothing_waiting() {
        let (mut alice, bob, env) = asked();
        assert_eq!(alice.receive(&env, T0 + 1).expect("receive"), Event::Ignored);
        assert_eq!(rows(&alice), 1);
        alice.block(&bob.root(), T0 + 2).expect("block");
        assert_eq!(rows(&alice), 0);
    }

    #[test]
    fn a_request_that_is_gone_takes_its_mail_along() {
        let (mut alice, bob, env) = asked();
        assert_eq!(alice.receive(&env, T0 + 1).expect("receive"), Event::Ignored);
        alice
            .store
            .db
            .execute("DELETE FROM contacts WHERE root = ?1", params![&bob.root()[..]])
            .expect("gone");
        alice.sync_contacts(T0 + 2).expect("round");
        assert_eq!(rows(&alice), 0);
    }

    #[test]
    fn it_goes_in_after_a_stop_right_behind_the_accept() {
        let (mut alice, bob, env) = asked();
        assert_eq!(alice.receive(&env, T0 + 1).expect("receive"), Event::Ignored);
        // The accept was stored, and then the app stopped.
        alice.upsert_contact(&bob.root(), None, ContactState::Approved, "", T0 + 2).expect("accept");
        alice.sync_contacts(T0 + 3).expect("round");
        assert_eq!(alice.messages(&bob.root(), 10).expect("messages").len(), 1);
        assert_eq!(rows(&alice), 0);
    }

    #[test]
    fn many_messages_make_one_delivery_report() {
        let (mut alice, mut bob, _) = asked();
        for n in 0..20 {
            bob.send_text(&alice.root(), &format!("message {n}"), None, T0 + n).expect("send");
        }
        // Only the messages: Bob's own request would make them contacts at once.
        let due = bob.due(T0 + 30).expect("due");
        for e in due.iter().flat_map(|o| &o.envelopes).filter(|e| e.kind == "message") {
            assert_eq!(alice.receive(e, T0 + 30).expect("receive"), Event::Ignored);
        }
        assert_eq!(rows(&alice), 21);
        alice.upsert_contact(&bob.root(), None, ContactState::Approved, "", T0 + 31).expect("accept");
        alice.take_from_accepted(T0 + 32).expect("take");
        let queued = |c: &Core| c.waiting(T0 + 33).expect("waiting").iter().map(|o| o.envelopes.len()).sum();
        let before: usize = queued(&alice);
        let events = alice.settle_late("direct P2P", "Alice's phone", T0 + 33);
        assert_eq!(events.iter().filter(|e| matches!(e, Event::MessageAdded { .. })).count(), 21);
        assert_eq!(queued(&alice), before + 1);
    }

    #[test]
    fn a_push_with_a_file_comes_again_after_the_accept() {
        let (mut alice, mut bob, text) = asked();
        bob.send_file(&alice.root(), b"a file", "a.txt", "", T0 + 1).expect("send");
        let mail: Vec<Envelope> =
            bob.due(T0 + 1).expect("due").into_iter().flat_map(|o| o.envelopes).collect();
        let file = mail.into_iter().rfind(|e| e.kind == "message").expect("file");
        assert!(file.id != text.id);
        for e in [&text, &file] {
            assert_eq!(alice.receive(e, T0 + 2).expect("receive"), Event::Ignored);
        }
        let again = |a: &Core, e: &Envelope| a.must_come_again(&bob.root(), std::slice::from_ref(e), T0 + 3);
        assert!(!again(&alice, &text).expect("text"), "a text is kept, so it is confirmed");
        assert!(again(&alice, &file).expect("file"));

        alice.upsert_contact(&bob.root(), None, ContactState::Approved, "", T0 + 4).expect("accept");
        alice.take_from_accepted(T0 + 5).expect("take");
        assert!(!again(&alice, &file).expect("contact"));
        assert_eq!(alice.receive(&file, T0 + 6).expect("again"), Event::Duplicate);
        assert_eq!(alice.wanted_blobs(&[file]).expect("wanted").len(), 1, "its next push brings the file");
    }
}
