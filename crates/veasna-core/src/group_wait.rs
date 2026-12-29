//! Group messages that came before the key of their epoch (PROTOCOL §4.8.3): how many wait, and
//! how they are opened once the key is here. Local only: nothing is sent.

use crate::{ContactState, Core, Error, Event, Late, Result, key32};
use rusqlite::{OptionalExtension, params};
use veasna_proto::envelope::Envelope;
use veasna_proto::identity::DeviceCert;

/// How long an envelope waits for its key: as long as a sender keeps trying to deliver one.
const WAIT_MS: i64 = 30 * 86_400_000;

/// How much may wait: envelopes and their bytes.
struct Quota {
    count: i64,
    bytes: i64,
}

const ONE_GROUP: Quota = Quota { count: 2000, bytes: 8 << 20 };
const ALL_GROUPS: Quota = Quota { count: 8000, bytes: 32 << 20 };
/// Brought by one device of someone we have nothing to do with: only the key shows who wrote it.
const ONE_STRANGER: Quota = Quota { count: 200, bytes: 4 << 20 };

/// The way an envelope came here.
#[derive(Clone, Copy, Default)]
pub(crate) struct Route<'a> {
    /// Handed over by another device of ours, which took it when it was new (§7.2).
    pub(crate) history: bool,
    /// The device on the other end of the connection, when there is one.
    pub(crate) from: Option<&'a DeviceCert>,
}

/// How a group envelope is judged.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum How {
    /// As it comes.
    Live,
    /// Comes with a sync (§7.2.1): the time it was signed counts.
    History,
    /// It waited here for its key since then. `quiet`: a note in it has no effect any more.
    Waited { since_ms: i64, quiet: bool },
}

impl How {
    /// The time the sender's certificate has to be valid at.
    pub(crate) fn clock(self, hlc_ms: i64, now_ms: i64) -> i64 {
        match self {
            How::Live => now_ms,
            How::History => hlc_ms.min(now_ms),
            How::Waited { since_ms, .. } => since_ms.min(now_ms),
        }
    }

    /// Whether a note in it (abilities, succession) still counts.
    pub(crate) fn notes_count(self) -> bool {
        !matches!(self, How::History | How::Waited { quiet: true, .. })
    }
}

/// What became of a group envelope.
pub(crate) enum Got {
    Taken(Event),
    /// None of the keys here opens it, or nobody named its sender, and other keys may come: it waits.
    Waits,
}

/// A row of `group_waiting`.
struct Waiting {
    env_id: String,
    json: String,
    stored_ms: i64,
    device: Vec<u8>,
    history: bool,
}

impl Core {
    /// Keeps an envelope whose group or key isn't here yet. Over a limit it is dropped, but what
    /// strangers' devices brought makes room for the rest first.
    pub(crate) fn keep_waiting(
        &self,
        env: &Envelope,
        uid: &[u8; 32],
        epoch: u64,
        route: Route<'_>,
        now_ms: i64,
    ) -> Result<()> {
        let db = &self.store.db;
        db.execute("DELETE FROM group_waiting WHERE stored_ms < ?1", params![now_ms - WAIT_MS])?;
        if self.is_waiting(&env.id)? {
            return Ok(());
        }
        let json = env.to_json();
        let size = json.len() as i64;
        let device = route.from.map(|c| c.device_sign_pub.to_vec()).unwrap_or_default();
        let stranger = !route.history && self.is_from_stranger(uid, route.from)?;
        if stranger && !self.waiting_fits("stranger = 1 AND device = ?1", &device, size, &ONE_STRANGER)? {
            return Ok(());
        }
        for (whose, quota) in [("uid = ?1", &ONE_GROUP), ("?1 IS NOT NULL", &ALL_GROUPS)] {
            if self.waiting_fits(whose, uid, size, quota)? {
                continue;
            }
            if stranger {
                return Ok(());
            }
            db.execute(
                &format!("DELETE FROM group_waiting WHERE stranger = 1 AND {whose}"),
                params![&uid[..]],
            )?;
            if !self.waiting_fits(whose, uid, size, quota)? {
                tracing::debug!("{} for a group key not here is dropped: the limit is reached", env.id);
                return Ok(());
            }
        }
        db.execute(
            "INSERT OR IGNORE INTO group_waiting
                 (env_id, uid, epoch, json, stored_ms, hlc_ms, bytes, device, stranger, history)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                env.id,
                &uid[..],
                epoch as i64,
                json,
                now_ms,
                env.hlc_ms,
                size,
                device,
                stranger,
                route.history
            ],
        )?;
        Ok(())
    }

    /// Whether an envelope waits here for its key.
    pub(crate) fn is_waiting(&self, env_id: &str) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM group_waiting WHERE env_id = ?1", params![env_id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Brought by a device that is neither ours, nor a contact's, nor a current member's.
    fn is_from_stranger(&self, uid: &[u8; 32], from: Option<&DeviceCert>) -> Result<bool> {
        // Only contacts and our own devices can leave mail in our relay mailbox (§9.3).
        let Some(cert) = from else { return Ok(false) };
        let root = &cert.user_root_pub;
        Ok(*root != self.root()
            && self.contact_state(root)? != Some(ContactState::Approved)
            && !self.is_member(uid, root)?)
    }

    fn waiting_fits(&self, whose: &str, key: &[u8], size: i64, quota: &Quota) -> Result<bool> {
        let (count, bytes): (i64, i64) = self.store.db.query_row(
            &format!("SELECT count(*), coalesce(sum(bytes), 0) FROM group_waiting WHERE {whose}"),
            params![key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(count < quota.count && bytes + size <= quota.bytes)
    }

    /// Opens what waited for the key of `epoch`, which is here now, and says how many were new. A
    /// row goes only after its envelope was taken, so nothing is lost if the app stops in between:
    /// taking it a second time changes nothing.
    pub(crate) fn retry_waiting(
        &mut self,
        uid: &[u8; 32],
        epoch: u64,
        quiet: bool,
        now_ms: i64,
    ) -> Result<usize> {
        let rows: Vec<Waiting> = {
            let mut st = self.store.db.prepare(
                "SELECT env_id, json, stored_ms, device, history FROM group_waiting
                 WHERE uid = ?1 AND epoch = ?2 ORDER BY hlc_ms",
            )?;
            let rows = st.query_map(params![&uid[..], epoch as i64], |r| {
                Ok(Waiting {
                    env_id: r.get(0)?,
                    json: r.get(1)?,
                    stored_ms: r.get(2)?,
                    device: r.get(3)?,
                    history: r.get(4)?,
                })
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut opened = 0;
        for w in rows {
            if let Ok(env) = Envelope::from_json(&w.json) {
                let how = if w.history { How::History } else { How::Waited { since_ms: w.stored_ms, quiet } };
                match self.receive_group(&env, *uid, epoch, how, now_ms) {
                    // The database failed, not the envelope: it stays for the next try.
                    Err(Error::Store(e)) => {
                        tracing::warn!("a group message that waited is not taken yet: {e}");
                        continue;
                    }
                    Err(e) => tracing::debug!("{} waited for its key and is refused: {e}", w.env_id),
                    Ok(Got::Waits) => {
                        self.store.db.execute(
                            "UPDATE group_waiting SET tried = 1 WHERE env_id = ?1",
                            params![w.env_id],
                        )?;
                        continue;
                    }
                    Ok(Got::Taken(Event::Ignored)) if w.history && self.is_held(&w.env_id)? => {
                        // Now it waits for its sender's attestation, still as history.
                        self.skip(&env, &w.device, true)?;
                    }
                    Ok(Got::Taken(Event::Ignored | Event::Duplicate)) => {}
                    Ok(Got::Taken(_)) => opened += 1,
                }
            }
            self.store.db.execute("DELETE FROM group_waiting WHERE env_id = ?1", params![w.env_id])?;
        }
        Ok(opened)
    }

    /// Opens what still waits although its key is here: the app stopped before it was done, or the
    /// people changed. What no key opened is left alone until something changes.
    pub(crate) fn open_waiting(&mut self, now_ms: i64) -> Result<()> {
        let due: Vec<(Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT DISTINCT w.uid, w.epoch FROM group_waiting w
                 JOIN groups g ON g.uid = w.uid
                 WHERE w.tried = 0 AND (EXISTS
                     (SELECT 1 FROM group_keys k WHERE k.uid = w.uid AND k.epoch = w.epoch)
                 OR EXISTS
                     (SELECT 1 FROM group_offer_keys o WHERE o.uid = w.uid AND o.epoch = w.epoch))",
            )?;
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (uid, epoch) in due {
            let uid = key32(&uid)?;
            if self.retry_waiting(&uid, epoch as u64, true, now_ms)? > 0 {
                // The app reloads the group; no message is announced one by one.
                let event = Event::GroupChanged { group_hex: hex::encode(uid) };
                self.late.push(Late { event, env_id: String::new(), random_id: 0 });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use veasna_proto::identity::PublicKey;

    const T0: i64 = 1_767_225_600_000;

    fn core(name: &str) -> Core {
        Core::create(Store::open(":memory:", &[7; 32]).expect("store"), name, T0).expect("account")
    }

    /// Bob's group with Alice, and what he sends her device: the key, then messages.
    fn group() -> (Core, Core, [u8; 32], Vec<Envelope>) {
        let (mut alice, mut bob) = (core("Alice"), core("Bob"));
        let link = alice.card_link("https://relay.example.org/", &[], T0).expect("link");
        bob.add_contact(&link, "", T0).expect("add");
        for (from_bob, at) in [(true, T0 + 1), (false, T0 + 3)] {
            let (from, to) = if from_bob { (&mut bob, &mut alice) } else { (&mut alice, &mut bob) };
            for e in mail(from, at) {
                to.receive(&e, at).expect("receive");
            }
            if from_bob {
                alice.accept_contact(&bob.root(), at + 1).expect("accept");
            }
        }
        let g = bob.create_group("Trip", &[alice.root()], T0 + 10).expect("group");
        let uid = key32(&hex::decode(&g.uid_hex).expect("hex")).expect("uid");
        bob.send_text(&uid, "one", None, T0 + 11).expect("send");
        bob.send_text(&uid, "two", None, T0 + 12).expect("send");
        let all = mail(&mut bob, T0 + 13);
        (alice, bob, uid, all)
    }

    fn mail(from: &mut Core, at: i64) -> Vec<Envelope> {
        let mut out = Vec::new();
        for o in from.due(at).expect("due") {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
            out.extend(o.envelopes);
        }
        out
    }

    fn waiting(c: &Core) -> i64 {
        c.store.db.query_row("SELECT count(*) FROM group_waiting", [], |r| r.get(0)).expect("count")
    }

    fn put_back(c: &Core, env: &Envelope, uid: &[u8; 32]) {
        c.keep_waiting(env, uid, 1, Route::default(), T0 + 20).expect("keep");
    }

    #[test]
    fn a_stop_in_the_middle_loses_and_repeats_nothing() {
        let (mut alice, _bob, uid, all) = group();
        let (keys, messages): (Vec<&Envelope>, Vec<&Envelope>) =
            all.iter().partition(|e| e.group_epoch.is_none());
        assert_eq!(messages.len(), 2);
        for e in &messages {
            assert_eq!(alice.receive(e, T0 + 14).expect("waits"), Event::Ignored);
        }
        assert_eq!(waiting(&alice), 2);
        for e in &keys {
            alice.receive(e, T0 + 15).expect("key");
        }
        assert_eq!(waiting(&alice), 0);
        assert_eq!(alice.messages(&uid, 10).expect("m").len(), 2);

        // It stopped after "one" was taken, before its row went.
        put_back(&alice, messages[0], &uid);
        alice.run_group_tasks(T0 + 21).expect("tasks");
        assert_eq!((waiting(&alice), alice.messages(&uid, 10).expect("m").len()), (0, 2));

        // It stopped after the key was stored, before "two" was taken.
        for table in ["messages", "envelopes"] {
            let sql = format!("DELETE FROM {table} WHERE env_id = ?1");
            alice.store.db.execute(&sql, params![messages[1].id]).expect("delete");
        }
        put_back(&alice, messages[1], &uid);
        alice.take_late();
        alice.run_group_tasks(T0 + 22).expect("tasks");
        assert_eq!((waiting(&alice), alice.messages(&uid, 10).expect("m").len()), (0, 2));
        let late: Vec<Event> = alice.take_late().into_iter().map(|l| l.event).collect();
        assert_eq!(late, [Event::GroupChanged { group_hex: hex::encode(uid) }], "no message is announced");
    }

    /// Rows as they would wait: `n` of `bytes` each.
    fn fill(c: &Core, uid: &[u8; 32], n: i64, bytes: i64, stranger: Option<&PublicKey>) {
        let device = stranger.map(|d| d.to_vec()).unwrap_or_default();
        c.store
            .db
            .execute(
                "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < ?2)
                 INSERT INTO group_waiting (env_id, uid, epoch, json, stored_ms, hlc_ms, bytes, device, stranger)
                 SELECT hex(randomblob(16)), ?1, 1, '', ?4, ?4, ?3, ?5, ?6 FROM k",
                params![&uid[..], n, bytes, T0, device, stranger.is_some()],
            )
            .expect("fill");
    }

    /// Whether one more envelope for the group is kept.
    fn kept(c: &Core, env: &Envelope, uid: &[u8; 32], from: Option<&DeviceCert>) -> bool {
        let route = Route { history: false, from };
        c.keep_waiting(env, uid, 1, route, T0 + 20).expect("keep");
        let kept = c.is_waiting(&env.id).expect("waiting");
        c.store.db.execute("DELETE FROM group_waiting WHERE env_id = ?1", params![env.id]).expect("delete");
        kept
    }

    fn clear(c: &Core) {
        c.store.db.execute("DELETE FROM group_waiting", []).expect("clear");
    }

    #[test]
    fn what_waits_is_bounded_by_number_and_size() {
        let (alice, bob, uid, all) = group();
        let env = all.iter().find(|e| e.group_epoch.is_some()).expect("message");
        let from = Some(bob.cert());
        // One group: 2,000 envelopes, 8 MiB.
        fill(&alice, &uid, 1999, 1, None);
        assert!(kept(&alice, env, &uid, from));
        fill(&alice, &uid, 1, 1, None);
        assert!(!kept(&alice, env, &uid, from));
        assert!(kept(&alice, env, &[9; 32], from), "the limit is per group");
        clear(&alice);
        fill(&alice, &uid, 8, 1 << 20, None);
        assert!(!kept(&alice, env, &uid, from));
        clear(&alice);
        // All groups: 8,000 envelopes, 32 MiB.
        for g in 1..=4 {
            fill(&alice, &[g; 32], 2000, 1, None);
        }
        assert!(!kept(&alice, env, &uid, from));
        clear(&alice);
        for g in 1..=4 {
            fill(&alice, &[g; 32], 8, 1 << 20, None);
        }
        assert!(!kept(&alice, env, &uid, from));
        clear(&alice);
        // For 30 days.
        put_back(&alice, env, &uid);
        alice.keep_waiting(env, &uid, 1, Route::default(), T0 + 20 + WAIT_MS).expect("keep");
        let stored = |c: &Core| -> i64 {
            c.store.db.query_row("SELECT stored_ms FROM group_waiting", [], |r| r.get(0)).expect("one")
        };
        assert_eq!(stored(&alice), T0 + 20);
        alice.keep_waiting(env, &uid, 1, Route::default(), T0 + 21 + WAIT_MS).expect("keep");
        assert_eq!(stored(&alice), T0 + 21 + WAIT_MS);
    }

    #[test]
    fn strangers_have_little_room_and_give_way() {
        let (alice, bob, uid, all) = group();
        let env = all.iter().find(|e| e.group_epoch.is_some()).expect("message");
        let (dara, eve) = (core("Dara"), core("Eve"));
        let dev = dara.cert().device_sign_pub;
        // Counted by the device that brought them, whatever group they name.
        for g in 0..199u8 {
            fill(&alice, &[g; 32], 1, 1, Some(&dev));
        }
        assert!(kept(&alice, env, &[200; 32], Some(dara.cert())));
        fill(&alice, &[201; 32], 1, 1, Some(&dev));
        assert!(!kept(&alice, env, &[202; 32], Some(dara.cert())));
        assert!(kept(&alice, env, &[202; 32], Some(eve.cert())));
        assert!(kept(&alice, env, &[202; 32], Some(bob.cert())), "a contact isn't a stranger");
        clear(&alice);
        fill(&alice, &[1; 32], 4, 1 << 20, Some(&dev));
        assert!(!kept(&alice, env, &[202; 32], Some(dara.cert())));
        clear(&alice);
        // Strangers fill a group's room: a contact's message still finds place, a stranger's not.
        for d in 1..=10u8 {
            fill(&alice, &uid, 200, 1, Some(&[d; 32]));
        }
        assert!(!kept(&alice, env, &uid, Some(dara.cert())));
        assert!(kept(&alice, env, &uid, Some(bob.cert())));
        assert_eq!(waiting(&alice), 0);
    }
}
