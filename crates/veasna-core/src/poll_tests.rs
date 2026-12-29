//! Settle tests for polls (PROTOCOL §4.9): the same envelopes give the same result on every device,
//! whatever the order, and after that nothing moves any more. Here and not in `tests/`, because some
//! take stored votes away again, or seal bodies that this app never writes.

#[path = "../tests/common/mod.rs"]
mod common;

use crate::{Core, Error, Event, Poll, Store};
use common::*;
use rusqlite::{Connection, params};
use veasna_proto::ballot::{Ballot, BallotChoice, BallotResult, Counted, MAX_AT_MS, MAX_COUNTED};
use veasna_proto::body::Body;
use veasna_proto::envelope::{DEFAULT_TTL_MS, Envelope, Kind, MAX_ENVELOPE, Seal, seal};
use veasna_proto::group::{GroupSeal, seal_group};
use veasna_proto::identity::{PublicKey, Revocation, dm_conv_uid, mailbox_tag};

const SEC: i64 = 1_000;
const DAY: i64 = 24 * HOUR;

fn poll(from: &mut Core, chat: &PublicKey, at: i64) -> String {
    let answers = ["Noodles", "Rice", "Pizza"].map(String::from);
    from.create_poll(chat, "Where do we eat?", &answers, false, None, at).expect("poll").env_id
}

fn shown(of: &Core, env_id: &str) -> Poll {
    of.poll_of(env_id).expect("read").expect("a poll")
}

/// The voters of each answer by root key, and whether the poll is closed: the same for everyone.
fn result(of: &Core, env_id: &str) -> (bool, Vec<Vec<String>>) {
    let p = shown(of, env_id);
    (p.closed, p.answers.into_iter().map(|a| a.voters.into_iter().map(|v| v.root_hex).collect()).collect())
}

fn hex_of(c: &Core) -> String {
    hex::encode(c.root())
}

/// Forgets every envelope that others sent, as if they had never come.
fn forget(c: &Core, env_ids: &[String]) {
    for id in env_ids {
        for sql in [
            "DELETE FROM envelopes WHERE env_id = ?1",
            "DELETE FROM messages WHERE env_id = ?1",
            "DELETE FROM ballot_notes WHERE env_id = ?1",
            "DELETE FROM early_changes WHERE env_id = ?1",
        ] {
            c.store.db.execute(sql, params![id]).expect("forget");
        }
    }
}

/// The store as a version without polls left it: the envelopes, and polls as their text.
fn as_before_polls(c: &Core) {
    c.store
        .db
        .execute_batch(
            "DELETE FROM ballot_notes; DELETE FROM ballot_reading; DELETE FROM ballot_mine;
             DELETE FROM ballot_new;
             UPDATE messages SET body = json_remove(body, '$.ballot');
             INSERT INTO ballot_reading (after_id) VALUES ('');",
        )
        .expect("back");
}

fn read_all(c: &mut Core, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    while c.store.db.query_row("SELECT count(*) FROM ballot_reading", [], |r| r.get::<_, i64>(0)).expect("n")
        > 0
    {
        events.extend(c.ballot_tasks(now).expect("tasks").0);
    }
    events
}

/// A body as given, sealed by `from` for `to`, in their chat or in a group.
fn raw(
    from: &Core,
    to: &Core,
    group: Option<&[u8; 32]>,
    kind: Kind,
    id: i64,
    body: &str,
    at: i64,
) -> Envelope {
    match group {
        Some(uid) => {
            let epoch = from.group_row(uid).expect("group").expect("known").epoch;
            seal_group(&GroupSeal {
                kind,
                group_uid: *uid,
                epoch,
                epoch_key: &from.group_key(uid, epoch).expect("key").expect("held"),
                hlc_ms: at,
                random_id: id,
                expires_at_ms: at + DEFAULT_TTL_MS,
                body_json: body,
                sender: &from.dev,
                sender_cert: from.cert(),
                pq_signer: Some(from.pq_signer()),
            })
        }
        None => return raw_in_chat(from, &to.root(), to, kind, id, body, at),
    }
    .expect("seal")
}

/// The same in `from`'s chat with `peer`, for the device `to`: also from another device of its account.
fn raw_in_chat(
    from: &Core,
    peer: &PublicKey,
    to: &Core,
    kind: Kind,
    id: i64,
    body: &str,
    at: i64,
) -> Envelope {
    seal(&Seal {
        kind,
        conv_uid: dm_conv_uid(&from.root(), peer),
        mailbox_tag: mailbox_tag(peer),
        hlc_ms: at,
        random_id: id,
        expires_at_ms: at + DEFAULT_TTL_MS,
        body_json: body,
        sender: &from.dev,
        sender_cert: from.cert(),
        recipients: &[to.cert().device_enc_pub],
        pq_keys: &[],
        pq_signer: Some(from.pq_signer()),
    })
    .expect("seal")
}

fn poll_json() -> String {
    let answers = ["Noodles", "Rice", "Pizza"].map(String::from);
    Body::poll(Ballot::new("Where do we eat?", &answers, false).expect("valid"), None).to_json()
}

fn vote_json(asker: &Core, message_id: i64, picks: &[u32], at: i64) -> String {
    let vote = BallotChoice::new(&hex_of(asker), message_id, picks.to_vec(), at);
    Body::note(|b| b.ballot_choice = Some(vote)).to_json()
}

fn close_json(message_id: i64, counted: Counted, at: i64) -> String {
    Body::note(|b| b.ballot_result = Some(BallotResult::new(message_id, counted, at))).to_json()
}

/// Keeps a vote as if it had come from `voter`, who needn't exist.
fn put_vote(c: &Core, env_id: &str, conv: &[u8; 32], asker: &PublicKey, voter: &[u8], body: &str) {
    let vote = Body::parse(body).ballot_choice.expect("a vote");
    c.store
        .db
        .execute(
            "INSERT INTO ballot_notes (env_id, conv, asker, message_id, closes, sender, at_ms, device, note)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, ?5, ?7)",
            params![
                env_id,
                &conv[..],
                &asker[..],
                vote.message_id.parse::<i64>().expect("id"),
                voter,
                vote.at_ms,
                body
            ],
        )
        .expect("vote");
}

/// What `from` queued for `to`: its votes and closes, which are returned. The rest is delivered.
fn ballots(from: &mut Core, to: &mut Core, now: i64) -> Vec<Envelope> {
    let mail = post(from, to, now);
    let is_ballot = |e: &Envelope| {
        let q = "SELECT count(*) FROM ballot_notes WHERE env_id = ?1";
        from.store.db.query_row(q, params![e.id], |r| r.get::<_, i64>(0)).expect("n") > 0
    };
    let (notes, rest): (Vec<Envelope>, Vec<Envelope>) = mail.into_iter().partition(is_ballot);
    for e in &rest {
        // Some of it may be refused, as in any delivery.
        to.receive(e, now).ok();
    }
    notes
}

/// Gives `all` to `reader` in every order, and has the outcome checked each time.
fn in_every_order(reader: &mut Core, all: &[&Envelope], now: i64, check: impl Fn(&Core, &[usize])) {
    let ids: Vec<String> = all.iter().map(|e| e.id.clone()).collect();
    for order in permutations(all.len()) {
        forget(reader, &ids);
        for i in &order {
            reader.receive(all[*i], now).expect("receive");
        }
        check(reader, &order);
    }
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let shorter = permutations(n - 1);
    shorter.iter().flat_map(|p| (0..n).map(move |at| [&p[..at], &[n - 1], &p[at..]].concat())).collect()
}

/// Rounds until nothing moves, with the work on polls.
fn rounds(all: &mut [&mut Core], start: i64) {
    for r in 0..10 {
        let now = start + r * 11 * MINUTE;
        let mut sent = false;
        for d in all.iter_mut() {
            sent |= d.ballot_tasks(now).expect("tasks").1;
        }
        settle_groups(all, now + 1);
        if !sent {
            return;
        }
    }
    panic!("polls keep sending");
}

/// Nothing is sent about polls in another hour of rounds.
fn assert_calm(all: &mut [&mut Core], start: i64) {
    for d in all.iter_mut() {
        let before = d.store.db.query_row("SELECT count(*) FROM ballot_notes", [], |r| r.get::<_, i64>(0));
        for r in 0..20 {
            assert!(!d.ballot_tasks(start + r * 3 * MINUTE).expect("tasks").1);
        }
        let after = d.store.db.query_row("SELECT count(*) FROM ballot_notes", [], |r| r.get::<_, i64>(0));
        assert_eq!(before.expect("n"), after.expect("n"));
    }
}

/// Alice's phone and laptop, both with the group of [`trip`].
fn with_laptop() -> (Trip, Core) {
    with_laptop_in(store())
}

fn with_laptop_in(store: Store) -> (Trip, Core) {
    let mut t = trip();
    let mut laptop = link_in(store, &mut t.phone, T1);
    introduce(&mut laptop, &mut t.phone, T1 + 1);
    settle_groups(&mut [&mut t.phone, &mut laptop, &mut t.bob, &mut t.chan], T1 + MINUTE);
    sync_all(&mut laptop, &mut t.phone, T1 + HOUR);
    settle_groups(&mut [&mut t.phone, &mut laptop, &mut t.bob, &mut t.chan], T1 + HOUR + MINUTE);
    (t, laptop)
}

/// Another device of Alice, linked now, with everything the phone has.
fn new_device(phone: &mut Core, at: i64) -> Core {
    let mut d = link_in(store(), phone, at);
    introduce(&mut d, phone, at + 1);
    sync_all(&mut d, phone, at + MINUTE);
    sync(&mut d, phone, at + 2 * MINUTE);
    d
}

/// A poll, a vote, a changed vote, the close and a vote after it: in all 120 orders the same.
fn every_order(group: bool) {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let to_bob = if group { uid } else { bob.root() };
    let id = poll(&mut phone, &to_bob, T1);
    let mut mail = post(&mut phone, &bob, T1 + 1);
    for e in &mail {
        bob.receive(e, T1 + 1).expect("poll");
    }
    if group {
        carry(&mut phone, &mut chan, T1 + 1);
    }
    bob.vote(&id, &[0], T1 + SEC).expect("vote");
    bob.vote(&id, &[1], T1 + 10 * SEC).expect("vote again");
    carry(&mut bob, &mut phone, T1 + 11 * SEC);
    phone.vote(&id, &[2], T1 + 12 * SEC).expect("own vote");
    phone.close_poll(&id, T1 + 20 * SEC).expect("close");
    // Too late: Bob hasn't got the close yet.
    bob.vote(&id, &[0], T1 + 21 * SEC).expect("late vote");
    carry(&mut bob, &mut phone, T1 + 22 * SEC);
    mail.extend(post(&mut phone, &bob, T1 + 22 * SEC));
    for e in &mail {
        bob.receive(e, T1 + 23 * SEC).expect("receive");
    }
    let want = (true, vec![vec![], vec![hex_of(&bob)], vec![hex_of(&phone)]]);
    assert_eq!(result(&phone, &id), want);
    assert_eq!(result(&bob, &id), want);
    let p = shown(&bob, &id);
    assert!(p.my_vote_differs && !p.my_vote_missing && !p.can_vote);

    // A reader that made none of them: Chan in the group, another device of Alice in the chat.
    let mut reader = if group {
        carry(&mut bob, &mut chan, T1 + 24 * SEC);
        carry(&mut phone, &mut chan, T1 + 24 * SEC);
        chan
    } else {
        let mut laptop = link_in(store(), &mut phone, T1 + HOUR);
        introduce(&mut laptop, &mut phone, T1 + HOUR + 1);
        sync(&mut laptop, &mut phone, T1 + 2 * HOUR);
        laptop
    };
    let conv = reader.conv_of(&to_bob).expect("conv");
    let all: Vec<Envelope> = {
        let mut st = reader
            .store
            .db
            .prepare(
                "SELECT json FROM envelopes WHERE conv = ?1 AND (env_id = ?2 OR env_id IN (SELECT env_id FROM ballot_notes))",
            )
            .expect("sql");
        st.query_map(params![&conv[..], id], |r| r.get::<_, String>(0))
            .expect("rows")
            .map(|j| Envelope::from_json(&j.expect("json")).expect("envelope"))
            .collect()
    };
    assert_eq!(all.len(), 6, "the poll, four votes and the close");
    let ids: Vec<String> = all.iter().map(|e| e.id.clone()).collect();
    // Alice's own vote goes in at the place the order begins with.
    let own_vote: String = reader
        .store
        .db
        .query_row(
            "SELECT env_id FROM ballot_notes WHERE sender = ?1 AND closes = 0",
            params![&phone.root()[..]],
            |r| r.get(0),
        )
        .expect("one");
    let (own, five): (Vec<Envelope>, Vec<Envelope>) = all.into_iter().partition(|e| e.id == own_vote);
    assert_eq!((own.len(), five.len()), (1, 5));
    for order in permutations(5) {
        forget(&reader, &ids);
        let mut turn: Vec<&Envelope> = order.iter().map(|i| &five[*i]).collect();
        turn.insert(order[0], &own[0]);
        for e in turn {
            reader.receive(e, T1 + 3 * HOUR).expect("receive");
            // The same one again changes nothing.
            assert_eq!(reader.receive(e, T1 + 3 * HOUR).expect("again"), Event::Duplicate);
        }
        assert_eq!(result(&reader, &id), want, "{order:?}");
    }
    assert!(!reader.ballot_tasks(T1 + 3 * HOUR).expect("tasks").1);
}

#[test]
fn every_order_ends_the_same_in_a_group() {
    every_order(true);
}

#[test]
fn every_order_ends_the_same_in_a_chat() {
    every_order(false);
}

#[test]
fn a_vote_can_be_changed_and_taken_back_until_the_close() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut bob, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    let p = shown(&chan, &id);
    assert!(p.can_vote && !p.can_close && !p.closed && p.people == 0);
    assert!(shown(&bob, &id).can_close);
    chan.vote(&id, &[1], T1 + HOUR).expect("vote");
    phone.vote(&id, &[1], T1 + HOUR).expect("vote");
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + HOUR + 1);
    assert_eq!(shown(&bob, &id).answers[1].voters.len(), 2);
    chan.vote(&id, &[], T1 + 3 * HOUR).expect("take back");
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 3 * HOUR + 1);
    let want = (false, vec![vec![], vec![hex_of(&phone)], vec![]]);
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &id), want);
    }
    // Only an answer that exists, and only one.
    assert!(chan.vote(&id, &[3], T1 + 5 * HOUR).is_err());
    assert!(chan.vote(&id, &[0, 1], T1 + 5 * HOUR).is_err());
    assert!(chan.close_poll(&id, T1 + 5 * HOUR).is_err(), "only who made it");
    assert!(bob.edit_text(&uid, &id, "other words", T1 + 5 * HOUR).is_err());
    bob.close_poll(&id, T1 + 5 * HOUR).expect("close");
    bob.close_poll(&id, T1 + 5 * HOUR + 1).expect("again does nothing");
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 5 * HOUR + 2);
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &id), (true, want.1.clone()));
    }
    assert!(chan.vote(&id, &[0], T1 + 7 * HOUR).is_err());
    assert_calm(&mut [&mut phone, &mut bob, &mut chan], T1 + 8 * HOUR);
}

#[test]
fn fast_taps_send_the_last_choice_once() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    let votes = |c: &Core| -> i64 {
        c.store.db.query_row("SELECT count(*) FROM ballot_notes", [], |r| r.get(0)).expect("n")
    };
    let now = T1 + HOUR;
    for (n, pick) in [0, 1, 0, 2].into_iter().enumerate() {
        bob.vote(&id, &[pick], now + n as i64 * 100).expect("vote");
        assert!(shown(&bob, &id).answers[pick as usize].mine, "shown at once");
        assert_eq!(shown(&bob, &id).people, 1);
    }
    assert_eq!(votes(&bob), 1);
    assert!(!bob.ballot_tasks(now + 2 * SEC).expect("tasks").1);
    assert!(bob.ballot_tasks(now + 3 * SEC).expect("tasks").1);
    assert_eq!(votes(&bob), 2);
    assert!(!bob.ballot_tasks(now + 10 * SEC).expect("tasks").1);
    // Back to what was sent last before it went out: nothing goes.
    bob.vote(&id, &[0], now + 20 * SEC).expect("vote");
    bob.vote(&id, &[1], now + 20 * SEC + 1).expect("vote");
    bob.vote(&id, &[0], now + 20 * SEC + 2).expect("vote");
    assert!(!bob.ballot_tasks(now + MINUTE).expect("tasks").1);
    assert_eq!(votes(&bob), 3);
}

#[test]
fn a_vote_held_back_when_the_close_comes_is_not_sent() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    let now = T1 + HOUR;
    bob.vote(&id, &[0], now).expect("vote");
    carry(&mut bob, &mut phone, now);
    bob.vote(&id, &[1], now + 1).expect("held back");
    // The author's own held-back vote goes first and counts.
    phone.vote(&id, &[0], now).expect("vote");
    phone.vote(&id, &[2], now + 1).expect("held back");
    phone.close_poll(&id, now + 2).expect("close");
    carry(&mut phone, &mut bob, now + 3);
    assert!(!bob.ballot_tasks(now + 10 * SEC).expect("tasks").1);
    let p = shown(&bob, &id);
    assert!(p.closed && p.my_vote_differs, "{p:?}");
    rounds(&mut [&mut phone, &mut bob, &mut chan], now + MINUTE);
    let want = (true, vec![vec![hex_of(&bob)], vec![], vec![hex_of(&phone)]]);
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &id), want);
    }
    assert!(!shown(&phone, &id).my_vote_differs);
    assert_calm(&mut [&mut phone, &mut bob, &mut chan], now + 3 * HOUR);
}

#[test]
fn wrong_clocks_change_nothing() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    let id = poll(&mut phone, &uid, T1);
    carry(&mut phone, &mut bob, T1);
    let him = |b: &Core, n: usize| shown(b, &id).answers[n].voters.len();
    // An earlier vote of Bob's, dated ten years ahead and then at the greatest time.
    for (env_id, at) in [("0a".repeat(32), T1 + 3650 * DAY), ("7f".repeat(32), MAX_AT_MS)] {
        let p = shown(&bob, &id);
        assert!(p.can_vote);
        let message_id = bob.message_by_env(&id).expect("read").expect("there").random_id;
        let body = vote_json(&phone, message_id, &[0], at);
        put_vote(&bob, &env_id, &uid, &phone.root(), &bob.root(), &body);
        assert_eq!(him(&bob, 0), 1);
        bob.vote(&id, &[1], T1 + HOUR).expect("vote again");
        assert_eq!((him(&bob, 0), him(&bob, 1)), (0, 1));
        if at == MAX_AT_MS {
            continue;
        }
        // Another tap is held back, then goes.
        bob.vote(&id, &[2], T1 + HOUR + 1).expect("and again");
        assert!(bob.ballot_tasks(T1 + HOUR + MINUTE).expect("tasks").1);
        assert_eq!((him(&bob, 1), him(&bob, 2)), (0, 1));
    }
}

#[test]
fn stored_polls_and_votes_count_after_the_update() {
    for group in [true, false] {
        let Trip { mut phone, mut bob, mut chan, uid } = trip();
        let chat = if group { uid } else { bob.root() };
        let id = poll(&mut phone, &chat, T1);
        rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
        let voter = if group { &mut chan } else { &mut bob };
        voter.vote(&id, &[1], T1 + HOUR).expect("vote");
        rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + HOUR + 1);
        let open = result(&phone, &id);
        // From the sync, too.
        let mut laptop = new_device(&mut phone, T1 + 5 * HOUR);
        assert_eq!(result(&laptop, &id), open);
        phone.close_poll(&id, T1 + 6 * HOUR).expect("close");
        rounds(&mut [&mut phone, &mut bob, &mut chan, &mut laptop], T1 + 6 * HOUR + 1);
        let want = result(&phone, &id);
        assert!(want.0);
        if group {
            // The voter has left since.
            chan.leave_group(&uid, T1 + 10 * HOUR).expect("leave");
            rounds(&mut [&mut phone, &mut bob, &mut chan, &mut laptop], T1 + 10 * HOUR + 1);
        }
        for d in [&mut phone, &mut laptop] {
            as_before_polls(d);
            assert!(d.poll_of(&id).expect("read").is_none());
            let text = d.message_by_env(&id).expect("read").expect("there").text;
            assert!(text.starts_with("\u{1F5F3} Where do we eat?\n1) Noodles\n"));
            // Long after the certificates have ended.
            let events = read_all(d, T1 + 500 * DAY);
            assert!(
                events.iter().any(|e| matches!(e, Event::MessageUpdated { env_id, .. } if *env_id == id))
            );
            assert_eq!(result(d, &id), want);
            assert!(read_all(d, T1 + 500 * DAY).is_empty());
        }
        assert_eq!(shown(&phone, &id).includes_left, group);
    }
}

#[test]
fn an_unknown_format_is_shown_as_text_and_nothing_is_lost() {
    for group in [true, false] {
        let Trip { mut phone, mut bob, uid, .. } = trip();
        let g = group.then_some(&uid);
        let chat = if group { uid } else { bob.root() };
        let ours = poll(&mut phone, &chat, T1);
        carry(&mut phone, &mut bob, T1 + 1);
        let rid = phone.message_by_env(&ours).expect("read").expect("there").random_id;
        let (alice, other) = (hex_of(&phone), 77);
        let later = r#"{"text":"A poll of tomorrow","p2p_only":true,"ballot":{"format":2,"ask":"q","answers":["a","b"],"x":1}}"#;
        let new_poll = raw(&bob, &phone, g, Kind::Message, other, later, T1 + 2);
        assert!(matches!(phone.receive(&new_poll, T1 + 3).expect("poll"), Event::MessageAdded { .. }));
        let m = phone.message_by_env(&new_poll.id).expect("read").expect("there");
        assert_eq!((m.text.as_str(), m.poll), ("A poll of tomorrow", None));
        let before = result(&phone, &ours);
        let vote = format!(
            r#"{{"p2p_only":true,"ballot_choice":{{"format":2,"asker_hex":"{alice}","message_id":"{rid}","picks":[1],"at_ms":{T1}}}}}"#
        );
        let close = format!(
            r#"{{"p2p_only":true,"ballot_result":{{"format":2,"message_id":"{other}","counted":[],"at_ms":{T1}}}}}"#
        );
        let mut sent = vec![new_poll.id.clone()];
        for (n, body) in [vote, close].iter().enumerate() {
            let e = raw(&bob, &phone, g, Kind::Edit, 80 + n as i64, body, T1 + 4 + n as i64);
            assert_eq!(phone.receive(&e, T1 + 10).expect("note"), Event::Ignored);
            assert_eq!(phone.receive(&e, T1 + 10).expect("kept"), Event::Duplicate);
            sent.push(e.id);
        }
        assert_eq!(result(&phone, &ours), before);
        // A new device gets all of them, as they were sealed.
        let laptop = new_device(&mut phone, T1 + HOUR);
        assert_eq!(result(&laptop, &ours), before);
        for id in &sent {
            let sealed = |c: &Core| -> String {
                c.store
                    .db
                    .query_row(
                        "SELECT json_extract(json, '$.ciphertext') FROM envelopes WHERE env_id = ?1",
                        params![id],
                        |r| r.get(0),
                    )
                    .expect("kept")
            };
            assert_eq!(sealed(&laptop), sealed(&phone));
        }
    }
}

#[test]
fn two_polls_with_one_id_end_the_same_in_every_order() {
    let body = |ask: &str, answers: &str| {
        format!(
            r#"{{"text":"t: {ask}","p2p_only":true,"ballot":{{"format":1,"ask":"{ask}","answers":[{answers}]}}}}"#
        )
    };
    let Trip { phone, mut bob, uid, .. } = trip();
    let g = Some(&uid);
    let two = raw(&phone, &bob, g, Kind::Message, 7, &body("two", r#""a","b""#), T1);
    let four = raw(&phone, &bob, g, Kind::Message, 7, &body("four", r#""a","b","c","d""#), T1 + 1);
    let plain = raw(&phone, &bob, g, Kind::Message, 7, r#"{"text":"only words","p2p_only":true}"#, T1 + 2);
    // Valid in one of the two polls only.
    let vote = format!(
        r#"{{"p2p_only":true,"ballot_choice":{{"format":1,"asker_hex":"{}","message_id":"7","picks":[3],"at_ms":{T1}}}}}"#,
        hex_of(&phone)
    );
    let vote = raw(&phone, &bob, g, Kind::Edit, 8, &vote, T1 + 3);
    let edit = raw(&phone, &bob, g, Kind::Edit, 9, r#"{"text":"edited","edit_target_id":"7"}"#, T1 + 4);
    let delete = raw(&phone, &bob, g, Kind::Delete, 10, r#"{"delete_target_id":"7"}"#, T1 + 5);
    let winner = if two.id < four.id { &two } else { &four };
    let all = [&two, &four, &plain, &vote, &edit];
    let ids: Vec<String> = all.iter().map(|e| e.id.clone()).chain([delete.id.clone()]).collect();
    for order in permutations(5) {
        forget(&bob, &ids);
        for i in &order {
            bob.receive(all[*i], T1 + MINUTE).expect("receive");
        }
        let m = bob.message_by_env(&winner.id).expect("read").expect("the smaller id");
        let p = m.poll.expect("a poll");
        assert!(!m.edited, "{order:?}");
        assert_eq!(p.question, if winner.id == two.id { "two" } else { "four" });
        assert_eq!(p.people, u32::from(winner.id == four.id), "{order:?}");
        let rows: i64 = bob
            .store
            .db
            .query_row("SELECT count(*) FROM messages WHERE random_id = 7", [], |r| r.get(0))
            .expect("n");
        assert_eq!(rows, 1);
    }
    // A delete anywhere between them holds for both.
    for order in permutations(3) {
        forget(&bob, &ids);
        for i in &order {
            bob.receive([&two, &four, &delete][*i], T1 + MINUTE).expect("receive");
        }
        for e in [&two, &four] {
            assert!(bob.poll_of(&e.id).expect("read").is_none(), "{order:?}");
        }
        assert!(bob.messages(&uid, 50).expect("messages").iter().all(|m| m.random_id != 7 || m.deleted));
    }
}

#[test]
fn many_votes_wait_for_their_poll() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    let id = poll(&mut phone, &uid, T1);
    let mail = post(&mut phone, &bob, T1);
    let rid = phone.message_by_env(&id).expect("read").expect("there").random_id;
    for n in 0..1_200_i64 {
        let voter = [(n % 250) as u8; 32];
        let vote = vote_json(&phone, rid, &[(n % 3) as u32], T1 + n);
        put_vote(&bob, &format!("{n:064x}"), &uid, &phone.root(), &voter, &vote);
    }
    for e in &mail {
        bob.receive(e, T1 + DAY).expect("poll");
    }
    assert_eq!(shown(&bob, &id).people, 250);
}

#[test]
fn a_member_removed_while_their_vote_is_on_the_way() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    let now = T1 + HOUR;
    chan.vote(&id, &[0], now).expect("vote");
    // Bob gets it, Alice hears of the removal first.
    carry(&mut chan, &mut bob, now + 1);
    bob.update_group(&uid, None, Some(&[phone.root()]), now + 2).expect("remove");
    carry(&mut bob, &mut phone, now + 3);
    for e in post(&mut chan, &phone, now + 4).iter().filter(|e| e.group_epoch.is_some()) {
        assert!(matches!(phone.receive(e, now + 4), Err(Error::NotAllowed)));
    }
    assert_eq!((shown(&bob, &id).people, shown(&phone, &id).people), (1, 0));
    let mut laptop = new_device(&mut phone, now + MINUTE);
    phone.close_poll(&id, now + HOUR).expect("close");
    rounds(&mut [&mut phone, &mut bob, &mut laptop], now + HOUR + 1);
    for c in [&phone, &bob, &laptop] {
        assert_eq!(result(c, &id), (true, vec![vec![]; 3]));
    }
    // They don't get the close.
    assert!(!shown(&chan, &id).closed);
}

#[test]
fn the_close_goes_again_when_its_device_is_removed() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
    let now = T1 + DAY;
    let on_phone = poll(&mut phone, &uid, now);
    let on_laptop = poll(&mut laptop, &uid, now + 1);
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 2);
    for id in [&on_phone, &on_laptop] {
        bob.vote(id, &[1], now + HOUR).expect("vote");
    }
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + HOUR + 1);
    for id in [&on_phone, &on_laptop] {
        laptop.close_poll(id, now + 3 * HOUR).expect("close");
    }
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 3 * HOUR + 1);
    let want = (true, vec![vec![], vec![hex_of(&bob)], vec![]]);

    let closes = |c: &Core| -> i64 {
        c.store
            .db
            .query_row("SELECT count(*) FROM ballot_notes WHERE closes = 1", [], |r| r.get(0))
            .expect("n")
    };
    assert_eq!(closes(&phone), 2);
    let at = now + 5 * HOUR;
    phone.remove_own_device(&key(&laptop), at).expect("remove");
    assert_eq!(closes(&phone), 4, "each once more");
    phone.remove_own_device(&key(&laptop), at + 1).expect("again does nothing");
    rounds(&mut [&mut phone, &mut bob, &mut chan], at + 2);
    assert_eq!((closes(&phone), closes(&bob), closes(&chan)), (4, 4, 4));
    let mut tablet = new_device(&mut phone, at + 3 * HOUR);
    for c in [&phone, &bob, &chan, &tablet] {
        assert_eq!(result(c, &on_phone), want);
    }
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &on_laptop), want);
    }
    // The poll made on the laptop itself isn't taken there, so there is nothing to show.
    assert!(tablet.poll_of(&on_laptop).expect("read").is_none());
    assert_calm(&mut [&mut phone, &mut bob, &mut chan], at + DAY);

    // The phone is removed as well, from the tablet: only what no other device signed goes again.
    let before = closes(&tablet);
    let at = at + 2 * DAY;
    rounds(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], at);
    tablet.remove_own_device(&key(&phone), at + 5 * HOUR).expect("remove");
    assert_eq!(closes(&tablet), before + 1, "of the poll it can show");
    rounds(&mut [&mut tablet, &mut bob, &mut chan], at + 5 * HOUR + 1);
    for c in [&tablet, &bob, &chan] {
        assert_eq!(result(c, &on_phone), want);
    }
}

#[test]
fn a_restart_between_the_removal_and_the_closes_loses_none() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
    let now = T1 + DAY;
    let id = poll(&mut phone, &uid, now);
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
    laptop.close_poll(&id, now + HOUR).expect("close");
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + HOUR + 1);
    // What is stored when the app stops right after the removal's first step.
    let rev = Revocation::issue(&phone.root, key(&laptop), 1, now + 3 * HOUR);
    phone.take_notice(&rev).expect("removed");
    phone.note_closes_again().expect("noted");
    assert!(phone.ballot_tasks(now + 3 * HOUR + 1).expect("tasks").1);
    assert!(!phone.ballot_tasks(now + 3 * HOUR + 2).expect("tasks").1);
    let p = phone.held_poll(&id).expect("read").expect("there");
    assert!(!phone.decided(&p).expect("read").expect("closed").0, "a device that stays signed it");
}

#[test]
fn two_closes_of_which_some_know_only_one() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
    let now = T1 + DAY;
    let id = poll(&mut phone, &uid, now);
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
    // The laptop closes, and only Bob hears of it before the laptop is removed.
    laptop.close_poll(&id, now + HOUR).expect("close");
    carry(&mut laptop, &mut bob, now + HOUR + 1);
    assert!(shown(&bob, &id).closed);
    phone.remove_own_device(&key(&laptop), now + 2 * HOUR).expect("remove");
    phone.vote(&id, &[2], now + 2 * HOUR + 1).expect("vote");
    phone.close_poll(&id, now + 3 * HOUR).expect("close");
    rounds(&mut [&mut phone, &mut bob, &mut chan], now + 3 * HOUR + 1);
    let want = (true, vec![vec![], vec![], vec![hex_of(&phone)]]);
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &id), want, "the one from a device that stays");
    }
}

#[test]
fn others_are_told_once_an_app_shows_polls() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    assert!(shown(&phone, &id).some_cannot_vote);
    let bob_root = bob.root();
    for chat in [&uid, &bob_root, &[9; 32]] {
        assert!(!phone.can_show_polls(chat).expect("asked"));
    }
    for c in [&mut phone, &mut bob, &mut chan] {
        c.set_shows_polls(true).expect("on");
    }
    // At most one note a day for each group.
    settle_groups(&mut [&mut phone, &mut bob, &mut chan], T1 + 2 * DAY);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 4 * DAY);
    assert!(!shown(&bob, &id).some_cannot_vote, "Bob knows both");
    assert!(phone.can_show_polls(&uid).expect("group") && phone.can_show_polls(&bob_root).expect("contact"));
    phone.leave_group(&uid, T1 + 5 * DAY).expect("leave");
    assert!(!phone.can_show_polls(&uid).expect("left"));
}

/// Whoever blocks the author refuses the close, so the poll stays open there and nowhere else.
#[test]
fn someone_who_blocks_the_author_does_not_get_the_close() {
    for group in [true, false] {
        for block_first in [true, false] {
            let Trip { mut phone, mut bob, mut chan, uid } = trip();
            let chat = if group { uid } else { bob.root() };
            let id = poll(&mut phone, &chat, T1);
            carry(&mut phone, &mut bob, T1 + 1);
            carry(&mut phone, &mut chan, T1 + 1);
            let now = T1 + HOUR;
            bob.vote(&id, &[0], now).expect("vote");
            carry(&mut bob, &mut phone, now + 1);
            carry(&mut bob, &mut chan, now + 1);
            bob.vote(&id, &[1], now + 2).expect("held back");
            phone.close_poll(&id, now + 3).expect("close");
            let close = ballots(&mut phone, &mut bob, now + 4);
            assert_eq!(close.len(), 1);
            if block_first {
                bob.block(&phone.root(), now + 5).expect("block");
                assert!(bob.receive(&close[0], now + 6).is_err());
            } else {
                bob.receive(&close[0], now + 5).expect("close");
                bob.block(&phone.root(), now + 6).expect("block");
            }
            let want = (true, vec![vec![hex_of(&bob)], vec![], vec![]]);
            assert_eq!(result(&phone, &id), want);
            let p = shown(&bob, &id);
            assert_eq!(p.closed, !block_first);
            // A group goes on without the blocked person's messages; a chat with them doesn't.
            assert_eq!(p.can_vote, block_first && group);
            assert_eq!(bob.ballot_tasks(now + MINUTE).expect("tasks").1, block_first && group);
            assert!(!bob.ballot_tasks(now + 2 * MINUTE).expect("tasks").1);
            if group {
                carry(&mut bob, &mut phone, now + 3 * MINUTE);
                carry(&mut phone, &mut chan, now + 3 * MINUTE);
                carry(&mut bob, &mut chan, now + 3 * MINUTE);
                assert_eq!(result(&chan, &id), want);
                assert_eq!(result(&phone, &id), want);
            }
        }
    }
}

/// A close and a delete from someone who didn't make the poll, before and after it: nothing happens.
#[test]
fn only_the_author_closes_and_deletes() {
    let at = T1 + DAY;
    let delete = r#"{"p2p_only":true,"delete_target_id":"7"}"#;
    // In the group: Bob isn't the author, and Chan reads.
    let Trip { phone, bob, mut chan, uid } = trip();
    let g = Some(&uid);
    let bobs = |n: u32| -> Counted { vec![(hex_of(&bob), vec![n])] };
    let envelopes = [
        raw(&phone, &chan, g, Kind::Message, 7, &poll_json(), at),
        raw(&bob, &chan, g, Kind::Edit, 8, &vote_json(&phone, 7, &[1], at), at + 1),
        raw(&bob, &chan, g, Kind::Edit, 9, &close_json(7, bobs(2), at), at + 2),
        raw(&bob, &chan, g, Kind::Delete, 10, delete, at + 3),
    ];
    let all: Vec<&Envelope> = envelopes.iter().collect();
    let want = (false, vec![vec![], vec![hex_of(&bob)], vec![]]);
    in_every_order(&mut chan, &all, at + HOUR, |c, order| {
        assert_eq!(result(c, &envelopes[0].id), want, "{order:?}");
    });
    let close = raw(&phone, &chan, g, Kind::Edit, 11, &close_json(7, bobs(0), at + 4), at + 4);
    chan.receive(&close, at + HOUR).expect("the author's");
    assert_eq!(result(&chan, &envelopes[0].id), (true, vec![vec![hex_of(&bob)], vec![], vec![]]));

    // In a chat: Bob made the poll, and Alice's laptop writes to her phone.
    let (Trip { mut phone, bob, .. }, laptop) = with_laptop();
    let alices = |n: u32| -> Counted { vec![(hex_of(&laptop), vec![n])] };
    let own =
        |kind: Kind, id: i64, body: &str| raw_in_chat(&laptop, &bob.root(), &phone, kind, id, body, at + id);
    let envelopes = [
        raw(&bob, &phone, None, Kind::Message, 7, &poll_json(), at),
        own(Kind::Edit, 8, &vote_json(&bob, 7, &[1], at)),
        own(Kind::Edit, 9, &close_json(7, alices(2), at)),
        own(Kind::Delete, 10, delete),
    ];
    let close = raw(&bob, &phone, None, Kind::Edit, 11, &close_json(7, alices(0), at), at + 11);
    let all: Vec<&Envelope> = envelopes.iter().collect();
    let want = (false, vec![vec![], vec![hex_of(&laptop)], vec![]]);
    in_every_order(&mut phone, &all, at + HOUR, |c, order| {
        assert_eq!(result(c, &envelopes[0].id), want, "{order:?}");
    });
    phone.receive(&close, at + HOUR).expect("the author's");
    assert_eq!(result(&phone, &envelopes[0].id), (true, vec![vec![hex_of(&laptop)], vec![], vec![]]));
}

/// Chan votes, is removed, votes without having heard of it, is added again and votes once more.
#[test]
fn a_member_who_is_removed_and_added_again() {
    for last_is_in_time in [true, false] {
        let Trip { mut phone, mut bob, mut chan, uid } = trip();
        let only = |n: usize| -> Vec<Vec<String>> {
            (0..3).map(|a| if a == n { vec![hex_of(&chan)] } else { vec![] }).collect()
        };
        let (first, second, third) = (only(0), only(1), only(2));
        let id = poll(&mut phone, &uid, T1);
        rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
        let now = T1 + HOUR;
        chan.vote(&id, &[0], now).expect("before");
        let mut votes = ballots(&mut chan, &mut phone, now + 1);
        carry(&mut chan, &mut bob, now + 1);
        bob.update_group(&uid, None, Some(&[phone.root()]), now + 10 * SEC).expect("remove");
        carry(&mut bob, &mut phone, now + 11 * SEC);

        chan.vote(&id, &[1], now + 20 * SEC).expect("between");
        votes.extend(ballots(&mut chan, &mut phone, now + 21 * SEC));
        let refused = ballots(&mut chan, &mut bob, now + 21 * SEC);
        assert_eq!(refused.len(), 1);
        assert!(matches!(bob.receive(&refused[0], now + 21 * SEC), Err(Error::NotAllowed)));
        rounds(&mut [&mut phone, &mut bob, &mut chan], now + MINUTE);
        let to = [phone.root(), chan.root()];
        bob.update_group(&uid, None, Some(&to), now + 2 * HOUR).expect("add again");
        rounds(&mut [&mut phone, &mut bob, &mut chan], now + 2 * HOUR + 1);
        // Bob has the vote from before. The one from between was refused, and doesn't come back.
        assert_eq!(result(&bob, &id), (false, first));

        chan.vote(&id, &[2], now + 4 * HOUR).expect("after");
        votes.extend(ballots(&mut chan, &mut phone, now + 4 * HOUR + 1));
        carry(&mut chan, &mut bob, now + 4 * HOUR + 1);
        assert_eq!(votes.len(), 3);
        // Alice's phone gets the three only now, in every order.
        let all: Vec<&Envelope> = votes.iter().collect();
        in_every_order(&mut phone, &all, now + 5 * HOUR, |c, order| {
            assert_eq!(result(c, &id), (false, third.clone()), "{order:?}");
        });
        for c in [&bob, &chan] {
            assert_eq!(result(c, &id), (false, third.clone()));
        }
        let want = if last_is_in_time {
            third
        } else {
            forget(&phone, &[votes[2].id.clone()]);
            second
        };
        phone.close_poll(&id, now + 6 * HOUR).expect("close");
        rounds(&mut [&mut phone, &mut bob, &mut chan], now + 6 * HOUR + 1);
        for c in [&phone, &bob, &chan] {
            assert_eq!(result(c, &id), (true, want.clone()));
        }
        assert_eq!(shown(&chan, &id).my_vote_differs, !last_is_in_time);
        assert_calm(&mut [&mut phone, &mut bob, &mut chan], now + 8 * HOUR);
    }
}

/// Alice votes on two devices that haven't heard from each other.
#[test]
fn two_devices_of_one_person_vote_at_once() {
    for group in [true, false] {
        let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
        let chat = if group { uid } else { phone.root() };
        let alice = hex_of(&phone);
        let only = |n: usize| -> (bool, Vec<Vec<String>>) {
            (false, (0..3).map(|a| if a == n { vec![alice.clone()] } else { vec![] }).collect())
        };
        // The laptop's clock is behind, the same, and ahead.
        for (n, off) in [-5 * SEC, 0, 1].into_iter().enumerate() {
            let at = T1 + DAY + n as i64 * 10 * HOUR;
            let id = poll(&mut bob, &chat, at);
            rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], at + 1);
            let now = at + 2 * HOUR;
            phone.vote(&id, &[0], now).expect("vote");
            laptop.vote(&id, &[1], now + off).expect("vote");
            assert!(shown(&phone, &id).answers[0].mine && shown(&laptop, &id).answers[1].mine);

            let reader = if group { &mut chan } else { &mut bob };
            let mut both = ballots(&mut phone, reader, now + MINUTE);
            both.extend(ballots(&mut laptop, reader, now + MINUTE));
            assert_eq!(both.len(), 2);
            let laptop_wins = (now + off, &both[1].id) > (now, &both[0].id);
            let want = only(usize::from(laptop_wins));
            in_every_order(reader, &[&both[0], &both[1]], now + 2 * MINUTE, |c, order| {
                assert_eq!(result(c, &id), want, "{off} {order:?}");
            });
            rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + HOUR);
            for c in [&phone, &laptop, &bob] {
                assert_eq!(result(c, &id), want, "{off}");
            }
            // Voting again on either puts it right.
            phone.vote(&id, &[2], now + 3 * HOUR).expect("vote again");
            rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 3 * HOUR + 1);
            for c in [&phone, &laptop, &bob] {
                assert_eq!(result(c, &id), only(2));
            }
            if group {
                assert_eq!(result(&chan, &id), only(2));
            }
        }
        assert_calm(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], T1 + 5 * DAY);
    }
}

/// Clocks years off at the senders, and an hour and weeks off at the reader.
#[test]
fn wrong_clocks_end_the_same_in_every_order() {
    let (Trip { phone, bob, chan, uid }, mut laptop) = with_laptop();
    let (g, at, years) = (Some(&uid), T1 + 2 * DAY, 3650 * DAY);
    let note = |from: &Core, id: i64, body: String| raw(from, &phone, g, Kind::Edit, id, &body, at + id);
    let vote =
        |from: &Core, id: i64, pick: u32, when: i64| note(from, id, vote_json(&phone, 7, &[pick], when));
    let the_poll = raw(&phone, &phone, g, Kind::Message, 7, &poll_json(), at);
    let id = &the_poll.id;
    let ahead = [vote(&bob, 8, 0, at + years), vote(&bob, 9, 1, at + years + 1)];
    let behind = [vote(&chan, 10, 0, at - HOUR), vote(&chan, 11, 2, at - HOUR)];
    let mut open = vec![vec![], vec![hex_of(&bob)], vec![]];
    open[if behind[0].id > behind[1].id { 0 } else { 2 }].push(hex_of(&chan));

    let bobs = |n: u32| -> Counted { vec![(hex_of(&bob), vec![n])] };
    let closes =
        [note(&phone, 12, close_json(7, bobs(1), at)), note(&phone, 13, close_json(7, bobs(0), at - years))];
    let late = vote(&bob, 14, 2, at + 2 * years);
    let closed = vec![vec![hex_of(&bob)], vec![], vec![]];
    for now in [at - HOUR, at + HOUR, at + 20 * DAY] {
        let while_open = [&the_poll, &ahead[0], &ahead[1], &behind[0], &behind[1]];
        in_every_order(&mut laptop, &while_open, now, |c, order| {
            assert_eq!(result(c, id), (false, open.clone()), "{order:?}");
        });
        let with_closes = [&the_poll, &ahead[0], &closes[0], &closes[1], &late];
        in_every_order(&mut laptop, &with_closes, now, |c, order| {
            assert_eq!(result(c, id), (true, closed.clone()), "{order:?}");
        });
        forget(&laptop, &while_open.map(|e| e.id.clone()));
        forget(&laptop, &with_closes.map(|e| e.id.clone()));
    }
}

/// The vote, the removal of who sent it, and the close sealed with the key after it. When the close
/// comes first it waits for that key.
#[test]
fn a_vote_a_removal_and_the_close_in_every_order() {
    for order in permutations(3) {
        let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
        let now = T1 + DAY;
        let id = poll(&mut phone, &uid, now);
        rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
        let now = now + HOUR;
        chan.vote(&id, &[0], now).expect("vote");
        let vote = post(&mut chan, &laptop, now);
        carry(&mut chan, &mut phone, now);
        bob.update_group(&uid, None, Some(&[phone.root()]), now + 1).expect("remove");
        let removal = post(&mut bob, &laptop, now + 1);
        carry(&mut bob, &mut phone, now + 1);
        phone.close_poll(&id, now + 2).expect("close");
        let close = post(&mut phone, &laptop, now + 2);
        for i in &order {
            for e in [&vote, &removal, &close][*i] {
                // The vote is refused after the removal.
                laptop.receive(e, now + 3).ok();
            }
        }
        rounds(&mut [&mut phone, &mut laptop, &mut bob], now + HOUR);
        for c in [&phone, &laptop, &bob] {
            assert_eq!(result(c, &id), (true, vec![vec![hex_of(&chan)], vec![], vec![]]), "{order:?}");
            assert!(shown(c, &id).includes_left);
        }
        assert_calm(&mut [&mut phone, &mut laptop, &mut bob], now + 4 * HOUR);
    }
}

/// A close from the laptop, the notice that it was removed, and the close from the phone: the same one
/// again, or another one because the phone never had the first.
#[test]
fn the_closes_and_the_removal_of_a_device_in_every_order() {
    for another in [false, true] {
        let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
        let now = T1 + DAY;
        let id = poll(&mut phone, &uid, now);
        rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
        bob.vote(&id, &[1], now + HOUR).expect("vote");
        rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + HOUR + 1);
        laptop.close_poll(&id, now + 3 * HOUR).expect("close");
        let mut three = ballots(&mut laptop, &mut bob, now + 3 * HOUR);
        if !another {
            carry(&mut laptop, &mut phone, now + 3 * HOUR);
        }
        phone.remove_own_device(&key(&laptop), now + 4 * HOUR).expect("remove");
        if another {
            phone.vote(&id, &[2], now + 5 * HOUR).expect("vote");
            phone.close_poll(&id, now + 5 * HOUR + 1).expect("close");
        }
        let last: String = phone
            .store
            .db
            .query_row(
                "SELECT env_id FROM ballot_notes WHERE closes = 1 AND device = ?1",
                params![&key(&phone)[..]],
                |r| r.get(0),
            )
            .expect("one close from the phone");
        let (mine, rest): (Vec<Envelope>, Vec<Envelope>) = post(&mut phone, &bob, now + 5 * HOUR + 2)
            .into_iter()
            .partition(|e| e.id == last || e.kind == Kind::Revocation.as_str());
        three.extend(mine);
        assert_eq!(three.len(), 3);
        // The group's new key first: that it may come late is another test.
        for e in &rest {
            bob.receive(e, now + 6 * HOUR).ok();
        }
        let ids: Vec<String> = three.iter().map(|e| e.id.clone()).collect();
        let want = result(&phone, &id);
        assert!(want.0);
        assert_eq!(want.1[2].len(), usize::from(another));
        for order in permutations(3) {
            forget(&bob, &ids);
            bob.store
                .db
                .execute("DELETE FROM revocations WHERE root = ?1", params![&phone.root()[..]])
                .expect("as before the notice");
            for i in &order {
                // The laptop's close is refused after the notice.
                bob.receive(&three[*i], now + 6 * HOUR).ok();
            }
            assert_eq!(result(&bob, &id), want, "{another} {order:?}");
            assert!(!bob.ballot_tasks(now + 6 * HOUR).expect("tasks").1);
        }
    }
}

/// After a vote: another tap, the close, and the timer that sends what was held back.
#[test]
fn a_tap_the_close_and_the_timer_in_every_order() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    for (n, order) in permutations(3).into_iter().enumerate() {
        let at = T1 + n as i64 * 10 * HOUR;
        let id = poll(&mut phone, &uid, at);
        rounds(&mut [&mut phone, &mut bob, &mut chan], at + 1);
        let now = at + 2 * HOUR;
        bob.vote(&id, &[0], now).expect("vote");
        carry(&mut bob, &mut phone, now);
        phone.close_poll(&id, now).expect("close");
        let close = ballots(&mut phone, &mut bob, now);
        let mut tapped = false;
        // A tap within 3 seconds is held back, and the timer may run before or after that.
        for (i, t) in order.iter().zip([now + SEC, now + 2 * SEC, now + 4 * SEC]) {
            match *i {
                0 => {
                    let open = !shown(&bob, &id).closed;
                    tapped = bob.vote(&id, &[1], t).is_ok();
                    assert_eq!(tapped, open, "{order:?}");
                }
                1 => assert!(matches!(bob.receive(&close[0], t), Ok(Event::MessageUpdated { .. }))),
                _ => {
                    bob.ballot_tasks(t).expect("tasks");
                }
            }
        }
        let p = shown(&bob, &id);
        assert_eq!((p.closed, p.my_vote_differs, p.my_vote_missing), (true, tapped, false), "{order:?}");
        assert!(!bob.ballot_tasks(now + MINUTE).expect("tasks").1, "{order:?}");
        rounds(&mut [&mut phone, &mut bob, &mut chan], now + HOUR);
        for c in [&phone, &bob, &chan] {
            assert_eq!(result(c, &id), (true, vec![vec![hex_of(&bob)], vec![], vec![]]), "{order:?}");
        }
    }
    assert_calm(&mut [&mut phone, &mut bob, &mut chan], T1 + 5 * DAY);
}

/// 200 people with ten picks each, sealed as the app does it, with both signatures.
#[test]
fn the_largest_close_fits_into_an_envelope() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    let answers: Vec<String> = (0..10).map(|n| format!("answer {n}")).collect();
    let picks: Vec<u32> = (0..10).collect();
    let mut make = |people: usize, at: i64| -> String {
        let id = phone.create_poll(&uid, "Which?", &answers, true, None, at).expect("poll").env_id;
        carry(&mut phone, &mut bob, at + 1);
        let rid = phone.message_by_env(&id).expect("read").expect("there").random_id;
        for n in 0..people {
            let voter = hex::decode(format!("{n:064x}")).expect("hex");
            let env_id = format!("{rid:032x}{n:032x}");
            put_vote(&phone, &env_id, &uid, &phone.root(), &voter, &vote_json(&phone, rid, &picks, at));
        }
        id
    };
    let (id, too_many) = (make(MAX_COUNTED, T1), make(MAX_COUNTED + 1, T1 + MINUTE));
    phone.close_poll(&id, T1 + HOUR).expect("close");
    let close = ballots(&mut phone, &mut bob, T1 + HOUR);
    assert_eq!(close.len(), 1);
    let size = close[0].to_json().len();
    assert!(size > 36_000 && size <= MAX_ENVELOPE, "{size} bytes");
    let (_, epoch) = close[0].group_of().expect("group").expect("one");
    let k = phone.group_key(&uid, epoch).expect("key").expect("held");
    assert!(close[0].open_group(&k, T1 + HOUR, &[]).expect("open").sender_pq_sig.is_some());
    bob.receive(&close[0], T1 + HOUR + 1).expect("close");
    let p = shown(&bob, &id);
    assert!(p.closed && p.people == 200 && p.answers.iter().all(|a| a.voters.len() == 200));

    // One more person, and it can't be closed.
    assert!(phone.close_poll(&too_many, T1 + HOUR).is_err());
    assert!(!shown(&phone, &too_many).closed);

    // With everything beside it as long as it can be.
    let counted: Counted = (0..MAX_COUNTED).map(|n| (format!("{n:064x}"), picks.clone())).collect();
    let mut body = Body::parse(&close_json(i64::MIN, counted, MAX_AT_MS));
    body.sender_name = Some("x".repeat(64));
    let largest = raw(&phone, &bob, Some(&uid), Kind::Edit, i64::MAX, &body.to_json(), T1 + HOUR);
    assert!(largest.to_json().len() <= MAX_ENVELOPE);
}

/// Tables, indexes and triggers of a database.
fn schema(db: &Connection) -> Vec<(String, String)> {
    let mut st = db
        .prepare(
            "SELECT name, coalesce(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .expect("sql");
    let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).expect("rows");
    rows.collect::<Result<_, _>>().expect("schema")
}

fn count(c: &Core, table: &str) -> i64 {
    c.store.db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).expect("count")
}

/// Enough other envelopes for several steps of reading, on both sides of the real ones.
fn put_others(c: &Core) {
    for n in 0..700 {
        c.store
            .db
            .execute(
                "INSERT INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, zeroblob(32), ?2, '')",
                params![format!("{:02x}{n:062x}", n % 256), T0],
            )
            .expect("envelope");
    }
}

/// A database file as version 32 leaves it, opened by this one, which is closed again in the middle of
/// reading the stored notes.
#[test]
fn migration_33_reads_stored_notes_also_after_a_restart_in_the_middle() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("laptop.db").to_string_lossy().into_owned();
    let open = || Store::open(&path, &[7; 32]).expect("store");
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let bob_root = bob.root();
    let polls: Vec<String> =
        (0..8_i64).map(|n| poll(&mut phone, if n % 2 == 0 { &uid } else { &bob_root }, T1 + n)).collect();
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + MINUTE);
    for (n, id) in polls.iter().enumerate() {
        bob.vote(id, &[(n % 3) as u32], T1 + HOUR).expect("vote");
    }
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + HOUR + 1);
    for id in &polls[4..] {
        phone.close_poll(id, T1 + 3 * HOUR).expect("close");
    }
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 3 * HOUR + 1);
    let mut laptop = link_in(open(), &mut phone, T1 + 5 * HOUR);
    introduce(&mut laptop, &mut phone, T1 + 5 * HOUR + 1);
    sync_all(&mut laptop, &mut phone, T1 + 6 * HOUR);
    sync(&mut laptop, &mut phone, T1 + 6 * HOUR + 1);
    rounds(&mut [&mut phone, &mut bob, &mut chan, &mut laptop], T1 + 7 * HOUR);
    for id in &polls {
        assert_eq!(result(&laptop, id), result(&phone, id));
    }
    let notes = count(&laptop, "ballot_notes");
    assert_eq!(notes, 12, "eight votes and four closes");

    put_others(&laptop);
    // Back to version 32: what migration 33 made goes, and polls are what that version kept of them.
    laptop
        .store
        .db
        .execute_batch(
            "DROP TABLE ballot_notes; DROP TABLE ballot_mine; DROP TABLE ballot_again;
             DROP TABLE ballot_new; DROP TABLE ballot_reading; UPDATE schema SET version = 32;
             UPDATE messages SET body = json_remove(body, '$.ballot');",
        )
        .expect("back");
    let before = Connection::open_in_memory().expect("db");
    before.execute_batch("CREATE TABLE IF NOT EXISTS schema (version INTEGER NOT NULL)").expect("schema");
    for m in &crate::store::MIGRATIONS[..32] {
        before.execute_batch(m).expect("migration");
    }
    assert_eq!(schema(&laptop.store.db), schema(&before), "exactly the tables of version 32");
    drop(laptop);

    let mut laptop = Core::load(open()).expect("load");
    assert_eq!((count(&laptop, "ballot_reading"), count(&laptop, "ballot_notes")), (1, 0));
    assert!(polls.iter().all(|id| laptop.poll_of(id).expect("read").is_none()));
    let now = T1 + DAY;
    laptop.ballot_tasks(now).expect("one step");
    let place = |c: &Core| -> String {
        c.store.db.query_row("SELECT after_id FROM ballot_reading", [], |r| r.get(0)).expect("not done")
    };
    let after = place(&laptop);
    assert!(!after.is_empty());
    drop(laptop);

    let mut laptop = Core::load(open()).expect("load again");
    assert_eq!(place(&laptop), after, "it goes on where it was");
    // A new vote comes in between: it isn't counted twice.
    bob.vote(&polls[0], &[2], now).expect("vote");
    carry(&mut bob, &mut phone, now + 1);
    carry(&mut bob, &mut laptop, now + 1);
    read_all(&mut laptop, now + MINUTE);
    assert_eq!((count(&laptop, "ballot_reading"), count(&laptop, "ballot_notes")), (0, notes + 1));
    for id in &polls {
        assert_eq!(result(&laptop, id), result(&phone, id));
    }
    drop(laptop);
    // Once done, it isn't read again.
    let laptop = Core::load(open()).expect("load once more");
    assert_eq!((count(&laptop, "ballot_reading"), count(&laptop, "ballot_notes")), (0, notes + 1));
    // A new account has nothing to read.
    assert_eq!(count(&new("Dara", T1), "ballot_reading"), 0);
}

/// Two quick taps, and the app is closed before the second goes out. Meanwhile the person votes on
/// another device, after both taps or between them. The last tap of all counts, on every device.
#[test]
fn a_held_back_vote_gives_way_to_a_later_one_from_another_device() {
    for later in [true, false] {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("laptop.db").to_string_lossy().into_owned();
        let open = || Store::open(&path, &[7; 32]).expect("store");
        let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop_in(open());
        let now = T1 + DAY;
        let id = poll(&mut bob, &uid, now);
        rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
        let now = now + HOUR;
        laptop.vote(&id, &[0], now).expect("vote");
        carry(&mut laptop, &mut phone, now);
        let tap = now + 2 * SEC;
        laptop.vote(&id, &[1], tap).expect("held back");
        drop(laptop);

        phone.vote(&id, &[2], if later { now + 10 * SEC } else { now + SEC }).expect("vote");
        let mut laptop = Core::load(open()).expect("load");
        assert!(shown(&laptop, &id).answers[1].mine, "nothing newer is here yet");
        let vote = ballots(&mut phone, &mut laptop, now + HOUR);
        assert_eq!(vote.len(), 1);
        laptop.receive(&vote[0], now + HOUR).expect("vote");
        let last = if later { 2 } else { 1 };
        assert!(shown(&laptop, &id).answers[last].mine, "shown before anything goes out");
        assert_eq!(laptop.ballot_tasks(now + HOUR).expect("tasks").1, !later);
        assert!(!laptop.ballot_tasks(now + 2 * HOUR).expect("tasks").1);
        if !later {
            let at: i64 = laptop
                .store
                .db
                .query_row("SELECT max(at_ms) FROM ballot_notes", [], |r| r.get(0))
                .expect("time");
            assert_eq!(at, tap, "the time of the tap, not of the sending");
        }
        rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 3 * HOUR);
        for c in [&phone, &laptop, &bob, &chan] {
            let got = result(c, &id).1;
            assert_eq!((got[last].len(), got.concat().len()), (1, 1), "{later}");
        }
        assert_calm(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 5 * HOUR);
    }
}

/// No envelope id is greater than that of the last vote, which has the greatest time.
#[test]
fn a_held_back_vote_at_the_greatest_time_stops_and_the_poll_can_be_closed() {
    let Trip { mut phone, uid, .. } = trip();
    for close in [false, true] {
        let now = if close { T1 + DAY } else { T1 };
        let id = poll(&mut phone, &uid, now);
        let rid = phone.message_by_env(&id).expect("read").expect("there").random_id;
        phone.vote(&id, &[1], now + HOUR).expect("vote");
        let greatest = format!("{}{}", "f".repeat(63), if close { "e" } else { "f" });
        let (me, body) = (phone.root(), vote_json(&phone, rid, &[0], MAX_AT_MS));
        put_vote(&phone, &greatest, &uid, &me, &me, &body);
        phone.vote(&id, &[2], now + HOUR + SEC).expect("held back");
        assert!(shown(&phone, &id).answers[2].mine);
        if !close {
            let (_, sent) = phone.ballot_tasks(now + HOUR + MINUTE).expect("tasks");
            assert!(!sent);
            let stopped = "SELECT count(*) FROM ballot_mine WHERE late = 1 AND picks IS NOT NULL";
            let n: i64 = phone.store.db.query_row(stopped, [], |r| r.get(0)).expect("n");
            assert_eq!(n, 1, "not tried again");
            assert!(shown(&phone, &id).answers[0].mine, "the one that counts");
        }
        phone.close_poll(&id, now + 2 * HOUR).expect("close");
        assert_eq!(result(&phone, &id), (true, vec![vec![hex_of(&phone)], vec![], vec![]]));
        assert!(shown(&phone, &id).my_vote_differs);
    }
}

/// Of thousands of votes of one person, the newest that fits the poll counts.
#[test]
fn a_vote_that_does_not_fit_gives_way_to_the_newest_that_does() {
    let Trip { mut phone, bob, uid, .. } = trip();
    let id = poll(&mut phone, &uid, T1);
    let rid = phone.message_by_env(&id).expect("read").expect("there").random_id;
    let votes = [(1, vec![0]), (2, vec![1]), (2, vec![2]), (3, vec![7]), (4, vec![0, 1])];
    for (n, (at, picks)) in votes.iter().enumerate() {
        let body = vote_json(&phone, rid, picks, T1 + at);
        put_vote(&phone, &format!("{n:064x}"), &uid, &phone.root(), &bob.root(), &body);
    }
    // Of the two at one time the greater envelope id.
    assert_eq!(result(&phone, &id), (false, vec![vec![], vec![], vec![hex_of(&bob)]]));
}

/// After the update the poll can be back while some of its votes aren't.
#[test]
fn a_poll_is_not_closed_while_stored_votes_are_being_read() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    bob.vote(&id, &[1], T1 + HOUR).expect("vote");
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + HOUR + 1);
    phone
        .store
        .db
        .execute_batch("DELETE FROM ballot_notes; INSERT INTO ballot_reading (after_id) VALUES ('');")
        .expect("the vote isn't read yet");
    let now = T1 + 3 * HOUR;
    assert!(matches!(phone.close_poll(&id, now), Err(Error::StillReading)));
    assert_eq!((count(&phone, "ballot_notes"), shown(&phone, &id).closed), (0, false));
    // Voting needn't wait.
    phone.vote(&id, &[0], now).expect("vote");
    read_all(&mut phone, now + 1);
    phone.close_poll(&id, now + 2).expect("close");
    rounds(&mut [&mut phone, &mut bob, &mut chan], now + 3);
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &id), (true, vec![vec![hex_of(&phone)], vec![hex_of(&bob)], vec![]]));
    }
}

/// Many envelopes from before the update wait to be read. A poll made since closes at once. An older one
/// waits as long as a vote in it may be among them, and then closes with all votes.
#[test]
fn only_a_poll_whose_votes_may_be_unread_waits_to_be_closed() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let old = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    bob.vote(&old, &[1], T1 + HOUR).expect("vote");
    chan.vote(&old, &[2], T1 + HOUR).expect("vote");
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + HOUR + 1);
    put_others(&phone);
    phone
        .store
        .db
        .execute_batch("DELETE FROM ballot_notes; INSERT INTO ballot_reading (after_id) VALUES ('');")
        .expect("no vote is read yet");

    let now = T1 + DAY;
    let bob_root = bob.root();
    for (n, chat) in [uid, bob_root].iter().enumerate() {
        let at = now + n as i64 * MINUTE;
        let new = poll(&mut phone, chat, at);
        carry(&mut phone, &mut bob, at + 1);
        bob.vote(&new, &[0], at + 2).expect("vote");
        carry(&mut bob, &mut phone, at + 3);
        phone.close_poll(&new, at + 4).expect("at once");
        assert_eq!(result(&phone, &new), (true, vec![vec![hex_of(&bob)], vec![], vec![]]));
        assert_eq!(count(&phone, "ballot_new"), n as i64 + 1);
    }

    let now = now + HOUR;
    assert!(matches!(phone.close_poll(&old, now), Err(Error::StillReading)));
    let mut steps = 0;
    loop {
        phone.ballot_tasks(now + steps * 3 * SEC).expect("tasks");
        steps += 1;
        match phone.close_poll(&old, now + steps * 3 * SEC) {
            Ok(()) => break,
            Err(e) => assert!(matches!(e, Error::StillReading), "{e}"),
        }
        assert!(!shown(&phone, &old).closed);
        assert_eq!(count(&phone, "ballot_reading"), 1, "it waits only while there is something to read");
    }
    let all = (true, vec![vec![], vec![hex_of(&bob)], vec![hex_of(&chan)]]);
    assert_eq!(result(&phone, &old), all);
    read_all(&mut phone, now + HOUR);
    assert_eq!((count(&phone, "ballot_reading"), count(&phone, "ballot_new")), (0, 0));
    rounds(&mut [&mut phone, &mut bob, &mut chan], now + 2 * HOUR);
    for c in [&phone, &bob, &chan] {
        assert_eq!(result(c, &old), all);
    }
    let later = poll(&mut phone, &uid, now + 5 * HOUR);
    assert_eq!(count(&phone, "ballot_new"), 0, "nothing to note once all is read");
    phone.close_poll(&later, now + 5 * HOUR + 1).expect("close");
}

/// The chat's own envelopes are read, and only those of other chats wait.
#[test]
fn unread_envelopes_of_other_chats_do_not_hold_up_a_close() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    phone
        .store
        .db
        .execute(
            "INSERT INTO ballot_reading (after_id) SELECT max(env_id) FROM envelopes WHERE conv = ?1",
            params![&uid[..]],
        )
        .expect("read up to there");
    phone
        .store
        .db
        .execute(
            "INSERT INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, zeroblob(32), ?2, ?3)",
            params!["f".repeat(64), T0, r#"{"kind":"edit"}"#],
        )
        .expect("another chat");
    phone.close_poll(&id, T1 + DAY).expect("close");
    assert_eq!(count(&phone, "ballot_reading"), 1);
}

/// A poll made on another own device, which was updated first: votes in it can have come here before.
#[test]
fn a_new_poll_from_another_own_device_waits_for_the_stored_votes() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
    let now = T1 + DAY;
    let id = poll(&mut laptop, &uid, now);
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
    bob.vote(&id, &[1], now + HOUR).expect("vote");
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + HOUR + 1);
    as_before_polls(&phone);
    // The poll itself is read, the vote isn't.
    let body = laptop
        .store
        .db
        .query_row("SELECT body FROM messages WHERE env_id = ?1", params![id], |r| r.get::<_, String>(0));
    phone
        .store
        .db
        .execute("UPDATE messages SET body = ?2 WHERE env_id = ?1", params![id, body.expect("body")])
        .expect("poll");
    let now = now + 3 * HOUR;
    assert!(matches!(phone.close_poll(&id, now), Err(Error::StillReading)));
    read_all(&mut phone, now + 1);
    phone.close_poll(&id, now + 2).expect("close");
    assert_eq!(result(&phone, &id), (true, vec![vec![], vec![hex_of(&bob)], vec![]]));
}

/// Two stored envelopes that can't be taken are skipped, and the ones after them are read.
#[test]
fn a_bad_row_does_not_stop_the_reading() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let id = poll(&mut phone, &uid, T1);
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    for (c, pick) in [(&mut phone, 0), (&mut bob, 1), (&mut chan, 2)] {
        c.vote(&id, &[pick], T1 + HOUR).expect("vote");
    }
    rounds(&mut [&mut phone, &mut bob, &mut chan], T1 + HOUR + 1);
    let votes: Vec<(String, Vec<u8>)> = {
        let mut st =
            phone.store.db.prepare("SELECT env_id, sender FROM ballot_notes ORDER BY env_id").expect("sql");
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).expect("rows");
        rows.collect::<Result<_, _>>().expect("votes")
    };
    assert_eq!(votes.len(), 3);
    as_before_polls(&phone);
    // The first can't be stored, and the second isn't text.
    phone
        .store
        .db
        .execute_batch(&format!(
            "CREATE TRIGGER bad BEFORE INSERT ON ballot_notes WHEN NEW.env_id = '{}'
             BEGIN SELECT RAISE(ABORT, 'bad row'); END;
             UPDATE envelopes SET json = x'ff' WHERE env_id = '{}';",
            votes[0].0, votes[1].0
        ))
        .expect("bad rows");
    read_all(&mut phone, T1 + DAY);
    assert_eq!(result(&phone, &id).1.concat(), vec![hex::encode(&votes[2].1)]);
}

/// The reading can't go on, and a vote held back and a close to send again go all the same.
#[test]
fn an_error_while_reading_does_not_stop_the_sending() {
    let Trip { mut phone, uid, .. } = trip();
    let id = poll(&mut phone, &uid, T1);
    phone.vote(&id, &[0], T1 + HOUR).expect("vote");
    phone.vote(&id, &[1], T1 + HOUR + 1).expect("held back");
    phone.store.db.execute("INSERT INTO ballot_reading (after_id) VALUES (x'ff')", []).expect("not text");
    assert!(phone.ballot_tasks(T1 + HOUR + MINUTE).expect("tasks").1);
    assert_eq!(result(&phone, &id).1[1], vec![hex_of(&phone)]);
    assert!(!phone.ballot_tasks(T1 + 2 * HOUR).expect("tasks").1);
}

#[test]
fn a_device_is_removed_also_when_its_closes_can_not_be_noted() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut laptop) = with_laptop();
    let now = T1 + DAY;
    let id = poll(&mut phone, &uid, now);
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
    laptop.close_poll(&id, now + HOUR).expect("close");
    rounds(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + HOUR + 1);
    phone.store.db.execute_batch("DROP TABLE ballot_again").expect("drop");
    phone.remove_own_device(&key(&laptop), now + 3 * HOUR).expect("removed all the same");
    assert!(phone.note_closes_again().is_err(), "there was one to note");
    let gone = phone.revocations(&phone.root()).expect("read");
    assert!(gone.iter().any(|r| r.revoked_device_sign_pub == key(&laptop)));
}

/// Wherever an app shows a message in short, a poll is its question.
#[test]
fn lists_quotes_and_search_show_only_the_question() {
    const ASK: &str = "Where do we eat?";
    let Trip { mut phone, mut bob, uid, .. } = trip();
    let bob_root = bob.root();
    for chat in [uid, bob_root] {
        let id = poll(&mut phone, &chat, T1);
        carry(&mut phone, &mut bob, T1 + 1);
        let there = if chat == uid { uid } else { phone.root() };
        assert_eq!(phone.message_by_env(&id).expect("read").expect("there").text, ASK);
        let last = bob.messages(&there, 1).expect("messages").pop().expect("the newest");
        assert_eq!(last.text, ASK);
        assert_eq!(bob.message(last.id).expect("read").expect("there").text, ASK, "a notification");
        bob.send_text(&there, "Here", Some(last.id), T1 + 2).expect("answer");
        let page = bob.messages_at(&there, None, 1, 0).expect("page").expect("there");
        assert_eq!(page.quoted.iter().map(|m| m.text.as_str()).collect::<Vec<_>>(), [ASK]);
    }
    let hits = bob.search("noodles", 10).expect("search");
    assert_eq!(hits.iter().map(|h| h.message.text.as_str()).collect::<Vec<_>>(), [ASK, ASK]);
    let again = poll(&mut phone, &uid, T1 + MINUTE);
    let groups = phone.groups().expect("groups");
    let last = groups[0].last.as_ref().expect("the poll");
    assert_eq!((last.env_id.as_str(), last.text.as_str()), (again.as_str(), ASK));
}

#[test]
fn any_valid_poll_can_be_forwarded() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    let answers = ["Pizza", "pizza", "Cafe\u{301}"].map(String::from);
    let ballot = Ballot::new("Which?", &answers, true).expect("valid");
    let body = Body::poll(ballot, None).to_json();
    let theirs = raw(&bob, &phone, Some(&uid), Kind::Message, 7, &body, T1);
    phone.receive(&theirs, T1 + 1).expect("poll");
    phone.vote(&theirs.id, &[1], T1 + 2).expect("vote");
    let new = phone.forward_poll(&theirs.id, &bob.root(), T1 + 3).expect("forward");
    carry(&mut phone, &mut bob, T1 + 4);
    let p = shown(&bob, &new.env_id);
    assert_eq!(p.answers.iter().map(|a| a.text.clone()).collect::<Vec<_>>(), answers);
    assert!(p.several && p.people == 0 && p.can_vote && !p.can_close);
}

/// The same for a poll, a vote and a close, in a chat and a group: the words are always shown.
#[test]
fn a_message_with_an_unreadable_poll_shows_its_text() {
    let deep = format!("{}{}", "[".repeat(5_000), "]".repeat(5_000));
    for group in [true, false] {
        let Trip { mut phone, bob, uid, .. } = trip();
        let g = group.then_some(&uid);
        let mut n = 0;
        for bad in ["1e999", r#""\ud83c""#, deep.as_str()] {
            for field in ["ballot", "ballot_choice", "ballot_result"] {
                n += 1;
                let body =
                    format!(r#"{{"text":"hello {n}","p2p_only":true,"{field}":{{"format":1,"x":{bad}}}}}"#);
                let e = raw(&bob, &phone, g, Kind::Message, 100 + n, &body, T1 + n);
                let got = phone.receive(&e, T1 + MINUTE).expect("receive");
                assert!(matches!(got, Event::MessageAdded { .. }), "{field} {n}");
                let m = phone.message_by_env(&e.id).expect("read").expect("there");
                assert_eq!((m.text, m.poll), (format!("hello {n}"), None));
            }
        }
    }
}
