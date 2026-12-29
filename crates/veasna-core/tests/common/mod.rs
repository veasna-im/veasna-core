//! What the hand-carried tests share: accounts in memory, delivery rounds and history syncs with
//! clocks the test sets. For the tests over a network: a wait until everything is sent.
#![allow(dead_code)] // Each test file uses its own part of it.

use std::time::Duration;
use veasna_core::net::Node;
use veasna_core::{Core, Event, Store};
use veasna_proto::envelope::Envelope;

pub const T0: i64 = 1_767_225_600_000;
pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 60 * MINUTE;

pub fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

pub fn new(name: &str, at: i64) -> Core {
    Core::create(store(), name, at).expect("account")
}

pub fn linked(to: &Core, at: i64) -> Core {
    Core::restore(store(), &to.phrase(), to.name(), at).expect("linked")
}

/// Takes what `from` queued for `to`'s device, and what waits in the own relay mailbox.
pub fn post(from: &mut Core, to: &Core, now: i64) -> Vec<Envelope> {
    let mut mail = Vec::new();
    for o in from.due(now).expect("due") {
        if o.device_sign_pub == to.cert().device_sign_pub {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
            mail.extend(o.envelopes);
        }
    }
    if from.root() == to.root() {
        mail.extend(from.own_mail_due().expect("own mail"));
    }
    mail
}

/// Live delivery. Says how many envelopes were new to `to`.
pub fn carry(from: &mut Core, to: &mut Core, now: i64) -> usize {
    let mail = post(from, to, now);
    mail.iter().filter(|e| !matches!(to.receive(e, now), Ok(Event::Duplicate))).count()
}

pub fn two<'a>(all: &'a mut [&mut Core], i: usize, j: usize) -> (&'a mut Core, &'a mut Core) {
    if i < j {
        let (a, b) = all.split_at_mut(j);
        (&mut *a[i], &mut *b[0])
    } else {
        let (a, b) = all.split_at_mut(i);
        (&mut *b[0], &mut *a[j])
    }
}

/// Delivery rounds, as the engine runs them, until nothing new moves.
pub fn settle(all: &mut [&mut Core], start: i64) {
    for r in 0..20 {
        let now = start + r * 30_000;
        for d in all.iter_mut() {
            d.renew_cert(now).expect("renew");
            d.announce_self(now).expect("announce");
            d.sync_contacts(now).expect("contacts");
            d.announce_pq(now).expect("keys");
            d.announce_pq_sig(now).expect("attestations");
        }
        let mut moved = 0;
        for i in 0..all.len() {
            let own: Vec<String> = all[i].own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
            for j in (0..all.len()).filter(|j| *j != i) {
                let (from, to) = two(all, i, j);
                moved += carry(from, to, now);
            }
            all[i].own_mailed(&own, now).expect("mailed");
        }
        if moved == 0 {
            return;
        }
    }
    panic!("still sending after 20 rounds");
}

pub fn meet(a: &mut Core, b: &mut Core, at: i64) {
    let link = b.card_link("https://relay.example.org/", &[], at).expect("link");
    a.add_contact(&link, "hi", at).expect("add");
    carry(a, b, at + 1);
    b.accept_contact(&a.root(), at + 2).expect("accept");
    carry(b, a, at + 3);
}

/// Another device of the account: the two find each other and it gets the contacts.
pub fn introduce(new: &mut Core, old: &mut Core, at: i64) {
    new.announce_self(at).expect("announce");
    carry(new, old, at + 1);
    old.sync_contacts(at + 2).expect("contacts");
    carry(old, new, at + 3);
}

/// One history sync, as the two sides of a connection run it (§7.2). Says how many envelopes
/// travelled or were asked for.
pub fn sync(dialer: &mut Core, server: &mut Core, now: i64) -> usize {
    let offer = dialer.sync_offer_to(&server.cert().device_sign_pub, 0).expect("offer");
    let (give, want) = server.sync_answer(&offer, 0, dialer.cert()).expect("answer");
    dialer.take_history(&give, server.cert(), now);
    let back = dialer.sync_give(&want, server.cert()).expect("give");
    server.take_history(&back, dialer.cert(), now);
    give.len() + want.len()
}

/// After the first sync nothing travels or is asked for again, whoever dials.
pub fn assert_quiet(a: &mut Core, b: &mut Core, now: i64) {
    for r in 0..5 {
        assert_eq!(sync(a, b, now + r * 20 * MINUTE), 0, "round {r}");
        assert_eq!(sync(b, a, now + r * 20 * MINUTE + 10 * MINUTE), 0, "round {r}, the other way");
    }
}

pub fn texts(of: &Core, with: &Core) -> Vec<String> {
    of.messages(&with.root(), 50).expect("messages").into_iter().map(|m| m.text).collect()
}

pub fn has(of: &Core, with: &Core, text: &str) -> bool {
    texts(of, with).iter().any(|t| t == text)
}

/// Waits until `node` has nothing to send, also not in the next `ahead_ms`. A message's delivered tick
/// doesn't say that: the profile and certificate go to a new contact in pushes of their own.
pub async fn nothing_due(node: &Node, ahead_ms: i64) {
    let limit = Duration::from_secs(10);
    let start = std::time::Instant::now();
    loop {
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis();
        let now = i64::try_from(now).expect("clock");
        let due = node.core().due(now + ahead_ms).expect("due");
        if due.is_empty() {
            return;
        }
        if start.elapsed() > limit {
            let kinds: Vec<&str> = due.iter().flat_map(|o| &o.envelopes).map(|e| e.kind.as_str()).collect();
            panic!("still to send after {limit:?}: {kinds:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
