//! Renewing device certificates (PROTOCOL §2.2.1): with envelopes carried by hand and clocks the
//! test sets, and once over real connections between nodes on this computer.

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Event, Store};
use veasna_proto::envelope::{Envelope, Kind};
use veasna_proto::identity::{DAY_MS, DeviceCert, PublicKey, mailbox_tag};

const T0: i64 = 1_767_225_600_000;
const ROUND: i64 = 30_000;
const MINUTE: i64 = 60_000;

fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

/// A device with a clock that may be wrong: `ahead` ms from the true time.
struct Dev {
    core: Core,
    ahead: i64,
}

fn dev(core: Core) -> Dev {
    Dev { core, ahead: 0 }
}

/// What `from` queued for `to`, and the own relay mailbox between devices of one account. Says
/// how many envelopes were new to `to`.
fn carry(from: &mut Dev, to: &mut Dev, now: i64) -> usize {
    let mut mail: Vec<Envelope> = Vec::new();
    for o in from.core.due(now + from.ahead).expect("due") {
        if o.device_sign_pub == to.core.cert().device_sign_pub {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            from.core.delivered(&o.device_sign_pub, &ids).expect("delivered");
            mail.extend(o.envelopes);
        }
    }
    if from.core.root() == to.core.root() {
        mail.extend(from.core.own_mail_due().expect("own mail"));
    }
    mail.iter().filter(|e| !matches!(to.core.receive(e, now + to.ahead), Ok(Event::Duplicate))).count()
}

fn two<'a>(all: &'a mut [&mut Dev], i: usize, j: usize) -> (&'a mut Dev, &'a mut Dev) {
    if i < j {
        let (a, b) = all.split_at_mut(j);
        (&mut *a[i], &mut *b[0])
    } else {
        let (a, b) = all.split_at_mut(i);
        (&mut *b[0], &mut *a[j])
    }
}

/// One delivery round on every device, as the engine runs it, then the mail. Says how many
/// envelopes were new to someone.
fn round(all: &mut [&mut Dev], now: i64) -> usize {
    for d in all.iter_mut() {
        let t = now + d.ahead;
        d.core.renew_cert(t).expect("renew");
        d.core.announce_self(t).expect("announce");
        d.core.sync_contacts(t).expect("contacts");
        d.core.announce_pq(t).expect("keys");
        d.core.announce_pq_sig(t).expect("attestations");
        d.core.run_group_tasks(t).expect("groups");
        d.core.expire_outbox(t).expect("expire");
    }
    let mut moved = 0;
    for i in 0..all.len() {
        let own: Vec<String> =
            all[i].core.own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
        for j in (0..all.len()).filter(|j| *j != i) {
            let (from, to) = two(all, i, j);
            moved += carry(from, to, now);
        }
        let t = now + all[i].ahead;
        all[i].core.own_mailed(&own, t).expect("mailed");
    }
    moved
}

/// Rounds until nothing new moves; fails when that takes 20. Returns the envelopes that moved.
fn settle(all: &mut [&mut Dev], start: i64) -> usize {
    let mut total = 0;
    for r in 0..20 {
        let moved = round(all, start + r * ROUND);
        total += moved;
        if moved == 0 {
            return total;
        }
    }
    panic!("still sending after 20 rounds");
}

/// The envelopes that are new to someone in 16 hours. Two own devices tell each other what they
/// can do every 6 hours (§4.8.10), so with a linked device that isn't zero.
fn traffic(all: &mut [&mut Dev], start: i64) -> usize {
    (0..96).map(|r| round(all, start + r * 10 * MINUTE)).sum()
}

/// Bob and Alice, approved contacts, met at `at`.
fn meet(a: &mut Dev, b: &mut Dev, at: i64) {
    let link = b.core.card_link("https://relay.example.org/", &[], at + b.ahead).expect("link");
    a.core.add_contact(&link, "hi", at + a.ahead).expect("add");
    carry(a, b, at + 1);
    b.core.accept_contact(&a.core.root(), at + 2 + b.ahead).expect("accept");
    carry(b, a, at + 3);
}

fn new(name: &str, at: i64) -> Dev {
    dev(Core::create(store(), name, at).expect("account"))
}

fn linked(to: &Dev, at: i64) -> Dev {
    dev(Core::restore(store(), &to.core.phrase(), "Alice", at).expect("linked"))
}

/// The certificate `who` holds as valid for the device of `of`.
fn seen_by(who: &Dev, of: &Dev, now: i64) -> Option<DeviceCert> {
    who.core.known_device(&of.core.cert().device_sign_pub, now + who.ahead).expect("known")
}

fn text_reaches(from: &mut Dev, to: &mut Dev, text: &str, now: i64) {
    let (me, them) = (from.core.root(), to.core.root());
    from.core.send_text(&them, text, None, now + from.ahead).expect("send");
    carry(from, to, now + 1);
    let got = to.core.messages(&me, 50).expect("messages");
    assert!(got.iter().any(|m| m.text == text), "{text:?} arrived");
}

#[test]
fn a_device_renews_90_days_before_the_end_once_and_keeps_it() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("a.db").to_string_lossy().to_string();
    let open = || Store::open(&file, &[7; 32]).expect("store");
    let mut c = Core::create(open(), "Alice", T0).expect("account");
    let old = c.cert().clone();
    assert!(!c.renew_cert(T0).expect("renew"));
    assert!(!c.renew_cert(T0 + 275 * DAY_MS - 1).expect("renew"));
    let at = T0 + 275 * DAY_MS;
    assert!(c.renew_cert(at).expect("renew"));
    let new = c.cert().clone();
    assert_eq!((new.device_sign_pub, new.device_enc_pub), (old.device_sign_pub, old.device_enc_pub));
    assert_eq!((new.seq, new.issued_at_ms, new.expires_at_ms), (2, at, at + 365 * DAY_MS));
    assert!(new.replaces(&old));
    for d in 0..275 {
        assert!(!c.renew_cert(at + d * DAY_MS).expect("renew"), "day {d}");
    }
    // One certificate for this device, also after a restart.
    c.close().expect("close");
    let mut c = Core::load(open()).expect("load");
    assert_eq!(c.cert(), &new);
    assert_eq!(c.devices_of(&c.root(), at).expect("devices"), vec![new]);
    assert!(!c.renew_cert(at + DAY_MS).expect("renew"));
}

#[test]
fn everyone_takes_the_new_certificate_and_then_it_is_quiet() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    let mut laptop = linked(&phone, T0 + 100 * DAY_MS);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 100 * DAY_MS + MINUTE);
    let before = traffic(&mut [&mut phone, &mut laptop, &mut bob], T0 + 100 * DAY_MS + 31 * MINUTE);

    // Only the phone is due.
    bob.core.renew_cert(T0 + 300 * DAY_MS).expect("renew");
    settle(&mut [&mut laptop, &mut bob], T0 + 300 * DAY_MS);
    let now = T0 + 300 * DAY_MS + 20 * MINUTE;
    settle(&mut [&mut phone, &mut laptop, &mut bob], now);
    assert_eq!((phone.core.cert().seq, laptop.core.cert().seq), (2, 1));
    let later = T0 + 380 * DAY_MS;
    for who in [&laptop, &bob] {
        assert_eq!(seen_by(who, &phone, later).as_ref(), Some(phone.core.cert()));
        assert_eq!(who.core.devices_of(&phone.core.root(), now).expect("devices").len(), 2);
    }
    // The hours after it are as quiet as the hours before it.
    let after = traffic(&mut [&mut phone, &mut laptop, &mut bob], now + 30 * MINUTE);
    assert_eq!(after, before);
    text_reaches(&mut bob, &mut phone, "after the old one ended", later);
}

#[test]
fn a_renewed_certificate_is_told_again_monthly_and_no_more() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    let mut told = Vec::new();
    for h in 0..(500 * 4) {
        let now = T0 + DAY_MS + h * 6 * 3_600_000;
        alice.core.renew_cert(now).expect("renew");
        alice.core.announce_self(now).expect("announce");
        for o in alice.core.due(now).expect("due") {
            let certs = o.envelopes.iter().filter(|e| e.kind == "cert").count();
            told.extend(std::iter::repeat_n((now - T0) / DAY_MS, certs));
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            alice.core.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
    }
    // Quiet for the first certificate; then on the day of the renewal and every 30 days.
    assert_eq!(told, [275, 305, 335, 365, 395, 425, 455, 485]);
}

#[test]
fn two_people_who_were_both_off_past_the_end_find_each_other() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    let now = T0 + 400 * DAY_MS;
    assert!(bob.core.devices_of(&alice.core.root(), now).expect("d").is_empty());
    assert!(alice.core.send_text(&bob.core.root(), "too early", None, now).is_err());
    settle(&mut [&mut alice, &mut bob], now);
    text_reaches(&mut alice, &mut bob, "back", now + DAY_MS);
    text_reaches(&mut bob, &mut alice, "me too", now + DAY_MS);
}

#[test]
fn someone_away_for_months_finds_a_contact_who_renewed_meanwhile() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    // Bob goes on alone; what he sends to Alice waits 30 days at most.
    for d in 200..450 {
        round(&mut [&mut bob], T0 + d * DAY_MS);
    }
    assert_eq!(bob.core.cert().seq, 2);
    // Within the month after her return each has heard of the other.
    let back = T0 + 450 * DAY_MS;
    for d in 0..31 {
        round(&mut [&mut alice, &mut bob], back + d * DAY_MS);
    }
    let now = back + 31 * DAY_MS;
    text_reaches(&mut alice, &mut bob, "back", now);
    text_reaches(&mut bob, &mut alice, "welcome", now);
}

#[test]
fn a_removed_device_does_not_renew_and_a_forced_one_is_refused() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    let mut laptop = linked(&phone, T0 + 10);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + MINUTE);
    let gone: PublicKey = laptop.core.cert().device_sign_pub;
    let at = T0 + DAY_MS;
    phone.core.remove_own_device(&gone, at).expect("remove");
    carry(&mut phone, &mut bob, at + 1);

    // It is off and hasn't heard: it renews when it comes back, and nobody takes that.
    let now = T0 + 400 * DAY_MS;
    assert!(laptop.core.renew_cert(now).expect("renew"));
    for (who, tag) in [(&mut phone, phone_tag(&laptop)), (&mut bob, bob_tag(&laptop))] {
        let env =
            Envelope::announce(Kind::Cert, &laptop.core.cert().to_bytes(), &laptop.core.root(), &tag, now)
                .expect("env");
        assert!(who.core.receive(&env, now).is_err(), "revoked, whatever its certificate says");
        let devices = who.core.devices_of(&laptop.core.root(), at).expect("devices");
        assert!(devices.iter().all(|c| c.device_sign_pub != gone));
    }

    // Once it has heard, it never renews again.
    assert!(phone.core.renew_cert(now).expect("renew"));
    carry(&mut phone, &mut laptop, at + 2);
    assert!(laptop.core.removed().expect("removed"));
    let seq = laptop.core.cert().seq;
    assert!(!laptop.core.renew_cert(now + 400 * DAY_MS).expect("renew"));
    assert_eq!(laptop.core.cert().seq, seq);
}

/// The mailbox tags the laptop announces to: its own account's, and any other one.
fn phone_tag(laptop: &Dev) -> [u8; 32] {
    mailbox_tag(&laptop.core.root())
}

fn bob_tag(laptop: &Dev) -> [u8; 32] {
    let root = laptop.core.contacts().expect("contacts")[0].root_hex.clone();
    let mut r = [0; 32];
    hex::decode_to_slice(root, &mut r).expect("root");
    mailbox_tag(&r)
}

#[test]
fn two_devices_renewing_at_once_with_different_clocks_agree_and_stop() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    let mut laptop = linked(&phone, T0 + 10);
    laptop.ahead = 10 * MINUTE;
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + MINUTE);
    let now = T0 + 300 * DAY_MS;
    settle(&mut [&mut phone, &mut laptop, &mut bob], now);
    let after = now + 20 * MINUTE;
    for who in [&phone, &laptop, &bob] {
        assert_eq!(seen_by(who, &phone, after).as_ref(), Some(phone.core.cert()));
        assert_eq!(seen_by(who, &laptop, after).as_ref(), Some(laptop.core.cert()));
        assert_eq!(who.core.devices_of(&phone.core.root(), after).expect("devices").len(), 2);
    }
    assert_eq!((phone.core.cert().seq, laptop.core.cert().seq, bob.core.cert().seq), (2, 2, 2));
    let quiet: usize =
        (0..100).map(|r| round(&mut [&mut phone, &mut laptop, &mut bob], after + r * ROUND)).sum();
    assert_eq!(quiet, 0);
}

#[test]
fn a_wrong_clock_is_no_dead_end() {
    // Two years ahead: it renews early, others take it, and with the clock right again it rests.
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    let early = T0 + DAY_MS;
    assert!(alice.core.renew_cert(early + 730 * DAY_MS).expect("renew"));
    assert!(!alice.core.renew_cert(early).expect("renew"));
    settle(&mut [&mut alice, &mut bob], early);
    assert_eq!(seen_by(&bob, &alice, early).as_ref(), Some(alice.core.cert()));

    // Set up while the clock stood at 1970: refused everywhere, until the clock is right.
    let mut cara = new("Cara", 1000);
    let mut dan = new("Dan", T0);
    let link = cara.core.card_link("https://relay.example.org/", &[], early).expect("link");
    assert!(dan.core.add_contact(&link, "hi", early).is_err(), "an expired certificate");
    assert!(!cara.core.renew_cert(2000).expect("renew"));
    assert!(cara.core.renew_cert(early).expect("renew"));
    meet(&mut dan, &mut cara, early + 1);
    settle(&mut [&mut cara, &mut dan], early + MINUTE);
    text_reaches(&mut dan, &mut cara, "hello", early + DAY_MS);
}

#[test]
fn a_contact_who_is_gone_for_good_does_not_hold_up_the_others() {
    let (mut alice, mut bob, mut cara) = (new("Alice", T0), new("Bob", T0), new("Cara", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    meet(&mut alice, &mut cara, T0 + DAY_MS);
    settle(&mut [&mut alice, &mut cara], T0 + DAY_MS + MINUTE);
    // Bob's certificate ended and he never came back. `settle` fails on any error.
    let now = T0 + 400 * DAY_MS;
    settle(&mut [&mut alice, &mut cara], now);
    assert!(alice.core.devices_of(&bob.core.root(), now).expect("d").is_empty());
    text_reaches(&mut alice, &mut cara, "still here", now + DAY_MS);
}

#[test]
fn group_members_who_are_not_contacts_learn_it_too() {
    let (mut alice, mut bob, mut cara) = (new("Alice", T0), new("Bob", T0), new("Cara", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    meet(&mut alice, &mut cara, T0 + 10);
    settle(&mut [&mut alice, &mut bob, &mut cara], T0 + MINUTE);
    let roots = [bob.core.root(), cara.core.root()];
    alice.core.create_group("Trip", &roots, T0 + 20 * MINUTE).expect("group");
    settle(&mut [&mut alice, &mut bob, &mut cara], T0 + 30 * MINUTE);
    let accepts = [&mut bob, &mut cara].map(|d| d.core.groups().expect("groups").len());
    assert_eq!(accepts, [1, 1]);
    assert_eq!(bob.core.contacts().expect("contacts").len(), 1, "Bob and Cara aren't contacts");
    let now = T0 + 400 * DAY_MS;
    settle(&mut [&mut alice, &mut bob, &mut cara], now);
    let after = now + 20 * MINUTE;
    assert_eq!(seen_by(&bob, &cara, after).as_ref(), Some(cara.core.cert()));
    assert_eq!(seen_by(&cara, &bob, after).as_ref(), Some(bob.core.cert()));
    let quiet: usize =
        (0..50).map(|r| round(&mut [&mut alice, &mut bob, &mut cara], after + r * ROUND)).sum();
    assert_eq!(quiet, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_past_the_end_come_back_online_by_themselves() {
    let now = || {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
    };
    let cfg = || NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        device_name: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    };
    let then = now() - 400 * DAY_MS;
    let (mut alice, mut bob) = (new("Alice", then), new("Bob", then));
    meet(&mut alice, &mut bob, then + 1);
    let (a_key, b_key) = (alice.core.cert().device_sign_pub, bob.core.cert().device_sign_pub);
    let b_root = bob.core.root();
    assert!(alice.core.devices_of(&b_root, now()).expect("d").is_empty());

    let a = Node::start(alice.core, cfg()).await.expect("alice online");
    let b = Node::start(bob.core, cfg()).await.expect("bob online");
    for (node, key, other) in [(&a, b_key, &b), (&b, a_key, &a)] {
        for s in other.bound_sockets() {
            let s = std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port());
            node.add_addr(&key, iroh::TransportAddr::Ip(s));
        }
    }
    let known = async {
        while a.core().devices_of(&b_root, now()).expect("d").is_empty() {
            let _ = a.core().wake(&b_key);
            a.kick();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), known).await.expect("alice knows bob's new certificate");
    let mut events = b.subscribe();
    a.core().send_text(&b_root, "back", None, now()).expect("send");
    a.kick();
    let got = async { while !matches!(events.recv().await, Ok(Event::MessageAdded { .. })) {} };
    tokio::time::timeout(Duration::from_secs(60), got).await.expect("the message arrives");
    a.shutdown().await;
    b.shutdown().await;
}
