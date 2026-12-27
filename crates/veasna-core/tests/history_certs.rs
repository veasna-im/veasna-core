//! History for a newly linked device (PROTOCOL §7.2) when the certificates of old messages have
//! ended or their devices were removed: by hand with clocks the test sets, and once over a real
//! connection between nodes on this computer.

use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Error, Event, Store};
use veasna_proto::envelope::Envelope;
use veasna_proto::identity::DAY_MS;

const T0: i64 = 1_767_225_600_000;
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;

fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

fn new(name: &str, at: i64) -> Core {
    Core::create(store(), name, at).expect("account")
}

fn linked(to: &Core, at: i64) -> Core {
    Core::restore(store(), &to.phrase(), to.name(), at).expect("linked")
}

/// Takes what `from` queued for `to`'s device, and what waits in the own relay mailbox.
fn post(from: &mut Core, to: &Core, now: i64) -> Vec<Envelope> {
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
fn carry(from: &mut Core, to: &mut Core, now: i64) -> usize {
    let mail = post(from, to, now);
    mail.iter().filter(|e| !matches!(to.receive(e, now), Ok(Event::Duplicate))).count()
}

fn two<'a>(all: &'a mut [&mut Core], i: usize, j: usize) -> (&'a mut Core, &'a mut Core) {
    if i < j {
        let (a, b) = all.split_at_mut(j);
        (&mut *a[i], &mut *b[0])
    } else {
        let (a, b) = all.split_at_mut(i);
        (&mut *b[0], &mut *a[j])
    }
}

/// Delivery rounds, as the engine runs them, until nothing new moves.
fn settle(all: &mut [&mut Core], start: i64) {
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

fn meet(a: &mut Core, b: &mut Core, at: i64) {
    let link = b.card_link("https://relay.example.org/", &[], at).expect("link");
    a.add_contact(&link, "hi", at).expect("add");
    carry(a, b, at + 1);
    b.accept_contact(&a.root(), at + 2).expect("accept");
    carry(b, a, at + 3);
}

/// Another device of the account: the two find each other and it gets the contacts.
fn introduce(new: &mut Core, old: &mut Core, at: i64) {
    new.announce_self(at).expect("announce");
    carry(new, old, at + 1);
    old.sync_contacts(at + 2).expect("contacts");
    carry(old, new, at + 3);
}

/// One history sync, as the two sides of a connection run it (§7.2). Says how many envelopes
/// travelled or were asked for.
fn sync(dialer: &mut Core, server: &mut Core, now: i64) -> usize {
    let offer = dialer.sync_offer_to(&server.cert().device_sign_pub, 0).expect("offer");
    let (give, want) = server.sync_answer(&offer, 0, dialer.cert()).expect("answer");
    dialer.take_history(&give, server.cert(), now);
    let back = dialer.sync_give(&want, server.cert()).expect("give");
    server.take_history(&back, dialer.cert(), now);
    give.len() + want.len()
}

/// After the first sync nothing travels or is asked for again, whoever dials.
fn assert_quiet(a: &mut Core, b: &mut Core, now: i64) {
    for r in 0..5 {
        assert_eq!(sync(a, b, now + r * 20 * MINUTE), 0, "round {r}");
        assert_eq!(sync(b, a, now + r * 20 * MINUTE + 10 * MINUTE), 0, "round {r}, the other way");
    }
}

fn texts(of: &Core, with: &Core) -> Vec<String> {
    of.messages(&with.root(), 50).expect("messages").into_iter().map(|m| m.text).collect()
}

fn has(of: &Core, with: &Core, text: &str) -> bool {
    texts(of, with).iter().any(|t| t == text)
}

#[test]
fn a_new_device_takes_messages_whose_certificate_has_ended_since() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    settle(&mut [&mut phone, &mut bob], T0 + MINUTE);
    let day = T0 + DAY_MS;
    let (a, b) = (phone.root(), bob.root());
    let one = bob.send_text(&a, "one", None, day).expect("send");
    let draft = bob.send_text(&a, "draft", None, day + 1).expect("send");
    let oops = bob.send_text(&a, "oops", None, day + 2).expect("send");
    bob.edit_text(&a, &draft.env_id, "final", day + 3).expect("edit");
    bob.delete_message(&a, &oops.env_id, day + 4).expect("delete");
    carry(&mut bob, &mut phone, day + 5);
    phone.react(&b, &one.env_id, "👍", day + 6).expect("react");
    phone.send_text(&b, "mine", None, day + 7).expect("send");
    carry(&mut phone, &mut bob, day + 8);
    settle(&mut [&mut phone, &mut bob], T0 + 300 * DAY_MS);

    // Both have renewed, and the certificates of that day are over.
    let now = T0 + 400 * DAY_MS;
    let mut laptop = linked(&phone, now);
    settle(&mut [&mut phone, &mut laptop, &mut bob], now + MINUTE);
    assert!(sync(&mut laptop, &mut phone, now + HOUR) > 0);
    let got = laptop.messages(&b, 50).expect("messages");
    let find = |id: &str| got.iter().find(|m| m.env_id == id).expect("in the history");
    assert_eq!(find(&one.env_id).text, "one");
    assert_eq!(find(&one.env_id).reactions, vec![("👍".to_string(), hex::encode(a))]);
    assert_eq!((find(&draft.env_id).text.as_str(), find(&draft.env_id).edited), ("final", true));
    assert!(find(&oops.env_id).deleted);
    assert!(got.iter().any(|m| m.text == "mine" && m.outgoing));
    assert_quiet(&mut laptop, &mut phone, now + 2 * HOUR);

    // The same envelopes are refused when they don't come as history from an own device.
    let mut tablet = linked(&phone, now + DAY_MS);
    introduce(&mut tablet, &mut phone, now + DAY_MS);
    let offer = tablet.sync_offer(0).expect("offer");
    let (give, _) = phone.sync_answer(&offer, 0, tablet.cert()).expect("answer");
    let mut old = 0;
    for e in give.iter().filter(|e| e.kind == "message") {
        let r = tablet.receive(e, now + DAY_MS + MINUTE);
        assert!(matches!(r, Err(Error::Protocol(veasna_proto::Error::Expired))), "{r:?}");
        old += 1;
    }
    assert_eq!(old, 4);
    assert_eq!(tablet.take_history(&give, bob.cert(), now + DAY_MS + MINUTE).0, 0, "not our device");
    assert!(texts(&tablet, &bob).is_empty());
}

#[test]
fn a_message_signed_after_the_end_is_refused_once() {
    // Bob's certificate ends on day 265 and he doesn't renew.
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0 - 100 * DAY_MS));
    meet(&mut phone, &mut bob, T0 + 1);
    let a = phone.root();
    bob.send_text(&a, "in time", None, T0 + DAY_MS).expect("send");
    carry(&mut bob, &mut phone, T0 + DAY_MS + 1);
    let late = T0 + 270 * DAY_MS;
    bob.send_text(&a, "too late", None, late).expect("send");
    // Alice's phone took it, because its clock was behind.
    for e in post(&mut bob, &phone, late + 1) {
        phone.receive(&e, T0 + 260 * DAY_MS).expect("receive");
    }
    assert!(has(&phone, &bob, "too late"));

    let mut laptop = linked(&phone, late + DAY_MS);
    introduce(&mut laptop, &mut phone, late + DAY_MS);
    assert!(sync(&mut laptop, &mut phone, late + DAY_MS + HOUR) > 0);
    assert!(has(&laptop, &bob, "in time"));
    assert!(!has(&laptop, &bob, "too late"));
    assert_quiet(&mut laptop, &mut phone, late + DAY_MS + 2 * HOUR);
}

#[test]
fn a_removed_devices_messages_count_until_its_removal() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    let mut tablet = linked(&bob, T0 + 10);
    settle(&mut [&mut phone, &mut bob, &mut tablet], T0 + MINUTE);
    let a = phone.root();
    tablet.send_text(&a, "before", None, T0 + DAY_MS).expect("send");
    carry(&mut tablet, &mut phone, T0 + DAY_MS + 1);
    let mut laptop = linked(&phone, T0 + 9 * DAY_MS);
    settle(&mut [&mut phone, &mut laptop, &mut bob, &mut tablet], T0 + 9 * DAY_MS + MINUTE);

    // A message dated before the removal that nobody got before they heard of the removal: the
    // same as one dated back by whoever holds the lost tablet.
    tablet.send_text(&a, "dated back", None, T0 + 9 * DAY_MS + HOUR).expect("send");
    let dated_back = post(&mut tablet, &phone, T0 + 9 * DAY_MS + HOUR);
    assert!(!dated_back.is_empty());
    let gone = tablet.cert().device_sign_pub;
    bob.remove_own_device(&gone, T0 + 10 * DAY_MS).expect("remove");
    // The phone takes one more before it hears of it.
    tablet.send_text(&a, "after", None, T0 + 11 * DAY_MS).expect("send");
    carry(&mut tablet, &mut phone, T0 + 11 * DAY_MS + 1);
    assert!(has(&phone, &bob, "after"));
    let heard = T0 + 12 * DAY_MS;
    carry(&mut bob, &mut phone, heard);
    carry(&mut bob, &mut laptop, heard);
    for e in &dated_back {
        for d in [&mut phone, &mut laptop] {
            let r = d.receive(e, heard + 1);
            assert!(matches!(r, Err(Error::Protocol(veasna_proto::Error::Revoked))), "{r:?}");
        }
    }

    assert!(sync(&mut laptop, &mut phone, heard + HOUR) > 0);
    assert!(has(&laptop, &bob, "before"));
    assert!(!has(&laptop, &bob, "after") && !has(&laptop, &bob, "dated back"));
    assert_quiet(&mut laptop, &mut phone, heard + 2 * HOUR);

    // A device linked after the removal gets them too. It has Bob's pinned key, so the tablet's
    // attestation has to come out of the history as well.
    let mut newer = linked(&phone, T0 + 14 * DAY_MS);
    settle(&mut [&mut phone, &mut laptop, &mut bob, &mut newer], T0 + 14 * DAY_MS + MINUTE);
    assert!(sync(&mut newer, &mut phone, T0 + 14 * DAY_MS + HOUR) > 0);
    assert!(has(&newer, &bob, "before"));
    assert_quiet(&mut newer, &mut phone, T0 + 14 * DAY_MS + 2 * HOUR);
    let devices = newer.devices_of(&bob.root(), T0 + 15 * DAY_MS).expect("devices");
    assert_eq!(devices.len(), 1, "an old message doesn't bring the tablet back");
}

#[test]
fn what_was_written_on_a_lost_phone_reaches_the_next_one() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    settle(&mut [&mut phone, &mut bob], T0 + MINUTE);
    phone.send_text(&bob.root(), "from the lost phone", None, T0 + DAY_MS).expect("send");
    carry(&mut phone, &mut bob, T0 + DAY_MS + 1);
    let mut laptop = linked(&phone, T0 + 2 * DAY_MS);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 2 * DAY_MS + MINUTE);
    sync(&mut laptop, &mut phone, T0 + 2 * DAY_MS + HOUR);
    assert!(has(&laptop, &bob, "from the lost phone"));

    let gone = phone.cert().device_sign_pub;
    laptop.remove_own_device(&gone, T0 + 3 * DAY_MS).expect("remove");
    let now = T0 + 4 * DAY_MS;
    let mut next = linked(&laptop, now);
    settle(&mut [&mut laptop, &mut next, &mut bob], now + MINUTE);
    sync(&mut next, &mut laptop, now + HOUR);
    let got = next.messages(&bob.root(), 50).expect("messages");
    assert!(got.iter().any(|m| m.text == "from the lost phone" && m.outgoing), "{got:?}");
    assert_eq!(next.own_devices(now + HOUR).expect("devices").len(), 2);
    assert_quiet(&mut next, &mut laptop, now + 2 * HOUR);
}

#[test]
fn a_message_held_for_its_attestation_is_not_sent_again() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    // Bob's tablet writes to Alice, and is removed before anyone attested to its keys.
    let mut tablet = linked(&bob, T0 + 10);
    introduce(&mut tablet, &mut bob, T0 + 11);
    tablet.announce_self(T0 + MINUTE).expect("announce");
    tablet.send_text(&phone.root(), "never attested", None, T0 + DAY_MS).expect("send");
    carry(&mut tablet, &mut phone, T0 + DAY_MS + 1);
    assert!(has(&phone, &bob, "never attested"));
    let gone = tablet.cert().device_sign_pub;
    bob.remove_own_device(&gone, T0 + 2 * DAY_MS).expect("remove");
    carry(&mut bob, &mut phone, T0 + 2 * DAY_MS + 1);
    let now = T0 + 3 * DAY_MS;
    let mut laptop = linked(&phone, now);
    settle(&mut [&mut phone, &mut laptop, &mut bob], now + MINUTE);
    assert!(sync(&mut laptop, &mut phone, now + HOUR) > 0);
    assert!(!has(&laptop, &bob, "never attested"));
    assert_quiet(&mut laptop, &mut phone, now + 2 * HOUR);
}

#[tokio::test(flavor = "multi_thread")]
async fn old_messages_arrive_over_a_real_connection() {
    let now =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64;
    let cfg = || NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        device_name: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    };
    let then = now - 400 * DAY_MS;
    let (mut phone, mut bob) = (new("Alice", then), new("Bob", then));
    meet(&mut phone, &mut bob, then + 1);
    bob.send_text(&phone.root(), "400 days ago", None, then + HOUR).expect("send");
    carry(&mut bob, &mut phone, then + HOUR + 1);
    assert!(phone.renew_cert(now).expect("renew"));
    let mut laptop = linked(&phone, now);
    introduce(&mut laptop, &mut phone, now);
    let key = phone.cert().device_sign_pub;

    let p = Node::start(phone, cfg()).await.expect("phone online");
    let l = Node::start(laptop, cfg()).await.expect("laptop online");
    for s in p.bound_sockets() {
        let s = std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port());
        l.add_addr(&key, iroh::TransportAddr::Ip(s));
    }
    l.sync_history(&key).await.expect("sync");
    assert!(has(&l.core(), &bob, "400 days ago"));
    l.shutdown().await;
    p.shutdown().await;
}
