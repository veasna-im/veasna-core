//! Removing a lost device (PROTOCOL §2.3, §4.7.1), with envelopes carried by hand, and once over
//! real connections between nodes on this computer.

use std::time::Duration;
use veasna_core::net::{NetConfig, NetError, Node};
use veasna_core::{Core, Event, Store};
use veasna_proto::envelope::{Envelope, Kind};
use veasna_proto::identity::{Revocation, RootKey, mailbox_tag, phrase_to_seed};

const T0: i64 = 1_767_225_600_000;

fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

/// Everything `from` has for `to`: what waits for its device, and the own relay mailbox.
fn mail(from: &mut Core, to: &Core, now: i64) -> Vec<Envelope> {
    let mut out = Vec::new();
    for o in from.due(now).expect("due") {
        if o.device_sign_pub == to.cert().device_sign_pub {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            out.extend(o.envelopes);
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
    }
    if from.root() == to.root() {
        out.extend(from.own_mail_due().expect("own mail"));
    }
    out
}

fn carry(from: &mut Core, to: &mut Core, now: i64) -> Vec<Event> {
    let mail = mail(from, to, now);
    mail.iter().filter_map(|e| to.receive(e, now).ok()).collect()
}

/// Runs what each device does in the background and carries mail until nobody has anything left.
/// Returns how many envelopes travelled.
fn settle(all: &mut [&mut Core], now: i64) -> usize {
    let mut total = 0;
    for round in 0..20 {
        let mut moved = 0;
        for d in all.iter_mut() {
            d.announce_self(now + round).expect("announce");
            d.sync_contacts(now + round).expect("contacts");
            d.run_group_tasks(now + round).expect("groups");
        }
        for i in 0..all.len() {
            let mut own: Vec<String> = Vec::new();
            for j in 0..all.len() {
                if i == j {
                    continue;
                }
                let (from, to) = pair(all, i, j);
                let m = mail(from, to, now + round);
                if from.root() == to.root() {
                    own = from.own_mail_due().expect("own mail").iter().map(|e| e.id.clone()).collect();
                }
                for e in &m {
                    if !matches!(to.receive(e, now + round), Ok(Event::Duplicate)) {
                        moved += 1;
                    }
                }
            }
            all[i].own_mailed(&own, now + round).expect("mailed");
        }
        total += moved;
        if moved == 0 {
            return total;
        }
    }
    panic!("still sending after 20 rounds");
}

fn pair<'a>(all: &'a mut [&mut Core], i: usize, j: usize) -> (&'a mut Core, &'a mut Core) {
    if i < j {
        let (a, b) = all.split_at_mut(j);
        (&mut *a[i], &mut *b[0])
    } else {
        let (a, b) = all.split_at_mut(i);
        (&mut *b[0], &mut *a[j])
    }
}

/// Alice with a phone, a laptop and a tablet, and Bob; everyone knows everyone.
fn world() -> (Core, Core, Core, Core) {
    let mut phone = Core::create(store(), "Alice", T0).expect("phone");
    let mut bob = Core::create(store(), "Bob", T0).expect("bob");
    let link = bob.card_link("https://relay.example.org/", &[], T0).expect("link");
    phone.add_contact(&link, "hi", T0).expect("add");
    carry(&mut phone, &mut bob, T0 + 1);
    bob.accept_contact(&phone.root(), T0 + 2).expect("accept");
    carry(&mut bob, &mut phone, T0 + 3);
    let mut laptop = Core::restore(store(), &phone.phrase(), "Alice", T0 + 10).expect("laptop");
    let mut tablet = Core::restore(store(), &phone.phrase(), "Alice", T0 + 11).expect("tablet");
    settle(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob], T0 + 100);
    assert_eq!(phone.own_devices(T0 + 200).expect("d").len(), 3);
    assert_eq!(bob.devices_of(&phone.root(), T0 + 200).expect("d").len(), 3);
    (phone, laptop, tablet, bob)
}

#[test]
fn a_removed_device_is_out_everywhere_and_the_notice_does_not_echo() {
    let (mut phone, mut laptop, mut tablet, mut bob) = world();
    let g = phone.create_group("Trip", &[bob.root()], T0 + 300).expect("group");
    settle(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob], T0 + 400);
    let epoch = bob.groups().expect("g")[0].epoch;

    // Mail for the laptop is waiting when the phone removes it.
    phone.send_text(&bob.root(), "before", None, T0 + 500).expect("send");
    let gone = laptop.cert().device_sign_pub;
    let done = phone.remove_own_device(&gone, T0 + 501).expect("remove");
    assert_eq!((done.groups_changed, done.groups_open.len()), (1, 0));
    assert_eq!(phone.own_devices(T0 + 502).expect("d").len(), 2);

    // The laptop gets the notice and nothing else.
    let for_it = mail(&mut phone, &laptop, T0 + 502);
    let direct: Vec<&str> =
        for_it.iter().filter(|e| e.recipients.is_empty()).map(|e| e.kind.as_str()).collect();
    assert!(direct.contains(&"revocation"), "{direct:?}");
    let events: Vec<Event> = for_it.iter().filter_map(|e| laptop.receive(e, T0 + 502).ok()).collect();
    assert_eq!(events.iter().filter(|e| **e == Event::DeviceRemoved).count(), 1, "{events:?}");
    assert!(laptop.removed().expect("removed"));

    // Everyone else settles, with little mail, and then stays quiet.
    let n = settle(&mut [&mut phone, &mut tablet, &mut bob], T0 + 600);
    assert!(n <= 12, "{n} envelopes for one removal");
    assert_eq!(settle(&mut [&mut phone, &mut tablet, &mut bob], T0 + 700), 0, "nobody passes it on");
    assert_eq!(tablet.own_devices(T0 + 800).expect("d").len(), 2);
    assert_eq!(bob.devices_of(&phone.root(), T0 + 800).expect("d").len(), 2);
    assert!(bob.groups().expect("g")[0].epoch > epoch, "the group has a new key");

    // What the others write no longer goes to it.
    bob.send_text(&phone.root(), "secret plan", None, T0 + 900).expect("bob");
    let uid: [u8; 32] = hex::decode(&g.uid_hex).expect("hex").try_into().expect("uid");
    phone.send_text(&uid, "in the group", None, T0 + 901).expect("group");
    assert!(mail(&mut bob, &laptop, T0 + 902).is_empty());
    assert!(phone.due(T0 + 902).expect("due").iter().all(|o| o.device_sign_pub != gone));
    // Removing it again changes nothing.
    assert_eq!(phone.remove_own_device(&gone, T0 + 950).expect("again"), Default::default());
    assert!(mail(&mut phone, &tablet, T0 + 951).iter().all(|e| e.kind != "revocation"));
}

#[test]
fn a_removed_device_that_does_not_listen_is_not_heard() {
    let (mut phone, mut laptop, _tablet, mut bob) = world();
    phone.remove_own_device(&laptop.cert().device_sign_pub, T0 + 500).expect("remove");
    carry(&mut phone, &mut bob, T0 + 501);
    // The laptop never saw the notice, or ignores it.
    laptop.send_text(&bob.root(), "it's me", None, T0 + 600).expect("send");
    laptop.announce_self(T0 + 7 * 3_600_000).expect("announce");
    let before = bob.messages(&phone.root(), 50).expect("m").len();
    let from_it = mail(&mut laptop, &bob, T0 + 7 * 3_600_000);
    assert!(!from_it.is_empty());
    for e in &from_it {
        assert!(bob.receive(e, T0 + 7 * 3_600_000).is_err());
    }
    for e in &mail(&mut laptop, &phone, T0 + 7 * 3_600_000) {
        assert!(phone.receive(e, T0 + 7 * 3_600_000).is_err());
    }
    assert_eq!(bob.messages(&phone.root(), 50).expect("m").len(), before);
    assert_eq!(bob.devices_of(&phone.root(), T0 + 7 * 3_600_000).expect("d").len(), 2);
}

#[test]
fn only_the_account_can_remove_a_device() {
    let (mut phone, mut laptop, _tablet, mut bob) = world();
    let target = laptop.cert().device_sign_pub;
    // Signed by someone else's account, about our device.
    let stranger = RootKey::from_seed(&phrase_to_seed(&bob.phrase()).expect("seed"));
    let forged = Revocation::issue(&stranger, target, 1, T0 + 500);
    let tag = mailbox_tag(&phone.root());
    for conv in [bob.root(), phone.root()] {
        let env =
            Envelope::announce(Kind::Revocation, &forged.to_bytes(), &conv, &tag, T0 + 500).expect("env");
        let _ = laptop.receive(&env, T0 + 501);
    }
    // Ours, with one bit changed.
    let ours = RootKey::from_seed(&phrase_to_seed(&phone.phrase()).expect("seed"));
    let mut bytes = Revocation::issue(&ours, target, 1, T0 + 500).to_bytes();
    bytes[90] ^= 1;
    let env = Envelope::announce(Kind::Revocation, &bytes, &phone.root(), &tag, T0 + 502).expect("env");
    assert!(laptop.receive(&env, T0 + 503).is_err());
    assert!(!laptop.removed().expect("removed"));
    // It can't remove itself, a stranger's device or one it doesn't know.
    let own = phone.cert().device_sign_pub;
    assert!(phone.remove_own_device(&own, T0 + 504).is_err());
    let theirs = bob.cert().device_sign_pub;
    assert!(phone.remove_own_device(&theirs, T0 + 504).is_err());
    assert!(phone.remove_own_device(&[9; 32], T0 + 504).is_err());
    assert!(bob.remove_own_device(&target, T0 + 504).is_err());
}

#[test]
fn a_contacts_notice_about_our_device_drops_no_mail() {
    let (mut phone, laptop, _tablet, bob) = world();
    let target = laptop.cert().device_sign_pub;
    phone.send_text(&bob.root(), "hi", None, T0 + 500).expect("send");
    let waiting = |c: &Core| {
        let due = c.due(T0 + 600).expect("due");
        due.iter().filter(|o| o.device_sign_pub == target).map(|o| o.envelopes.len()).sum::<usize>()
    };
    let before = waiting(&phone);
    assert!(before > 0);
    // Bob is a contact, so his notices are kept; this one names a device that isn't his.
    let his = RootKey::from_seed(&phrase_to_seed(&bob.phrase()).expect("seed"));
    let rev = Revocation::issue(&his, target, 1, T0 + 501);
    let env = Envelope::announce(
        Kind::Revocation,
        &rev.to_bytes(),
        &bob.root(),
        &mailbox_tag(&phone.root()),
        T0 + 501,
    )
    .expect("env");
    phone.receive(&env, T0 + 502).expect("taken");
    assert_eq!(waiting(&phone), before);
}

#[test]
fn a_device_linked_again_is_not_hit_by_the_old_notice() {
    let (mut phone, mut laptop, mut tablet, mut bob) = world();
    phone.remove_own_device(&laptop.cert().device_sign_pub, T0 + 500).expect("remove");
    let notices: Vec<Envelope> = mail(&mut phone, &laptop, T0 + 501);
    // The same laptop, erased and linked again: new device keys.
    let mut again = Core::restore(store(), &phone.phrase(), "Alice", T0 + 600).expect("again");
    for e in &notices {
        let _ = again.receive(e, T0 + 601);
    }
    assert!(!again.removed().expect("removed"));
    settle(&mut [&mut phone, &mut tablet, &mut again, &mut bob], T0 + 700);
    assert_eq!(phone.own_devices(T0 + 900).expect("d").len(), 3);
    // It never lists the removed one, and people met later hear of the removal.
    assert_eq!(again.own_devices(T0 + 900).expect("d").len(), 3);
    let mut cara = Core::create(store(), "Cara", T0).expect("cara");
    let link = cara.card_link("https://relay.example.org/", &[], T0 + 1000).expect("link");
    phone.add_contact(&link, "hi", T0 + 1000).expect("add");
    carry(&mut phone, &mut cara, T0 + 1001);
    cara.accept_contact(&phone.root(), T0 + 1002).expect("accept");
    carry(&mut cara, &mut phone, T0 + 1003);
    phone.announce_self(T0 + 1004).expect("announce");
    carry(&mut phone, &mut cara, T0 + 1005);
    laptop.announce_self(T0 + 7 * 3_600_000).expect("announce");
    let env = Envelope::announce(
        Kind::Cert,
        &laptop.cert().to_bytes(),
        &phone.root(),
        &mailbox_tag(&cara.root()),
        T0 + 1006,
    )
    .expect("env");
    assert!(cara.receive(&env, T0 + 1007).is_err(), "Cara knows it was removed");
}

#[test]
fn the_notice_is_left_in_the_own_mailbox_again_every_two_weeks_only() {
    let (mut phone, laptop, mut tablet, _bob) = world();
    phone.remove_own_device(&laptop.cert().device_sign_pub, T0 + 500).expect("remove");
    carry(&mut phone, &mut tablet, T0 + 501);
    let notices = |d: &Core| d.own_mail_due().expect("m").iter().filter(|e| e.kind == "revocation").count();
    assert_eq!((notices(&phone), notices(&tablet)), (1, 0));
    let day = 86_400_000;
    for h in 0..(13 * 4) {
        tablet.announce_self(T0 + 600 + h * 6 * 3_600_000).expect("announce");
    }
    assert_eq!(notices(&tablet), 0);
    tablet.announce_self(T0 + 14 * day + 600).expect("announce");
    tablet.announce_self(T0 + 15 * day).expect("announce");
    assert_eq!(notices(&tablet), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_goes_offline_and_stays_so() {
    let now = || {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
    };
    let cfg = || NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        device_name: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    };
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("laptop.db").to_string_lossy().to_string();
    let open = || Store::open(&file, &[7; 32]).expect("store");
    let mut phone = Core::create(store(), "Alice", now()).expect("phone");
    let mut laptop = Core::restore(open(), &phone.phrase(), "Alice", now()).expect("laptop");
    let gone = laptop.cert().device_sign_pub;
    laptop.announce_self(now()).expect("announce");
    carry(&mut laptop, &mut phone, now());
    phone.announce_self(now()).expect("announce");
    carry(&mut phone, &mut laptop, now());

    let a = Node::start(phone, cfg()).await.expect("phone online");
    let b = Node::start(laptop, NetConfig { app: "veasna-desktop/0".into(), ..cfg() })
        .await
        .expect("laptop online");
    for addr in b.addr().addrs {
        a.add_addr(&gone, addr);
    }
    // The list says which device is which, once they have met.
    a.core().wake(&gone).expect("wake");
    a.kick();
    for _ in 0..200 {
        if a.core().own_devices(now()).expect("d")[1].seen_ms > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let listed = a.core().own_devices(now()).expect("d")[1].clone();
    assert_eq!((listed.device_hex, listed.kind.as_str()), (hex::encode(gone), "computer"));
    assert!(now() - listed.seen_ms < 60_000);
    let mut events = b.subscribe();
    a.core().remove_own_device(&gone, now()).expect("remove");
    a.kick();
    let heard = async { while events.recv().await.expect("events") != Event::DeviceRemoved {} };
    tokio::time::timeout(Duration::from_secs(30), heard).await.expect("the laptop hears of it");
    // The app can still ask, and a restart doesn't bring it back online.
    assert!(b.core().removed().expect("removed"));
    b.shutdown().await;
    let core = Core::load(open()).expect("load");
    assert!(matches!(Node::start(core, cfg()).await, Err(NetError::Removed)));
    a.shutdown().await;
}
