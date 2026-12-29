//! Contact snapshots (PROTOCOL §7.1) that cross each other: one that a device still owes goes out,
//! whatever it takes meanwhile, and then nothing more is sent.

mod common;

use common::*;
use veasna_core::{ContactState, Core};
use veasna_proto::envelope::Envelope;

const SEC: i64 = 1_000;

/// Alice's phone and laptop with Bob as their contact, and nothing left to send.
fn at_rest() -> (Core, Core, Core) {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + SEC);
    let mut laptop = linked(&phone, T0 + MINUTE);
    introduce(&mut laptop, &mut phone, T0 + MINUTE + 1);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 2 * MINUTE);
    (phone, laptop, bob)
}

/// Who is on the list, and how.
fn people(of: &Core) -> Vec<(String, ContactState)> {
    let mut all: Vec<_> =
        of.contacts().expect("contacts").into_iter().map(|c| (c.root_hex, c.state)).collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}

/// For 24 hours no device has a snapshot to send, while everything else goes on.
fn assert_silent(all: &mut [&mut Core], start: i64) {
    for hour in 0..=24 {
        let now = start + hour * HOUR;
        for d in all.iter_mut() {
            assert!(!d.sync_contacts(now).expect("contacts"), "hour {hour}");
            d.announce_self(now).expect("announce");
        }
        for i in 0..all.len() {
            let own: Vec<String> = all[i].own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
            for j in (0..all.len()).filter(|j| *j != i) {
                let (from, to) = two(all, i, j);
                carry(from, to, now + 1);
            }
            all[i].own_mailed(&own, now + 1).expect("mailed");
        }
        for d in all.iter_mut() {
            assert!(!d.sync_contacts(now + 2).expect("contacts"), "hour {hour}, after the mail");
        }
    }
}

/// A device set up from the 24 words hears of the two others first, and its empty snapshot reaches them
/// before they have sent it theirs.
#[test]
fn an_empty_snapshot_from_a_new_device_does_not_cancel_the_contacts_it_needs() {
    for phone_first in [true, false] {
        for certificate_first in [true, false] {
            for mute in [true, false] {
                let case = format!("{phone_first} {certificate_first} {mute}");
                let (mut phone, mut laptop, mut bob) = at_rest();
                // Late enough that they leave their certificates in the mailbox again.
                let now = T0 + 7 * HOUR;
                let mut tablet = linked(&phone, now);
                for old in [&mut phone, &mut laptop] {
                    old.announce_self(now).expect("announce");
                    carry(old, &mut tablet, now + 1);
                }
                assert_eq!(tablet.own_devices(now + 1).expect("devices").len(), 3, "{case}");
                assert!(people(&tablet).is_empty());
                if mute {
                    phone.set_mute(&bob.root(), Some(now + 48 * HOUR), now + 1).expect("mute");
                }

                tablet.announce_self(now + 2).expect("announce");
                let certificate: Vec<Envelope> = tablet.own_mail_due().expect("mail");
                assert!(tablet.sync_contacts(now + 3).expect("contacts"), "it knows two devices");
                let mut snapshot = tablet.own_mail_due().expect("mail");
                snapshot.retain(|e| certificate.iter().all(|c| c.id != e.id));
                assert_eq!((certificate.len(), snapshot.len()), (1, 1));
                let order = if phone_first { [&mut phone, &mut laptop] } else { [&mut laptop, &mut phone] };
                for old in order {
                    if certificate_first {
                        old.receive(&certificate[0], now + 4).expect("certificate");
                    }
                    old.receive(&snapshot[0], now + 5).expect("snapshot");
                }
                for old in [&mut phone, &mut laptop] {
                    assert!(old.sync_contacts(now + 6).expect("contacts"), "still owed: {case}");
                    assert!(!old.sync_contacts(now + 7).expect("contacts"), "once: {case}");
                }
                let old = if phone_first { &mut phone } else { &mut laptop };
                carry(old, &mut tablet, now + 8);
                assert_eq!(people(&tablet), [(hex::encode(bob.root()), ContactState::Approved)], "{case}");

                let all = &mut [&mut phone, &mut laptop, &mut tablet, &mut bob];
                settle(all, now + MINUTE);
                assert_silent(all, now + HOUR);
                for d in [&phone, &laptop, &tablet] {
                    assert_eq!(people(d), people(&phone), "{case}");
                    assert_eq!(d.is_muted(&bob.root(), now + HOUR).expect("mute"), mute, "{case}");
                }
            }
        }
    }
}

/// Both devices change something in the same moment. Whoever takes the other's snapshot before sending
/// its own still sends it.
#[test]
fn changes_on_two_devices_at_the_same_time_end_the_same() {
    // Which device takes the other's before it sends: none, the laptop, the phone.
    for early in [None, Some(false), Some(true)] {
        let (mut phone, mut laptop, mut bob) = at_rest();
        let (carol, dan) = (new("Carol", T0), new("Dan", T0));
        let now = T0 + 7 * HOUR;
        let link = |of: &Core| of.card_link("https://relay.example.org/", &[], now).expect("link");
        phone.add_contact(&link(&carol), "hi", now).expect("add");
        laptop.add_contact(&link(&dan), "hi", now).expect("add");
        phone.set_mute(&bob.root(), Some(now + 48 * HOUR), now).expect("mute");
        laptop.set_mute(&dan.root(), Some(now + 48 * HOUR), now).expect("mute");
        match early {
            None => {
                assert!(phone.sync_contacts(now + 1).expect("contacts"));
                assert!(laptop.sync_contacts(now + 1).expect("contacts"));
            }
            Some(to_phone) => {
                let (first, second) =
                    if to_phone { (&mut laptop, &mut phone) } else { (&mut phone, &mut laptop) };
                assert!(first.sync_contacts(now + 1).expect("contacts"));
                carry(first, second, now + 2);
                assert!(second.sync_contacts(now + 3).expect("contacts"), "its own change still goes");
                carry(second, first, now + 4);
                assert!(!first.sync_contacts(now + 5).expect("contacts"), "taking it sends nothing back");
            }
        }
        let all = &mut [&mut phone, &mut laptop, &mut bob];
        settle(all, now + MINUTE);
        assert_silent(all, now + HOUR);
        assert_eq!(people(&phone).len(), 3);
        assert_eq!(people(&phone), people(&laptop), "{early:?}");
        for d in [&phone, &laptop] {
            for muted in [&bob, &dan] {
                assert!(d.is_muted(&muted.root(), now + HOUR).expect("mute"), "{early:?}");
            }
        }
    }
}

/// The laptop's clock is five minutes ahead. A change on the phone after it isn't hidden by that.
#[test]
fn a_change_after_one_from_a_clock_ahead_is_sent() {
    let (mut phone, mut laptop, mut bob) = at_rest();
    let (carol, dan) = (new("Carol", T0), new("Dan", T0));
    let now = T0 + 7 * HOUR;
    let ahead = now + 5 * MINUTE;
    let link = |of: &Core| of.card_link("https://relay.example.org/", &[], now).expect("link");
    laptop.add_contact(&link(&dan), "hi", ahead).expect("add");
    assert!(laptop.sync_contacts(ahead + 1).expect("contacts"));
    for e in post(&mut laptop, &phone, ahead + 1) {
        phone.receive(&e, now + 2).expect("snapshot");
    }
    assert!(!phone.sync_contacts(now + 3).expect("contacts"));
    phone.add_contact(&link(&carol), "hi", now + SEC).expect("add");
    assert!(phone.sync_contacts(now + SEC + 1).expect("contacts"));
    let all = &mut [&mut phone, &mut laptop, &mut bob];
    settle(all, now + 10 * MINUTE);
    assert_silent(all, now + HOUR);
    assert_eq!(people(&phone).len(), 3);
    assert_eq!(people(&phone), people(&laptop));
}

/// `at_rest` with a tablet.
fn three_at_rest() -> (Core, Core, Core, Core) {
    let (mut phone, mut laptop, mut bob) = at_rest();
    let mut tablet = linked(&phone, T0 + 10 * MINUTE);
    introduce(&mut tablet, &mut phone, T0 + 10 * MINUTE + 1);
    settle(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob], T0 + 11 * MINUTE);
    assert_eq!(people(&tablet), people(&phone));
    (phone, laptop, tablet, bob)
}

/// The two devices that stay have the same people as before, so neither sends a snapshot.
#[test]
fn a_removed_device_makes_no_snapshot_owed() {
    let (mut phone, laptop, mut tablet, mut bob) = three_at_rest();
    let now = T0 + 30 * MINUTE;
    phone.remove_own_device(&laptop.cert().device_sign_pub, now).expect("remove");
    let mut travelled = 0;
    for round in 0..4 {
        let at = now + 1 + round * MINUTE;
        for d in [&mut phone, &mut tablet] {
            d.announce_self(at).expect("announce");
            assert!(!d.sync_contacts(at).expect("contacts"), "round {round}");
        }
        let all = &mut [&mut phone, &mut tablet, &mut bob];
        let mut moved = 0;
        for i in 0..all.len() {
            let own: Vec<String> = all[i].own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
            for j in (0..all.len()).filter(|j| *j != i) {
                let (from, to) = two(all, i, j);
                moved += carry(from, to, at);
            }
            all[i].own_mailed(&own, at).expect("mailed");
        }
        assert!(round < 3 || moved == 0, "still {moved} in the last round");
        travelled += moved;
    }
    // The limit for a removal in remove_device.rs, where a group changes its key as well.
    assert!(travelled <= 12, "{travelled} envelopes for one removal");
    assert_eq!(tablet.own_devices(now + HOUR).expect("devices").len(), 2);
    let all = &mut [&mut phone, &mut tablet, &mut bob];
    assert_silent(all, now + HOUR);
    settle(all, now + 26 * HOUR);
    assert_eq!(people(&phone), people(&tablet));
}

/// The laptop is removed while a device set up from the 24 words sends its empty snapshot. The new one
/// still gets the contacts, once from each device that stays, and the laptop gets no snapshot.
#[test]
fn a_removal_and_a_new_device_together_send_one_snapshot_each() {
    for removal_first in [true, false] {
        let (mut phone, mut laptop, mut tablet, mut bob) = three_at_rest();
        let gone = laptop.cert().device_sign_pub;
        let now = T0 + 7 * HOUR;
        let mut fresh = linked(&phone, now);
        for old in [&mut phone, &mut tablet] {
            old.announce_self(now).expect("announce");
            carry(old, &mut fresh, now + 1);
            carry(old, &mut laptop, now + 1);
        }
        phone.remove_own_device(&gone, now + 2).expect("remove");
        carry(&mut phone, &mut laptop, now + 3);
        if removal_first {
            carry(&mut phone, &mut tablet, now + 3);
        }
        fresh.announce_self(now + 4).expect("announce");
        assert!(fresh.sync_contacts(now + 4).expect("contacts"), "it knows two devices");
        for old in [&mut phone, &mut tablet] {
            carry(&mut fresh, old, now + 5);
        }
        if !removal_first {
            carry(&mut phone, &mut tablet, now + 6);
        }
        for old in [&mut phone, &mut tablet] {
            assert_eq!(old.own_devices(now + 7).expect("devices").len(), 3, "{removal_first}");
            assert!(old.sync_contacts(now + 7).expect("contacts"), "still owed: {removal_first}");
            assert!(old.due(now + 7).expect("due").iter().all(|o| o.device_sign_pub != gone));
        }
        carry(&mut phone, &mut fresh, now + 8);
        assert_eq!(people(&fresh), [(hex::encode(bob.root()), ContactState::Approved)], "{removal_first}");
        carry(&mut phone, &mut tablet, now + 8);
        carry(&mut tablet, &mut phone, now + 8);
        carry(&mut tablet, &mut fresh, now + 8);
        for d in [&mut phone, &mut tablet, &mut fresh] {
            assert!(!d.sync_contacts(now + 9).expect("contacts"), "once: {removal_first}");
        }
        let all = &mut [&mut phone, &mut tablet, &mut fresh, &mut bob];
        settle(all, now + MINUTE);
        assert_silent(all, now + HOUR);
        for d in [&phone, &tablet, &fresh] {
            assert_eq!(people(d), people(&phone), "{removal_first}");
        }
    }
}
