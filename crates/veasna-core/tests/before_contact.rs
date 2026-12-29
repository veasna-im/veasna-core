//! Mail for a device that doesn't know the contact yet (PROTOCOL §7.1): a newly linked device, or
//! one whose account just got a new contact on another device. Taking mail from the own relay
//! mailbox clears it there (§9.2), so a device that threw it away would lose it for good.

mod common;

use common::*;
use veasna_core::{Core, Event};
use veasna_proto::envelope::Envelope;

/// Alice's phone and Bob; a laptop Bob's device already knows, but which knows no contact.
fn laptop_without_contacts() -> (Core, Core, Core) {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    settle(&mut [&mut phone, &mut bob], T0 + MINUTE);
    let mut laptop = linked(&phone, T0 + HOUR);
    laptop.announce_self(T0 + HOUR).expect("announce");
    let cert = laptop.own_mail_due().expect("mail");
    for e in &cert {
        phone.receive(e, T0 + HOUR + 1).expect("phone");
        bob.receive(e, T0 + HOUR + 1).expect("bob");
    }
    (phone, laptop, bob)
}

/// The phone's contacts reach the laptop.
fn give_contacts(phone: &mut Core, laptop: &mut Core, now: i64) {
    phone.sync_contacts(now).expect("contacts");
    carry(phone, laptop, now + 1);
    laptop.sync_contacts(now + 2).expect("round");
}

fn messages_only(mail: Vec<Envelope>) -> Vec<Envelope> {
    mail.into_iter().filter(|e| e.kind == "message").collect()
}

#[test]
fn a_message_that_comes_before_its_contact_is_not_lost() {
    let (mut phone, mut laptop, mut bob) = laptop_without_contacts();
    bob.send_text(&phone.root(), "too early", None, T0 + 2 * HOUR).expect("send");
    let mail = messages_only(post(&mut bob, &laptop, T0 + 2 * HOUR + 1));
    assert_eq!(mail.len(), 1);
    // Nothing may show before the account's own list says Bob is a contact.
    let _ = laptop.receive(&mail[0], T0 + 2 * HOUR + 2);
    assert!(!has(&laptop, &bob, "too early"));
    give_contacts(&mut phone, &mut laptop, T0 + 3 * HOUR);
    assert!(has(&laptop, &bob, "too early"));
}

#[test]
fn what_another_own_device_wrote_to_a_new_contact_is_not_lost() {
    let (mut phone, mut laptop, bob) = laptop_without_contacts();
    phone.send_text(&bob.root(), "hello Bob", None, T0 + 2 * HOUR).expect("send");
    let mail = messages_only(post(&mut phone, &laptop, T0 + 2 * HOUR + 1));
    assert_eq!(mail.len(), 1);
    let _ = laptop.receive(&mail[0], T0 + 2 * HOUR + 2);
    give_contacts(&mut phone, &mut laptop, T0 + 3 * HOUR);
    assert!(has(&laptop, &bob, "hello Bob"));
}

#[test]
fn a_stranger_stays_a_stranger() {
    let (mut phone, mut laptop, _) = laptop_without_contacts();
    // Mallory knows Alice's card, thinks of her as a contact, and writes.
    let mut mallory = new("Mallory", T0);
    let link = laptop.card_link("https://relay.example.org/", &[], T0).expect("link");
    mallory.add_paired(&link, T0 + 1).expect("paired");
    mallory.send_text(&phone.root(), "buy this", None, T0 + 2 * HOUR).expect("send");
    for e in messages_only(post(&mut mallory, &laptop, T0 + 2 * HOUR + 1)) {
        let ev = laptop.receive(&e, T0 + 2 * HOUR + 2);
        assert!(!matches!(ev, Ok(Event::MessageAdded { .. })), "{ev:?}");
    }
    give_contacts(&mut phone, &mut laptop, T0 + 3 * HOUR);
    assert!(texts(&laptop, &mallory).is_empty());
    assert_eq!(laptop.contacts().expect("contacts").len(), 1, "only Bob");
}

#[test]
fn what_waited_causes_no_extra_traffic() {
    let (mut phone, mut laptop, mut bob) = laptop_without_contacts();
    bob.send_text(&phone.root(), "too early", None, T0 + 2 * HOUR).expect("send");
    let mail = messages_only(post(&mut bob, &laptop, T0 + 2 * HOUR + 1));
    let queued = |c: &Core| c.waiting(T0 + 2 * HOUR + 3).expect("waiting").len();
    let before = queued(&laptop);
    for _ in 0..3 {
        let _ = laptop.receive(&mail[0], T0 + 2 * HOUR + 2);
    }
    assert_eq!(queued(&laptop), before, "holding mail sends nothing");
    // `settle` fails when the devices are still sending after 20 rounds.
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 3 * HOUR);
    assert_eq!(texts(&laptop, &bob), vec!["too early"]);
    sync(&mut laptop, &mut phone, T0 + 4 * HOUR);
    assert_quiet(&mut laptop, &mut phone, T0 + 5 * HOUR);
    assert_eq!(texts(&laptop, &bob), vec!["too early"], "once");
    assert_eq!(laptop.take_late().len(), 1, "one event for the app");
    assert!(laptop.take_late().is_empty());
}

#[test]
fn a_blocked_person_does_not_get_in_by_waiting() {
    let (mut phone, mut laptop, mut bob) = laptop_without_contacts();
    bob.send_text(&phone.root(), "too early", None, T0 + 2 * HOUR).expect("send");
    for e in messages_only(post(&mut bob, &laptop, T0 + 2 * HOUR + 1)) {
        let _ = laptop.receive(&e, T0 + 2 * HOUR + 2);
    }
    phone.block(&bob.root(), T0 + 2 * HOUR + 3).expect("block");
    give_contacts(&mut phone, &mut laptop, T0 + 3 * HOUR);
    assert!(texts(&laptop, &bob).is_empty());
    assert!(laptop.take_late().is_empty());
}

#[test]
fn a_contact_made_elsewhere_later_comes_in_with_the_history() {
    let (mut phone, mut laptop, mut bob) = laptop_without_contacts();
    give_contacts(&mut phone, &mut laptop, T0 + 2 * HOUR);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 3 * HOUR);
    // The laptop has its contacts. Now the phone alone gets a new one, who writes to both.
    let mut carol = new("Carol", T0);
    meet(&mut phone, &mut carol, T0 + 5 * HOUR);
    laptop.announce_self(T0 + 7 * HOUR).expect("announce");
    for e in laptop.own_mail_due().expect("mail") {
        carol.receive(&e, T0 + 7 * HOUR).expect("carol");
    }
    carol.send_text(&phone.root(), "hi both", None, T0 + 8 * HOUR).expect("send");
    let early = messages_only(post(&mut carol, &laptop, T0 + 8 * HOUR + 1));
    carry(&mut carol, &mut phone, T0 + 8 * HOUR + 1);
    for e in &early {
        assert!(laptop.receive(e, T0 + 8 * HOUR + 2).is_err(), "nobody unknown waits any more");
    }
    settle(&mut [&mut phone, &mut laptop], T0 + 9 * HOUR);
    sync(&mut laptop, &mut phone, T0 + 10 * HOUR);
    assert_eq!(texts(&laptop, &carol), vec!["hi both"]);
    assert_quiet(&mut laptop, &mut phone, T0 + 11 * HOUR);
}

#[test]
fn a_restart_or_another_sync_takes_nothing_twice() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("l.db").to_string_lossy().to_string();
    let open = || veasna_core::Store::open(&file, &[7; 32]).expect("store");
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    settle(&mut [&mut phone, &mut bob], T0 + MINUTE);
    let mut laptop = Core::restore(open(), &phone.phrase(), "Alice", T0 + HOUR).expect("laptop");
    laptop.announce_self(T0 + HOUR).expect("announce");
    for e in laptop.own_mail_due().expect("mail") {
        phone.receive(&e, T0 + HOUR + 1).expect("phone");
        bob.receive(&e, T0 + HOUR + 1).expect("bob");
    }
    bob.send_text(&phone.root(), "too early", None, T0 + 2 * HOUR).expect("send");
    let mail = messages_only(post(&mut bob, &laptop, T0 + 2 * HOUR + 1));
    carry(&mut bob, &mut phone, T0 + 2 * HOUR + 1);
    laptop.receive(&mail[0], T0 + 2 * HOUR + 2).expect("waits");

    laptop.close().expect("close");
    let mut laptop = Core::load(open()).expect("load");
    laptop.receive(&mail[0], T0 + 2 * HOUR + 3).expect("waits, once");
    give_contacts(&mut phone, &mut laptop, T0 + 3 * HOUR);
    assert_eq!(texts(&laptop, &bob), vec!["too early"]);
    assert_eq!(laptop.take_late().len(), 1);

    laptop.close().expect("close");
    let mut laptop = Core::load(open()).expect("load");
    assert_eq!(laptop.receive(&mail[0], T0 + 4 * HOUR).expect("again"), Event::Duplicate);
    give_contacts(&mut phone, &mut laptop, T0 + 4 * HOUR);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 5 * HOUR);
    sync(&mut laptop, &mut phone, T0 + 6 * HOUR);
    assert_quiet(&mut laptop, &mut phone, T0 + 7 * HOUR);
    assert_eq!(texts(&laptop, &bob), vec!["too early"]);
    assert!(laptop.take_late().is_empty(), "no second event");
}
