//! Someone I asked accepts and writes at once, and the message is here before the accept (PROTOCOL
//! §3.3): two pushes run side by side, or the accept waits for its next try while a new message goes
//! out alone. The engine confirms what it was handed, so whatever it throws away is gone for good.

mod common;

use common::*;
use veasna_core::{ContactState, Core, Event};
use veasna_proto::envelope::Envelope;

/// Alice asked Bob, and he has just accepted. She doesn't know yet.
fn accepted() -> (Core, Core) {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    ask(&mut alice, &mut bob, T0);
    bob.accept_contact(&alice.root(), T0 + 2).expect("accept");
    (alice, bob)
}

fn ask(alice: &mut Core, bob: &mut Core, at: i64) {
    let link = bob.card_link("https://relay.example.org/", &[], at).expect("link");
    alice.add_contact(&link, "hi", at).expect("add");
    carry(alice, bob, at + 1);
}

fn state(of: &Core, with: &Core) -> Option<ContactState> {
    let hex = hex::encode(with.root());
    of.contacts().expect("contacts").into_iter().find(|c| c.root_hex == hex).map(|c| c.state)
}

/// What a round of the engine sends to a new contact, after its accept, and a message.
fn write_at_once(bob: &mut Core, alice: &Core, text: &str, now: i64) -> Vec<Envelope> {
    bob.announce_pq(now).expect("key");
    bob.run_group_tasks(now).expect("what the app can do");
    bob.send_text(&alice.root(), text, None, now).expect("send");
    post(bob, alice, now + 1)
}

/// Whether `of` knows that `who`'s app can do group admins. Only a group's member list says so.
fn knows_what_app_can_do(of: &mut Core, who: &Core, now: i64) -> bool {
    let mut carol = new("Carol", T0);
    meet(of, &mut carol, now);
    let g = of.create_group("Test", &[who.root(), carol.root()], now + 10).expect("group");
    let hex = hex::encode(who.root());
    g.members.iter().find(|m| m.root_hex == hex).expect("member").supports_admin
}

#[test]
fn what_comes_before_the_accept_is_not_lost() {
    let (mut alice, mut bob) = accepted();
    let accept = post(&mut bob, &alice, T0 + 3);
    let early = write_at_once(&mut bob, &alice, "Early message", T0 + 4);
    assert!(early.iter().any(|e| e.kind == "message") && early.len() >= 3, "a message and notes");
    for e in &early {
        let _ = alice.receive(e, T0 + 6);
    }
    assert!(!has(&alice, &bob, "Early message"), "nothing shows before the accept");
    for e in &accept {
        alice.receive(e, T0 + 7).expect("accept");
    }
    assert_eq!(texts(&alice, &bob), vec!["Early message"]);
    let (_, keys) = alice.pq_status(&bob.root(), T0 + 8).expect("status");
    assert_eq!(keys, 1, "his post-quantum key");
    assert!(knows_what_app_can_do(&mut alice, &bob, T0 + 9), "what his app can do");
}

/// An app from before this was fixed takes nothing but the accept until it has the accept, and
/// confirms all of it. Gives the kinds it would have thrown away.
fn older_app_takes(alice: &mut Core, bob: &Core, mail: &[Envelope], now: i64) -> Vec<String> {
    let mut lost = Vec::new();
    for e in mail {
        let _ = alice.receive(e, now);
        if state(alice, bob) != Some(ContactState::Approved) {
            lost.push(e.kind.clone());
        }
    }
    lost
}

#[test]
fn an_older_app_gets_the_accept_first() {
    let (mut alice, mut bob) = accepted();
    // Alice is away: the accept waits for its next try.
    for o in bob.due(T0 + 3).expect("due") {
        let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
        bob.retry_later(&o.device_sign_pub, &ids, T0 + 3).expect("later");
    }
    // She is back just when he writes.
    let mail = write_at_once(&mut bob, &alice, "Early message", T0 + 4);
    let lost = older_app_takes(&mut alice, &bob, &mail, T0 + 6);
    assert!(lost.is_empty(), "confirmed and thrown away: {lost:?}");
    assert_eq!(texts(&alice, &bob), vec!["Early message"]);
    assert!(bob.messages(&alice.root(), 1).expect("m")[0].delivered);
}

fn receive_all(to: &mut Core, mail: &[Envelope], now: i64) -> Vec<Event> {
    mail.iter().map(|e| to.receive(e, now).expect("receive")).collect()
}

/// The messages that came out of waiting since the last call: what the app shows and notifies.
fn late_messages(of: &mut Core) -> usize {
    of.take_late().iter().filter(|l| matches!(l.event, Event::MessageAdded { .. })).count()
}

fn accepts(events: &[Event]) -> usize {
    events.iter().filter(|e| matches!(e, Event::ContactAccepted { .. })).count()
}

#[test]
fn nothing_shows_or_leaves_before_the_accept() {
    let (mut alice, mut bob) = accepted();
    let accept = post(&mut bob, &alice, T0 + 3);
    let early = write_at_once(&mut bob, &alice, "Early message", T0 + 4);
    let queued = |c: &Core| c.waiting(T0 + 6).expect("waiting").len();
    let before = queued(&alice);
    for _ in 0..3 {
        let events = receive_all(&mut alice, &early, T0 + 6);
        assert!(events.iter().all(|e| matches!(e, Event::Ignored | Event::Duplicate)), "{events:?}");
    }
    assert_eq!(queued(&alice), before, "keeping it answers nothing");
    assert_eq!(state(&alice, &bob), Some(ContactState::RequestedOut));
    assert!(texts(&alice, &bob).is_empty() && alice.take_late().is_empty());

    assert_eq!(accepts(&receive_all(&mut alice, &accept, T0 + 7)), 1);
    assert_eq!(late_messages(&mut alice), 1, "one for the app and the delivery report");
    assert!(alice.take_late().is_empty());
}

#[test]
fn a_late_second_accept_and_a_restart_take_nothing_twice() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("a.db").to_string_lossy().to_string();
    let open = || veasna_core::Store::open(&file, &[7; 32]).expect("store");
    let mut alice = Core::create(open(), "Alice", T0).expect("alice");
    let mut bob = new("Bob", T0);
    ask(&mut alice, &mut bob, T0);
    bob.accept_contact(&alice.root(), T0 + 2).expect("accept");
    let accept = post(&mut bob, &alice, T0 + 3);
    let early = write_at_once(&mut bob, &alice, "Early message", T0 + 4);
    receive_all(&mut alice, &early, T0 + 6);

    alice.close().expect("close");
    let mut alice = Core::load(open()).expect("load");
    receive_all(&mut alice, &early, T0 + 7);
    // No accept for hours: she asks again, and he answers again.
    alice.sync_contacts(T0 + 2 * HOUR).expect("round");
    assert_eq!(alice.resend_requests(T0 + 2 * HOUR).expect("again"), 1);
    carry(&mut alice, &mut bob, T0 + 2 * HOUR + 1);
    let second = post(&mut bob, &alice, T0 + 2 * HOUR + 2);
    assert!(!second.is_empty(), "a request from a contact gets a fresh accept");
    assert_eq!(accepts(&receive_all(&mut alice, &second, T0 + 2 * HOUR + 3)), 1);
    assert_eq!(late_messages(&mut alice), 1);
    // The first one, late.
    assert_eq!(accepts(&receive_all(&mut alice, &accept, T0 + 3 * HOUR)), 0);

    alice.close().expect("close");
    let mut alice = Core::load(open()).expect("load");
    for e in early.iter().chain(&accept).chain(&second) {
        assert_eq!(alice.receive(e, T0 + 4 * HOUR).expect("again"), Event::Duplicate);
    }
    // `settle` fails when they are still sending after 20 rounds.
    settle(&mut [&mut alice, &mut bob], T0 + 5 * HOUR);
    assert_eq!(texts(&alice, &bob), vec!["Early message"]);
    assert!(alice.take_late().is_empty(), "nothing is shown twice");
}

#[test]
fn both_ask_at_the_same_time() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    let (to_a, to_b) = (
        alice.card_link("https://relay.example.org/", &[], T0).expect("link"),
        bob.card_link("https://relay.example.org/", &[], T0).expect("link"),
    );
    alice.add_contact(&to_b, "", T0).expect("ask");
    bob.add_contact(&to_a, "", T0).expect("ask");
    let from_bob = post(&mut bob, &alice, T0 + 1);
    let from_alice = post(&mut alice, &bob, T0 + 1);
    // Bob has her request first, so they are contacts for him, and he writes.
    assert_eq!(accepts(&receive_all(&mut bob, &from_alice, T0 + 2)), 1);
    let answer = post(&mut bob, &alice, T0 + 3);
    let early = write_at_once(&mut bob, &alice, "Early message", T0 + 4);
    receive_all(&mut alice, &early, T0 + 6);
    assert!(texts(&alice, &bob).is_empty());
    // His request says yes as well; the accept comes after it.
    let mut events = receive_all(&mut alice, &from_bob, T0 + 7);
    events.extend(receive_all(&mut alice, &answer, T0 + 8));
    assert_eq!(accepts(&events), 1, "{events:?}");
    assert_eq!(late_messages(&mut alice), 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    assert_eq!(texts(&alice, &bob), vec!["Early message"]);
    assert!(texts(&bob, &alice) == vec!["Early message"] && bob.take_late().is_empty());
}

#[test]
fn only_the_person_i_asked() {
    let (mut alice, _) = accepted();
    let link = alice.card_link("https://relay.example.org/", &[], T0).expect("link");
    let mut mallory = new("Mallory", T0);
    mallory.add_paired(&link, T0 + 3).expect("she takes Alice for a contact");
    mallory.send_text(&alice.root(), "buy this", None, T0 + 4).expect("send");
    let mail = post(&mut mallory, &alice, T0 + 5);
    let (text, rest): (Vec<_>, Vec<_>) = mail.into_iter().partition(|e| e.kind == "message");
    assert!(alice.receive(&text[0], T0 + 6).is_err(), "a stranger");
    for e in &rest {
        let _ = alice.receive(e, T0 + 7);
    }
    assert_eq!(state(&alice, &mallory), Some(ContactState::RequestedIn));
    assert!(alice.receive(&text[0], T0 + 8).is_err(), "someone who asked me");
    alice.accept_contact(&mallory.root(), T0 + 9).expect("accept");
    assert!(texts(&alice, &mallory).is_empty() && alice.take_late().is_empty());
}

#[test]
fn a_block_drops_what_waited() {
    let (mut alice, mut bob) = accepted();
    post(&mut bob, &alice, T0 + 3);
    let early = write_at_once(&mut bob, &alice, "Early message", T0 + 4);
    receive_all(&mut alice, &early, T0 + 6);
    alice.block(&bob.root(), T0 + 7).expect("block");
    alice.unblock(&bob.root(), T0 + 8).expect("unblock");
    ask(&mut alice, &mut bob, T0 + HOUR);
    carry(&mut bob, &mut alice, T0 + HOUR + 2);
    assert_eq!(state(&alice, &bob), Some(ContactState::Approved));
    assert!(texts(&alice, &bob).is_empty() && late_messages(&mut alice) == 0);
}

#[test]
fn both_of_my_devices_end_up_with_it() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    ask(&mut phone, &mut bob, T0);
    let mut laptop = linked(&phone, T0 + MINUTE);
    laptop.announce_self(T0 + MINUTE).expect("announce");
    for e in laptop.own_mail_due().expect("mail") {
        phone.receive(&e, T0 + MINUTE + 1).expect("phone");
        bob.receive(&e, T0 + MINUTE + 1).expect("bob");
    }
    phone.sync_contacts(T0 + 2 * MINUTE).expect("contacts");
    carry(&mut phone, &mut laptop, T0 + 2 * MINUTE + 1);
    assert_eq!(state(&laptop, &bob), Some(ContactState::RequestedOut));

    let at = T0 + 3 * MINUTE;
    bob.accept_contact(&phone.root(), at).expect("accept");
    let accept = [post(&mut bob, &phone, at + 1), post(&mut bob, &laptop, at + 1)];
    bob.send_text(&phone.root(), "Early message", None, at + 2).expect("send");
    let early = [post(&mut bob, &phone, at + 3), post(&mut bob, &laptop, at + 3)];
    for (i, dev) in [&mut phone, &mut laptop].into_iter().enumerate() {
        receive_all(dev, &early[i], at + 4);
        assert!(texts(dev, &bob).is_empty());
        receive_all(dev, &accept[i], at + 5);
        assert_eq!(texts(dev, &bob), vec!["Early message"]);
        assert_eq!(late_messages(dev), 1);
    }
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + HOUR);
    sync(&mut laptop, &mut phone, T0 + 2 * HOUR);
    assert_quiet(&mut laptop, &mut phone, T0 + 3 * HOUR);
    for dev in [&mut phone, &mut laptop] {
        assert_eq!(texts(dev, &bob), vec!["Early message"]);
        assert_eq!(late_messages(dev), 0);
    }
}

/// Everything `from` would push to `to` now, as one try that fails.
fn fail(from: &mut Core, to: &Core, now: i64) -> Vec<Envelope> {
    let mut tried = Vec::new();
    for o in from.due(now).expect("due") {
        if o.device_sign_pub == to.cert().device_sign_pub {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            from.retry_later(&o.device_sign_pub, &ids, now).expect("later");
            from.retry_rest_later(&o.device_sign_pub, now).expect("later");
            tried.extend(o.envelopes);
        }
    }
    tried
}

#[test]
fn the_accept_goes_first_until_it_is_confirmed() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("b.db").to_string_lossy().to_string();
    let open = || veasna_core::Store::open(&file, &[7; 32]).expect("store");
    let (mut alice, mut bob) = (new("Alice", T0), Core::create(open(), "Bob", T0).expect("bob"));
    ask(&mut alice, &mut bob, T0);
    bob.accept_contact(&alice.root(), T0 + 2).expect("accept");
    let accept = fail(&mut bob, &alice, T0 + 3)[0].id.clone();
    assert!(bob.due(T0 + 4).expect("due").is_empty(), "a failed try waits");

    bob.close().expect("close");
    let mut bob = Core::load(open()).expect("load");
    for n in 0..3 {
        let at = T0 + 4 + n * 2;
        bob.send_text(&alice.root(), &format!("message {n}"), None, at).expect("send");
        let tried = fail(&mut bob, &alice, at + 1);
        assert_eq!(tried[0].id, accept, "it goes along with new mail");
        assert_eq!(tried.len(), 2, "and what waits for its own next try doesn't");
        assert!(bob.due(at + 1).expect("due").is_empty(), "one message, one try");
    }

    // More than one push can carry: one group, so nothing goes beside the accept.
    for n in 0..600 {
        bob.send_text(&alice.root(), "more", None, T0 + 100 + n).expect("send");
    }
    let due = bob.due(T0 + HOUR).expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!((due[0].envelopes[0].id.as_str(), due[0].envelopes.len()), (accept.as_str(), 500));
    let dev = alice.cert().device_sign_pub;
    bob.delivered(&dev, std::slice::from_ref(&accept)).expect("confirmed");
    assert_eq!(bob.due(T0 + HOUR).expect("due").len(), 2, "as always after that");
}

#[test]
fn a_mailbox_holds_the_accept_first_and_no_push_overtakes_it() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    let box_at_relay = veasna_proto::mailbox::MailboxAddr {
        relay_url: "https://relay.example.org/".into(),
        endpoint_id_hex: "ab".repeat(32),
    };
    alice.set_own_mailboxes(&[box_at_relay], T0).expect("mailbox");
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    // Alice took Bob out of her contacts and asks once more, while he has something for her.
    let t = T0 + HOUR;
    bob.send_text(&alice.root(), "older", None, t).expect("send");
    alice.block(&bob.root(), t).expect("block");
    alice.unblock(&bob.root(), t + 1).expect("unblock");
    ask(&mut alice, &mut bob, t + 2);
    fail(&mut bob, &alice, t + 5);
    let mail = bob.due_for_mailbox(t + 6).expect("mail").remove(0);
    let accept = bob.due(t + 2 * HOUR).expect("due")[0].envelopes[0].id.clone();
    assert_eq!(mail.envelopes[0].id, accept);
    assert!(mail.envelopes.iter().any(|e| e.kind == "message"));

    let ids: Vec<String> = mail.envelopes.iter().map(|e| e.id.clone()).collect();
    bob.mailboxed(&alice.root(), &ids).expect("left there");
    assert!(bob.due_for_mailbox(t + 7).expect("mail").is_empty(), "left there once");
    bob.send_text(&alice.root(), "newer", None, t + 8).expect("send");
    let due = bob.due(t + 9).expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].envelopes[0].id, accept, "a push brings it along");

    // A device that is gone for good isn't dialled more often than for other mail.
    let mut at = t + 10;
    for _ in 0..12 {
        at += HOUR;
        assert_eq!(fail(&mut bob, &alice, at)[0].id, accept);
    }
    assert!(bob.due(at + HOUR - 1).expect("due").is_empty(), "once an hour");
    assert_eq!(bob.due(at + HOUR).expect("due").len(), 1);
}

#[test]
fn a_file_waits_until_the_accept_is_confirmed() {
    let (alice, mut bob) = accepted();
    bob.send_file(&alice.root(), b"a file", "a.txt", "", T0 + 3).expect("send");
    let tried = fail(&mut bob, &alice, T0 + 4);
    assert!(tried.iter().all(|e| e.kind != "message"));
    assert!(bob.due(T0 + 5).expect("due").is_empty(), "it doesn't start the push again at once");
    let t = T0 + MINUTE;
    assert!(post(&mut bob, &alice, t).iter().all(|e| e.kind != "message"));
    assert_eq!(post(&mut bob, &alice, t + 1).iter().filter(|e| e.kind == "message").count(), 1);
}
