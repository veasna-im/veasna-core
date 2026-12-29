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
