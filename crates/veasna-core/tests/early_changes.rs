//! Edits, deletes and reactions in any order (PROTOCOL §4.5): one may arrive before its message,
//! or an older edit after a newer one. Every device has to end up showing the same.

mod common;

use common::*;
use veasna_core::{Core, Event};
use veasna_proto::envelope::Envelope;

/// Alice, and what Bob sent her: a message, two edits, a second message with its delete.
fn mail() -> (Core, Core, Vec<Envelope>) {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    let (a, at) = (alice.root(), T0 + HOUR);
    let text = bob.send_text(&a, "first", None, at).expect("send");
    bob.edit_text(&a, &text.env_id, "second", at + 1).expect("edit");
    bob.edit_text(&a, &text.env_id, "third", at + 2).expect("edit");
    bob.react(&a, &text.env_id, "👍", at + 3).expect("react");
    bob.react(&a, &text.env_id, "🎉", at + 4).expect("react");
    let oops = bob.send_text(&a, "oops", None, at + 5).expect("send");
    bob.delete_message(&a, &oops.env_id, at + 6).expect("delete");
    let mail = post(&mut bob, &alice, at + 7);
    assert_eq!(mail.len(), 7);
    (alice, bob, mail)
}

/// What a chat shows: text, edited, deleted and reactions of each message.
fn shown(of: &Core, with: &Core) -> Vec<(String, bool, bool, Vec<String>)> {
    let list = of.messages(&with.root(), 50).expect("messages");
    list.into_iter()
        .map(|m| (m.text, m.edited, m.deleted, m.reactions.into_iter().map(|r| r.0).collect()))
        .collect()
}

fn expected() -> Vec<(String, bool, bool, Vec<String>)> {
    vec![("third".into(), true, false, vec!["🎉".into()]), (String::new(), false, true, vec![])]
}

#[test]
fn a_change_that_comes_before_its_message_counts() {
    let (mut alice, bob, mail) = mail();
    for e in mail.iter().rev() {
        alice.receive(e, T0 + 2 * HOUR).expect("receive");
    }
    assert_eq!(shown(&alice, &bob), expected());
    assert_eq!(alice.contacts().expect("contacts")[0].unread, 1, "the deleted one isn't unread");
}

#[test]
fn an_older_edit_does_not_replace_a_newer_one() {
    let (mut alice, bob, mail) = mail();
    for i in [0, 2, 1, 4, 3, 5, 6] {
        alice.receive(&mail[i], T0 + 2 * HOUR).expect("receive");
    }
    assert_eq!(shown(&alice, &bob), expected());
}

#[test]
fn every_order_ends_the_same() {
    let (_, _, all) = mail();
    for start in 0..all.len() {
        for step in 1..all.len() {
            // Seven items: each start and step walks all of them in another order.
            let (mut alice, bob, mail) = mail();
            for i in 0..mail.len() {
                alice.receive(&mail[(start + i * step) % mail.len()], T0 + 2 * HOUR).expect("receive");
            }
            assert_eq!(shown(&alice, &bob), expected(), "start {start}, step {step}");
        }
    }
}

#[test]
fn only_the_author_changes_a_message_also_when_the_change_comes_first() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    let mut laptop = linked(&alice, T0 + HOUR);
    settle(&mut [&mut alice, &mut bob, &mut laptop], T0 + HOUR + MINUTE);
    let at = T0 + 2 * HOUR;
    let mine = alice.send_text(&bob.root(), "mine", None, at).expect("send");
    carry(&mut alice, &mut bob, at + 1);
    // Bob's app tries to change Alice's words. Her laptop gets that before the message itself.
    bob.edit_text(&alice.root(), &mine.env_id, "not mine", at + 2).expect("edit");
    bob.delete_message(&alice.root(), &mine.env_id, at + 3).expect("delete");
    carry(&mut bob, &mut laptop, at + 4);
    carry(&mut alice, &mut laptop, at + 5);
    assert_eq!(shown(&laptop, &bob), vec![("mine".into(), false, false, vec![])]);
}

#[test]
fn own_devices_agree_and_go_quiet() {
    let (mut alice, mut bob, mail) = mail();
    for e in mail.iter().rev() {
        alice.receive(e, T0 + 2 * HOUR).expect("receive");
    }
    let mut laptop = linked(&alice, T0 + 3 * HOUR);
    settle(&mut [&mut alice, &mut laptop, &mut bob], T0 + 3 * HOUR + MINUTE);
    sync(&mut laptop, &mut alice, T0 + 4 * HOUR);
    assert_eq!(shown(&laptop, &bob), expected());
    assert_quiet(&mut laptop, &mut alice, T0 + 5 * HOUR);
}

#[test]
fn a_reaction_taken_back_stays_away_when_an_older_one_comes_late() {
    let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut alice, &mut bob, T0 + 1);
    settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
    let (a, at) = (alice.root(), T0 + HOUR);
    let m = bob.send_text(&a, "hi", None, at).expect("send");
    bob.react(&a, &m.env_id, "👍", at + 1).expect("react");
    bob.react(&a, &m.env_id, "", at + 2).expect("take back");
    let mail = post(&mut bob, &alice, at + 3);
    for i in [0, 2, 1] {
        alice.receive(&mail[i], at + 4).expect("receive");
    }
    assert_eq!(shown(&alice, &bob), vec![("hi".into(), false, false, vec![])]);
}

#[test]
fn a_delete_wins_over_an_edit_in_every_order() {
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        for delete_first in [false, true] {
            let (mut alice, mut bob) = (new("Alice", T0), new("Bob", T0));
            meet(&mut alice, &mut bob, T0 + 1);
            settle(&mut [&mut alice, &mut bob], T0 + MINUTE);
            let (a, at) = (alice.root(), T0 + HOUR);
            let m = bob.send_text(&a, "oops", None, at).expect("send");
            if delete_first {
                bob.delete_message(&a, &m.env_id, at + 1).expect("delete");
                // The app offers no edit now, but another device of Bob's may have sent one.
                let _ = bob.edit_text(&a, &m.env_id, "edited", at + 2);
            } else {
                bob.edit_text(&a, &m.env_id, "edited", at + 1).expect("edit");
                bob.delete_message(&a, &m.env_id, at + 2).expect("delete");
            }
            let mail = post(&mut bob, &alice, at + 3);
            for i in order.into_iter().filter(|i| *i < mail.len()) {
                alice.receive(&mail[i], at + 4).expect("receive");
            }
            let all = alice.messages(&bob.root(), 9).expect("messages");
            assert_eq!(all.len(), 1);
            assert!(all[0].deleted && all[0].text.is_empty(), "{order:?} {delete_first}");
        }
    }
}

#[test]
fn a_restart_or_another_sync_applies_and_sends_nothing_twice() {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("a.db").to_string_lossy().to_string();
    let open = || veasna_core::Store::open(&file, &[7; 32]).expect("store");
    let mut alice = Core::create(open(), "Alice", T0).expect("account");
    let mut bob = new("Bob", T0);
    meet(&mut alice, &mut bob, T0 + 1);
    let mut laptop = linked(&alice, T0 + 2);
    settle(&mut [&mut alice, &mut bob, &mut laptop], T0 + MINUTE);
    let (a, at) = (alice.root(), T0 + HOUR);
    let m = bob.send_text(&a, "first", None, at).expect("send");
    bob.edit_text(&a, &m.env_id, "second", at + 1).expect("edit");
    bob.react(&a, &m.env_id, "👍", at + 2).expect("react");
    let mail = post(&mut bob, &alice, at + 3);
    alice.receive(&mail[2], at + 4).expect("reaction");
    alice.receive(&mail[1], at + 4).expect("edit");
    let queued = alice.waiting(at + 4).expect("waiting").len();

    // The edit and the reaction wait over the restart.
    alice.close().expect("close");
    let mut alice = Core::load(open()).expect("load");
    alice.receive(&mail[0], at + 5).expect("message");
    let want = vec![("second".to_string(), true, false, vec!["👍".to_string()])];
    assert_eq!(shown(&alice, &bob), want);

    // Again after another restart: everything is a duplicate, and nothing goes out for it.
    alice.close().expect("close");
    let mut alice = Core::load(open()).expect("load");
    for e in &mail {
        assert_eq!(alice.receive(e, at + 6).expect("again"), Event::Duplicate);
    }
    assert_eq!(alice.waiting(at + 6).expect("waiting").len(), queued);
    assert_eq!(shown(&alice, &bob), want);
    sync(&mut laptop, &mut alice, at + HOUR);
    assert_eq!(shown(&laptop, &bob), want);
    assert_quiet(&mut laptop, &mut alice, at + 2 * HOUR);
    settle(&mut [&mut alice, &mut laptop, &mut bob], at + 4 * HOUR);
    assert_eq!(shown(&alice, &bob), want);
}
