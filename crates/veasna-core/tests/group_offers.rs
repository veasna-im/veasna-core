//! Groups from an own device that isn't on the list (PROTOCOL §7.2.4), with envelopes carried by hand and
//! syncs run message by message.

mod common;
use common::*;
use veasna_core::{Core, Error, Event};

const TAP: i64 = T1 + 10 * HOUR;
const T2: i64 = T1 + 20 * HOUR;

/// Alice's phone, and her tablet from the 24 words. The phone approved it and gave it the groups; the
/// phone isn't on the tablet's list.
fn tapped() -> (Trip, Core) {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut tablet = linked(&phone, T1);
    introduce(&mut tablet, &mut phone, T1 + 1);
    settle_groups(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], T1 + MINUTE);
    phone.approve_for_groups(&[key(&tablet)], TAP).expect("approve");
    carry(&mut phone, &mut tablet, TAP + 1);
    sync_all(&mut phone, &mut tablet, TAP + 2);
    settle_groups(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], TAP + MINUTE);
    (Trip { phone, bob, chan, uid }, tablet)
}

/// The devices the app would ask about.
fn asked(of: &Core, uid: &[u8; 32]) -> Vec<String> {
    let q = of.group_question(uid).expect("question");
    q.map(|q| q.devices.into_iter().filter(|d| !d.said_no).map(|d| d.device_hex).collect())
        .unwrap_or_default()
}

fn hex_of(d: &Core) -> String {
    hex::encode(key(d))
}

/// Envelopes about groups that wait in `of`, for anyone.
fn about_groups(of: &Core, now: i64) -> usize {
    let own = of.own_mail_due().expect("own");
    let due = of.due(now).expect("due").into_iter().flat_map(|o| o.envelopes);
    due.chain(own).filter(|e| e.group_epoch.is_some() || e.kind == "group_event").count()
}

#[test]
fn after_the_yes_the_first_message_reaches_everyone() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut tablet) = tapped();
    assert_eq!(group_texts(&tablet, &uid), group_texts(&phone, &uid));
    assert_eq!(asked(&tablet, &uid), [hex_of(&phone)]);
    assert!(matches!(tablet.send_text(&uid, "hi", None, T2), Err(Error::AskAboutDevices(_))));
    tablet.answer_group_device(&key(&phone), true, T2).expect("yes");
    assert!(asked(&tablet, &uid).is_empty());
    tablet.send_text(&uid, "hi", None, T2 + 1).expect("send");
    settle_groups(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], T2 + 2);
    for d in [&phone, &bob, &chan] {
        assert!(group_texts(d, &uid).contains(&"hi".to_string()), "{}", d.name());
    }
    // Chan isn't a contact and hears of the tablet now, so what he writes comes here too.
    chan.send_text(&uid, "welcome", None, T2 + HOUR).expect("send");
    direct(&mut chan, &mut tablet, T2 + HOUR);
    assert!(group_texts(&tablet, &uid).contains(&"welcome".to_string()));
}

#[test]
fn two_days_without_an_answer_send_nothing_about_groups() {
    let (Trip { mut phone, mut bob, uid, .. }, mut tablet) = tapped();
    for m in 0..48 * 6 {
        let now = T2 + m * 10 * MINUTE;
        tablet.run_group_tasks(now).expect("tasks");
        tablet.send_group_reads(now).expect("reads");
        let a = sync_all(&mut tablet, &mut phone, now);
        let b = sync_all(&mut phone, &mut tablet, now + 1);
        assert!(m < 3 || (a.nothing() && b.nothing()), "round {m}: {a:?} {b:?}");
        assert_eq!(about_groups(&tablet, now), 0, "round {m}");
        if m == 100 {
            bob.send_text(&uid, "from Bob again", None, now).expect("send");
            direct(&mut bob, &mut tablet, now);
            direct(&mut bob, &mut phone, now);
            tablet.mark_read(&uid, now).expect("read");
        }
    }
    assert!(group_texts(&tablet, &uid).contains(&"from Bob again".to_string()));
    assert_eq!(asked(&tablet, &uid), [hex_of(&phone)]);
}

#[test]
fn a_change_by_a_member_answers_the_question() {
    let (Trip { mut bob, uid, .. }, mut tablet) = tapped();
    bob.update_group(&uid, Some("New name"), None, T2).expect("change");
    direct(&mut bob, &mut tablet, T2 + 1);
    assert!(asked(&tablet, &uid).is_empty());
    assert_eq!(tablet.group_at(&uid, T2).expect("group").expect("known").title, "New name");
    tablet.send_text(&uid, "hi", None, T2 + 2).expect("send");
}

/// Another own device makes a group before the one that linked this device has said whom it approved.
#[test]
fn a_linked_device_asks_nothing_once_the_one_that_linked_it_vouches() {
    let Trip { mut phone, mut bob, mut chan, .. } = trip();
    let mut desk = link_in(store(), &mut phone, T1);
    introduce(&mut desk, &mut phone, T1 + 1);
    let mut laptop = link_in(store(), &mut phone, T1 + HOUR);
    introduce(&mut laptop, &mut phone, T1 + HOUR + 1);
    settle(&mut [&mut phone, &mut desk, &mut laptop, &mut bob, &mut chan], T1 + 2 * HOUR);
    let now = T1 + 5 * HOUR;
    let g = desk.create_group("New", &[bob.root()], now).expect("group");
    let new = uid_of(&g.uid_hex);
    direct(&mut desk, &mut laptop, now + 1);
    assert_eq!(asked(&laptop, &new), [hex_of(&desk)]);
    sync_all(&mut laptop, &mut phone, now + MINUTE);
    assert!(asked(&laptop, &new).is_empty());
    laptop.send_text(&new, "hi", None, now + 2 * MINUTE).expect("send");
    direct(&mut desk, &mut bob, now + 3 * MINUTE);
    direct(&mut laptop, &mut bob, now + 3 * MINUTE);
    assert!(group_texts(&bob, &new).contains(&"hi".to_string()));
}

/// An older app on the other device knows neither the list nor the field in the sync.
#[test]
fn a_group_made_on_an_older_app_can_be_answered_too() {
    let Trip { mut phone, mut bob, mut chan, .. } = trip();
    let mut tablet = linked(&phone, T1);
    introduce(&mut tablet, &mut phone, T1 + 1);
    settle(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], T1 + MINUTE);
    let g = phone.create_group("New", &[bob.root()], T2).expect("group");
    let new = uid_of(&g.uid_hex);
    direct(&mut phone, &mut tablet, T2 + 1);
    direct(&mut phone, &mut bob, T2 + 1);
    let offer = tablet.sync_offer_to(&key(&phone), 0).expect("offer");
    let a = phone.sync_respond(&offer, 0, None, tablet.cert(), T2 + 2).expect("respond");
    assert!(a.groups.is_none());
    assert_eq!(asked(&tablet, &new), [hex_of(&phone)]);
    bob.send_text(&new, "hello", None, T2 + 3).expect("send");
    direct(&mut bob, &mut tablet, T2 + 3);
    assert_eq!(group_texts(&tablet, &new), ["hello"]);
    tablet.answer_group_device(&key(&phone), true, T2 + 4).expect("yes");
    tablet.send_text(&new, "hi", None, T2 + 5).expect("send");
    direct(&mut tablet, &mut bob, T2 + 5);
    assert_eq!(group_texts(&bob, &new), ["hello", "hi"]);
}

#[test]
fn the_app_hears_that_a_group_was_settled() {
    let (Trip { phone, uid, .. }, mut tablet) = tapped();
    tablet.take_late();
    tablet.answer_group_device(&key(&phone), true, T2).expect("yes");
    let late: Vec<Event> = tablet.take_late().into_iter().map(|l| l.event).collect();
    assert_eq!(late, [Event::GroupChanged { group_hex: hex::encode(uid) }]);
}
