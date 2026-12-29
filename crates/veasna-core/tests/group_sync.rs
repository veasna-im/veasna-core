//! Groups on a new device of the account (PROTOCOL §7.2.1), with envelopes carried by hand and
//! syncs run message by message, once over a real connection.

mod common;
use common::*;
use std::collections::BTreeSet;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Event, Store};
use veasna_proto::envelope::Envelope;
use veasna_proto::frames::Message;
use veasna_proto::group_sync::{GroupPart, GroupRead};

const DAY: i64 = 24 * HOUR;

/// Links another device of the account, which gets the contacts from `old`.
fn link(old: &mut Core, at: i64) -> Core {
    let mut d = linked(old, at);
    introduce(&mut d, old, at + 1);
    d
}

fn title(of: &Core, uid: &[u8; 32]) -> Option<String> {
    of.group_at(uid, T1).expect("group").map(|g| g.title)
}

#[test]
fn a_new_device_gets_the_group_and_its_older_messages() {
    let Trip { mut phone, mut bob, chan, uid } = trip();
    let find = |c: &Core, text: &str| {
        c.messages(&uid, 100).expect("m").into_iter().find(|m| m.text == text).expect("there").env_id
    };
    let (first, alices) = (find(&bob, "from Bob"), find(&phone, "from Alice"));
    bob.edit_text(&uid, &first, "from Bob, edited", T1).expect("edit");
    let gone = bob.send_text(&uid, "a mistake", None, T1 + 1).expect("send").env_id;
    bob.delete_message(&uid, &gone, T1 + 2).expect("delete");
    bob.react(&uid, &alices, "👍", T1 + 3).expect("react");
    bob.send_file(&uid, b"map", "map.txt", "text/plain", T1 + 4).expect("file");
    for o in bob.due(T1 + 5).expect("due") {
        let for_phone = o.root == phone.root();
        for b in o.envelopes.iter().filter(|_| for_phone) {
            phone.receive(b, T1 + 5).expect("receive");
        }
    }
    let sha = phone.missing_blobs().expect("missing")[0].sha256_hex.clone();
    let data = bob.blob(&sha).expect("blob").expect("held");
    phone.store_blob(&sha, &data, T1 + 6).expect("store");
    phone.mark_read(&uid, T1 + 7).expect("read");

    let mut laptop = link(&mut phone, T1 + HOUR);
    assert_eq!(title(&laptop, &uid), None);
    // The first round only says that both take groups; the group round follows at once.
    let mut moved = Moved::default();
    assert!(sync_round(&mut laptop, &mut phone, T1 + 2 * HOUR, &mut moved));
    assert_eq!((moved.listed, moved.states), (0, 0));
    assert_eq!(title(&laptop, &uid), None);
    let moved = sync_all(&mut laptop, &mut phone, T1 + 2 * HOUR);
    assert_eq!((moved.rounds, moved.states), (2, 1), "one round, and one that finds nothing");

    let now = T1 + 2 * HOUR;
    let (new, old) = (
        laptop.group_at(&uid, now).expect("g").expect("there"),
        phone.group_at(&uid, now).expect("g").expect("there"),
    );
    assert_eq!((new.title.as_str(), new.epoch), ("Trip", old.epoch));
    assert_eq!((&new.admins, &new.owner_hex), (&old.admins, &old.owner_hex));
    let names = |g: &veasna_core::Group| {
        let mut n: Vec<_> = g.members.iter().map(|m| (m.root_hex.clone(), m.name.clone())).collect();
        n.sort();
        n
    };
    assert_eq!(names(&new), names(&old), "members, with Chan's name");
    assert_eq!(group_texts(&laptop, &uid), group_texts(&phone, &uid));
    assert!(group_texts(&laptop, &uid).contains(&"from Bob, edited".to_string()));
    assert!(!group_texts(&laptop, &uid).contains(&"a mistake".to_string()));
    let all = laptop.messages(&uid, 100).expect("m");
    let mine = all.iter().find(|m| m.text == "from Alice").expect("own message");
    assert!(mine.outgoing);
    assert_eq!(mine.reactions, vec![("👍".to_string(), hex::encode(bob.root()))]);
    let chans = all.iter().find(|m| m.text == "from Chan").expect("Chan's message");
    assert_eq!(chans.sender_hex, hex::encode(chan.root()));
    // Everything was read on the phone.
    assert_eq!(new.unread, 0);
    // The file comes from the phone.
    let missing = laptop.sync_blobs(phone.cert()).expect("missing");
    assert_eq!(missing.iter().map(|m| m.sha256_hex.as_str()).collect::<Vec<_>>(), [sha.as_str()]);
}

#[test]
fn only_what_the_phone_has_not_read_is_unread() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    bob.send_text(&uid, "newer", None, T1).expect("send");
    carry(&mut bob, &mut phone, T1 + 1);
    let mut laptop = link(&mut phone, T1 + HOUR);
    sync_all(&mut laptop, &mut phone, T1 + 2 * HOUR);
    assert_eq!(unread(&laptop, &uid, T1 + 2 * HOUR), 1);
}

#[test]
fn messages_that_came_before_the_key_open_once() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("laptop.db");
    let path = path.to_str().expect("path");
    let open = || Store::open(path, &[7; 32]).expect("store");
    let mut laptop = Core::restore(open(), &phone.phrase(), "Alice", T1).expect("laptop");
    introduce(&mut laptop, &mut phone, T1 + 1);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T1 + 10);
    // Bob knows the laptop as a contact's device and writes to it. It has no key yet.
    let at = T1 + HOUR;
    bob.send_text(&uid, "early", None, at).expect("send");
    let mail = post(&mut bob, &laptop, at + 1);
    assert!(!mail.is_empty(), "Bob sends to the laptop");
    for e in &mail {
        laptop.receive_from(e, bob.cert(), at + 1).expect("receive");
    }
    assert!(laptop.messages(&uid, 10).expect("m").is_empty());
    carry(&mut bob, &mut phone, at + 2);
    carry(&mut bob, &mut chan, at + 2);

    // The app is closed and opened between all steps.
    drop(laptop);
    let mut laptop = Core::load(open()).expect("load");
    let mut moved = Moved::default();
    while sync_round(&mut laptop, &mut phone, at + 3, &mut moved) {
        drop(laptop);
        laptop = Core::load(open()).expect("load");
        assert!(moved.rounds < 10, "{moved:?}");
    }
    let early = |c: &Core| group_texts(c, &uid).iter().filter(|t| *t == "early").count();
    assert_eq!(early(&laptop), 1);
    drop(laptop);
    let mut laptop = Core::load(open()).expect("load");
    laptop.run_group_tasks(at + 4).expect("tasks");
    // The same envelopes again: nothing new.
    for e in &mail {
        assert!(matches!(laptop.receive_from(e, bob.cert(), at + 5), Ok(Event::Duplicate | Event::Ignored)));
    }
    assert_eq!(early(&laptop), 1);
}

fn same(a: &Core, b: &Core, uid: &[u8; 32], now: i64) {
    let (x, y) =
        (a.group_at(uid, now).expect("g").expect("there"), b.group_at(uid, now).expect("g").expect("there"));
    assert_eq!((&x.title, x.epoch, &x.admins, &x.owner_hex), (&y.title, y.epoch, &y.admins, &y.owner_hex));
    assert_eq!(x.unread, y.unread);
    assert_eq!(group_texts(a, uid), group_texts(b, uid));
}

/// Nobody lists groups, gives or asks for anything during the next day.
fn quiet_for_a_day(all: &mut [&mut Core], from: i64) {
    for r in 1..24 {
        for i in 0..all.len() {
            for j in (0..all.len()).filter(|j| *j != i) {
                let (a, b) = two(all, i, j);
                let m = sync_all(a, b, from + r * HOUR);
                assert!(m.listed == 0 && m.nothing(), "hour {r}, {i} dials {j}: {m:?}");
            }
        }
    }
}

#[test]
fn two_devices_end_the_same_and_go_quiet_whoever_dials() {
    for phone_dials in [true, false] {
        let Trip { mut phone, uid, .. } = trip();
        let mut laptop = link(&mut phone, T1);
        settle(&mut [&mut phone, &mut laptop], T1 + MINUTE);
        let now = T1 + HOUR;
        let (a, b) = if phone_dials { (&mut phone, &mut laptop) } else { (&mut laptop, &mut phone) };
        sync_all(a, b, now);
        sync_all(b, a, now + 1);
        same(a, b, &uid, now);
        quiet_for_a_day(&mut [&mut *a, &mut *b], now);
        // Once a day they compare again, and find nothing.
        let m = sync_all(a, b, now + 25 * HOUR);
        assert!(m.listed == 1 && m.nothing(), "{m:?}");
        // Something new is told once.
        let m = sync_all(a, b, now + 25 * HOUR + 1);
        assert_eq!(m.listed, 0);
    }
}

#[test]
fn three_devices_end_the_same_in_every_order() {
    let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    let pairs = [(0, 1), (1, 2), (2, 0)];
    for order in orders {
        let Trip { mut phone, mut bob, uid, .. } = trip();
        let mut laptop = link(&mut phone, T1);
        let mut tablet = link(&mut phone, T1 + MINUTE);
        settle(&mut [&mut phone, &mut laptop, &mut tablet], T1 + 2 * MINUTE);
        // A message only the phone has.
        bob.send_text(&uid, "late", None, T1 + HOUR).expect("send");
        carry(&mut bob, &mut phone, T1 + HOUR + 1);
        let now = T1 + 2 * HOUR;
        let mut all = [&mut phone, &mut laptop, &mut tablet];
        for lap in 0..3 {
            for (a, b) in order.map(|i| pairs[i]) {
                let (a, b) = two(&mut all, a, b);
                sync_all(a, b, now + lap);
            }
        }
        // And back, so every device has listed its groups to both others.
        for (a, b) in pairs {
            let (b, a) = two(&mut all, b, a);
            sync_all(b, a, now + 10);
        }
        same(all[0], all[1], &uid, now);
        same(all[0], all[2], &uid, now);
        assert!(group_texts(all[2], &uid).contains(&"late".to_string()));
        quiet_for_a_day(&mut all, now);
    }
}

#[test]
fn restarts_and_repeated_syncs_change_nothing() {
    let Trip { mut phone, uid, .. } = trip();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("laptop.db");
    let path = path.to_str().expect("path");
    let open = || Store::open(path, &[7; 32]).expect("store");
    let mut laptop = Core::restore(open(), &phone.phrase(), "Alice", T1).expect("laptop");
    introduce(&mut laptop, &mut phone, T1 + 1);
    settle(&mut [&mut phone, &mut laptop], T1 + MINUTE);
    let now = T1 + HOUR;
    sync_all(&mut laptop, &mut phone, now);
    sync_all(&mut phone, &mut laptop, now + 1);
    let before = group_texts(&laptop, &uid);
    for r in 0..5 {
        drop(laptop);
        laptop = Core::load(open()).expect("load");
        let m = sync_all(&mut laptop, &mut phone, now + 2 + r);
        assert!(m.listed == 0 && m.nothing(), "{m:?}");
        assert_eq!(group_texts(&laptop, &uid), before);
    }
}

#[test]
fn a_device_that_does_not_know_the_field_gets_nothing_about_groups() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    bob.send_text(&phone.root(), "one to one", None, T1).expect("send");
    carry(&mut bob, &mut phone, T1 + 1);
    let mut old = link(&mut phone, T1 + MINUTE);
    settle(&mut [&mut phone, &mut old], T1 + 2 * MINUTE);
    let (old_cert, phone_cert) = (old.cert().clone(), phone.cert().clone());
    for r in 0..3 {
        let now = T1 + HOUR + r * DAY;
        // It dials: no field in the offer, so none in the answer.
        let offer = old.sync_offer_to(&phone_cert.device_sign_pub, 0).expect("offer");
        let a = phone.sync_respond(&offer, 0, None, &old_cert, now).expect("respond");
        assert!(a.groups.is_none() && a.envelopes.iter().all(|e| e.group_epoch.is_none()));
        assert_eq!(a.envelopes.is_empty(), r > 0, "1:1 history goes once");
        old.take_history(&a.envelopes, &phone_cert, now);
        let back = old.sync_give(&a.want, &phone_cert).expect("give");
        phone.take_history(&back, &old_cert, now);
        // The phone dials: only the marker, whatever the other device did before.
        let o = phone.sync_open(&old_cert.device_sign_pub, now + 1).expect("open");
        let mut round = o.round;
        assert!(o.groups.as_ref().is_some_and(|g| g.list.is_none() && g.states.is_empty()));
        // As an app reads it that doesn't have the field.
        let json = serde_json::to_value(Message::SyncOffer { chats: o.chats, since_ms: 0, groups: o.groups });
        let mut json = json.expect("json");
        assert_eq!(json["t"], "sync_offer");
        json.as_object_mut().expect("object").remove("groups");
        let Message::SyncOffer { chats, .. } = serde_json::from_value(json).expect("reads") else {
            panic!("offer")
        };
        let (give, want) = old.sync_answer(&chats, 0, &phone_cert).expect("answer");
        assert!(give.is_empty() && want.is_empty(), "nothing lost, nothing repeated");
        phone.sync_take_reply(&mut round, &give, None, &old_cert, now + 1).expect("take");
        let rest = phone.sync_rest(&mut round, &want, None, &old_cert, now + 1).expect("rest");
        assert!(rest.is_none());
        assert!(!phone.sync_done(&round, 0, &old_cert.device_sign_pub, now + 1).expect("done"));
    }
    assert!(has(&old, &bob, "one to one"));
    // Asked for by id, a group message isn't given either.
    let ids: Vec<String> = phone.messages(&uid, 10).expect("m").into_iter().map(|m| m.env_id).collect();
    assert!(!ids.is_empty() && phone.sync_give(&ids, &old_cert).expect("give").is_empty());
    assert_eq!(title(&old, &uid), None);
}

#[test]
fn someone_who_left_is_still_the_author() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    chan.leave_group(&uid, T1).expect("leave");
    settle_groups(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    let mut laptop = link(&mut phone, T1 + HOUR);
    sync_all(&mut laptop, &mut phone, T1 + 2 * HOUR);
    let g = laptop.group_at(&uid, T1 + 2 * HOUR).expect("g").expect("there");
    assert!(g.members.iter().all(|m| m.root_hex != hex::encode(chan.root())));
    let m = laptop.messages(&uid, 100).expect("m").into_iter().find(|m| m.text == "from Chan");
    assert_eq!(m.map(|m| m.sender_hex), Some(hex::encode(chan.root())));
}

#[test]
fn an_ended_certificate_is_judged_by_the_time_of_the_message() {
    let Trip { mut phone, bob, uid, .. } = trip();
    let now = T0 + 400 * DAY;
    assert!(now > bob.cert().expires_at_ms, "Bob's certificate has ended");
    assert!(phone.renew_cert(now).expect("renew"));
    let mut laptop = link(&mut phone, now);
    sync_all(&mut laptop, &mut phone, now + HOUR);
    assert_eq!(group_texts(&laptop, &uid), ["from Bob", "from Chan", "from Alice"]);
}

#[test]
fn what_is_refused_is_asked_for_once() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut tablet = link(&mut bob, T1);
    sync_all(&mut tablet, &mut bob, T1 + MINUTE);
    settle_groups(&mut [&mut phone, &mut bob, &mut chan, &mut tablet], T1 + 2 * MINUTE);
    let at = T1 + HOUR;
    tablet.send_text(&uid, "from the tablet", None, at).expect("send");
    settle_groups(&mut [&mut phone, &mut bob, &mut chan, &mut tablet], at + 1);
    assert!(group_texts(&phone, &uid).contains(&"from the tablet".to_string()));
    let gone = tablet.cert().device_sign_pub;
    bob.remove_own_device(&gone, at + HOUR).expect("remove");
    settle_groups(&mut [&mut phone, &mut bob, &mut chan], at + HOUR + 1);
    let mut laptop = link(&mut phone, at + 2 * HOUR);
    settle_groups(&mut [&mut phone, &mut laptop, &mut bob], at + 2 * HOUR + MINUTE);
    let now = at + 3 * HOUR;
    sync_all(&mut laptop, &mut phone, now);
    let texts = group_texts(&laptop, &uid);
    assert!(texts.contains(&"from Bob".to_string()));
    assert!(!texts.contains(&"from the tablet".to_string()));
    sync_all(&mut phone, &mut laptop, now + 1);
    // Comparing everything again brings nothing new.
    for r in 1..4 {
        let m = sync_all(&mut phone, &mut laptop, now + r * 25 * HOUR);
        assert!(m.listed == 1 && m.nothing(), "{m:?}");
        let m = sync_all(&mut laptop, &mut phone, now + r * 25 * HOUR + 1);
        assert!(m.listed == 1 && m.nothing(), "{m:?}");
    }
}

#[test]
fn a_group_that_was_left_comes_back_only_with_a_newer_key() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut laptop = link(&mut phone, T1);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T1 + MINUTE);
    sync_all(&mut laptop, &mut phone, T1 + HOUR);
    // Left on the phone; the laptop hasn't heard of it.
    phone.leave_group(&uid, T1 + 2 * HOUR).expect("leave");
    for r in 0..3 {
        let now = T1 + 3 * HOUR + r * 25 * HOUR;
        assert_eq!(sync_all(&mut laptop, &mut phone, now).states, 0);
        assert_eq!(sync_all(&mut phone, &mut laptop, now + 1).states, 0);
        assert!(phone.group_at(&uid, now).expect("g").expect("known").left);
    }
    // A device linked now doesn't get it.
    let at = T1 + 100 * HOUR;
    let mut tablet = link(&mut phone, at);
    sync_all(&mut tablet, &mut phone, at + 1);
    assert_eq!(title(&tablet, &uid), None);
    // The laptop hears of it too. Bob takes Alice in again, and only the laptop hears that.
    carry(&mut phone, &mut bob, at + 2);
    carry(&mut phone, &mut laptop, at + 2);
    assert!(laptop.group_at(&uid, at + 2).expect("g").expect("known").left);
    bob.update_group(&uid, Some("Trip 2"), Some(&[phone.root(), chan.root()]), at + 3).expect("again");
    carry(&mut bob, &mut laptop, at + 4);
    carry(&mut bob, &mut chan, at + 4);
    assert_eq!(title(&laptop, &uid).as_deref(), Some("Trip 2"));
    sync_all(&mut phone, &mut laptop, at + HOUR);
    let g = phone.group_at(&uid, at + HOUR).expect("g").expect("there");
    assert!(!g.left && g.title == "Trip 2");
}

/// The laptop missed that the group was left, and Bob took Alice in again: she is the last to join now.
/// Where that changes the order of the members, the laptop refuses Bob's change (§4.8.7). It gets the
/// group with the next sync from a device that took it.
#[test]
fn a_device_that_missed_the_leaving_catches_up_in_a_sync() {
    let t = (0..100).map(|_| trip()).find(|t| t.phone.root() < t.chan.root());
    let Trip { mut phone, mut bob, mut chan, uid } = t.expect("the roots always sort the same way");
    let mut laptop = link(&mut phone, T1);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T1 + MINUTE);
    sync_all(&mut laptop, &mut phone, T1 + HOUR);
    phone.leave_group(&uid, T1 + 2 * HOUR).expect("leave");
    let at = T1 + 3 * HOUR;
    carry(&mut phone, &mut bob, at);
    carry(&mut phone, &mut chan, at);
    // As long as nobody takes Alice in again, the laptop still shows the group: a sync says nothing of it.
    sync_all(&mut laptop, &mut phone, at + 1);
    assert!(!laptop.group_at(&uid, at + 1).expect("g").expect("known").left);

    bob.update_group(&uid, Some("Trip 2"), Some(&[phone.root(), chan.root()]), at + 2).expect("again");
    bob.send_text(&uid, "welcome back", None, at + 3).expect("send");
    for d in [&mut laptop, &mut phone, &mut chan] {
        carry(&mut bob, d, at + 4);
    }
    assert_eq!(title(&phone, &uid).as_deref(), Some("Trip 2"));
    assert_eq!(title(&laptop, &uid).as_deref(), Some("Trip"), "refused");
    assert!(!group_texts(&laptop, &uid).contains(&"welcome back".to_string()));

    // Nothing changed on the laptop, so it doesn't list its groups before a day is over. The phone does.
    sync_all(&mut laptop, &mut phone, at + HOUR);
    assert_eq!(title(&laptop, &uid).as_deref(), Some("Trip"));
    sync_all(&mut phone, &mut laptop, at + HOUR + 1);
    assert_eq!(title(&laptop, &uid).as_deref(), Some("Trip 2"));
    assert_eq!(group_texts(&laptop, &uid), group_texts(&phone, &uid));
    assert!(group_texts(&laptop, &uid).contains(&"welcome back".to_string()));
    let m = sync_all(&mut laptop, &mut phone, at + 2 * HOUR);
    assert!(m.nothing(), "{m:?}");
}

#[test]
fn a_removed_own_device_gets_nothing() {
    let Trip { mut phone, uid, .. } = trip();
    let mut laptop = link(&mut phone, T1);
    settle(&mut [&mut phone, &mut laptop], T1 + MINUTE);
    sync_all(&mut laptop, &mut phone, T1 + HOUR);
    laptop.send_text(&uid, "written later", None, T1 + HOUR + 1).expect("send");
    let cert = laptop.cert().clone();
    let o = laptop.sync_open(&phone.cert().device_sign_pub, T1 + HOUR + 2).expect("open");
    let list = o.groups.as_ref().and_then(|g| g.list.clone()).expect("the groups are listed");

    phone.remove_own_device(&cert.device_sign_pub, T1 + 2 * HOUR).expect("remove");
    let now = T1 + 2 * HOUR + 1;
    let a = phone.sync_respond(&o.chats, 0, o.groups.as_ref(), &cert, now).expect("respond");
    assert!(a.groups.is_none());
    assert!(a.want.is_empty() && a.envelopes.iter().all(|e| e.group_epoch.is_none()));
    let back = phone.sync_open(&cert.device_sign_pub, now).expect("open");
    assert!(back.groups.is_some_and(|g| g.list.is_none()));
    // Nor is anything taken from it.
    let mail: Vec<_> = laptop.due(now).expect("due").into_iter().flat_map(|o| o.envelopes).collect();
    assert!(mail.iter().any(|e| e.group_epoch.is_some()));
    let part = GroupPart {
        reads: vec![GroupRead { group_uid_hex: list[0].group_uid_hex.clone(), read_ms: now }],
        ..GroupPart::marker()
    };
    let t = phone.sync_take_rest(&mail, Some(&part), &cert, now).expect("take");
    assert_eq!((t.count, t.group_events.len()), (0, 0));
    assert!(!group_texts(&phone, &uid).contains(&"written later".to_string()));
}

fn group_notes(from: &Core, to: &Core, now: i64) -> usize {
    from.due(now)
        .expect("due")
        .iter()
        .filter(|o| o.device_sign_pub == to.cert().device_sign_pub)
        .flat_map(|o| &o.envelopes)
        .filter(|e| e.kind == "group_event")
        .count()
}

#[test]
fn members_who_are_no_contacts_hear_of_the_device_once() {
    let Trip { mut phone, bob, mut chan, uid } = trip();
    let mut laptop = link(&mut phone, T1);
    sync_all(&mut laptop, &mut phone, T1 + HOUR);
    let now = T1 + 2 * HOUR;
    assert_eq!(group_notes(&laptop, &chan, now), 0, "taking a group sends nothing by itself");
    laptop.run_group_tasks(now).expect("tasks");
    assert_eq!(group_notes(&laptop, &chan, now), 1);
    assert_eq!(group_notes(&laptop, &bob, now), 0, "Bob is a contact and hears of it with §4.7");
    let reaches = |c: &Core, at: i64| {
        c.due(at).expect("due").iter().any(|o| o.device_sign_pub == laptop.cert().device_sign_pub)
    };
    chan.send_text(&uid, "before", None, now).expect("send");
    assert!(!reaches(&chan, now));
    carry(&mut laptop, &mut chan, now + 1);
    chan.send_text(&uid, "after", None, now + 2).expect("send");
    carry(&mut chan, &mut laptop, now + 3);
    assert!(group_texts(&laptop, &uid).contains(&"after".to_string()));
    // Never again, also after more syncs.
    for r in 1..5 {
        let now = now + r * 25 * HOUR;
        sync_all(&mut laptop, &mut phone, now);
        laptop.run_group_tasks(now).expect("tasks");
        assert_eq!(group_notes(&laptop, &chan, now), 0);
    }
}

/// What waits in `from` for `to` that is sealed with a group's key: envelope id and group.
fn sealed_to_groups(from: &Core, to: &Core, now: i64) -> BTreeSet<(String, String)> {
    from.due(now)
        .expect("due")
        .into_iter()
        .filter(|o| o.device_sign_pub == to.cert().device_sign_pub)
        .flat_map(|o| o.envelopes)
        .filter(|e| e.group_epoch.is_some())
        .map(|e| (e.id, e.conv_uid))
        .collect()
}

#[test]
fn the_capability_note_goes_once_to_each_group_that_was_handed_over() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let g = bob.create_group("Second", &[phone.root(), chan.root()], T1).expect("group");
    settle_groups(&mut [&mut phone, &mut bob, &mut chan], T1 + 1);
    let both = BTreeSet::from([hex::encode(uid), g.uid_hex]);
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("laptop.db");
    let path = path.to_str().expect("path");
    let open = || Store::open(path, &[7; 32]).expect("store");
    let mut laptop = Core::restore(open(), &phone.phrase(), "Alice", T1 + HOUR).expect("laptop");
    introduce(&mut laptop, &mut phone, T1 + HOUR + 1);
    let now = T1 + 2 * HOUR;
    sync_all(&mut laptop, &mut phone, now);
    assert!(sealed_to_groups(&laptop, &chan, now).is_empty(), "taking a group sends nothing by itself");

    // One note per group, the same for every device; more rounds and restarts add none.
    drop(laptop);
    laptop = Core::load(open()).expect("load");
    laptop.run_group_tasks(now + 1).expect("tasks");
    let sent = sealed_to_groups(&laptop, &chan, now + 1);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent.iter().map(|(_, group)| group.clone()).collect::<BTreeSet<_>>(), both);
    for r in 2..6 {
        drop(laptop);
        laptop = Core::load(open()).expect("load");
        laptop.run_group_tasks(now + r).expect("tasks");
        for to in [&chan, &bob, &phone] {
            assert_eq!(sealed_to_groups(&laptop, to, now + r), sent);
        }
    }

    // Delivered: for more than a day nothing else goes to the members.
    for r in 0..30 {
        let at = now + MINUTE + r * HOUR;
        laptop.run_group_tasks(at).expect("tasks");
        if r > 0 {
            assert!(laptop.due(at).expect("due").iter().all(|o| o.root != chan.root()), "hour {r}");
            for to in [&bob, &phone] {
                assert!(sealed_to_groups(&laptop, to, at).is_empty(), "hour {r}");
            }
        }
        for d in [&mut phone, &mut bob, &mut chan] {
            d.run_group_tasks(at).expect("tasks");
            carry(&mut laptop, d, at);
            carry(d, &mut laptop, at);
        }
        sync_all(&mut laptop, &mut phone, at);
        sync_all(&mut phone, &mut laptop, at + 1);
        if r % 8 == 0 {
            drop(laptop);
            laptop = Core::load(open()).expect("load");
        }
    }
    // Chan knows what the laptop can do, from the note alone.
    let alice = hex::encode(laptop.root());
    let members = chan.group_at(&uid, now + 30 * HOUR).expect("group").expect("known").members;
    assert!(members.iter().any(|m| m.root_hex == alice && m.supports_admin));
}

/// [`trip`], with the root of Bob below the other one's, or above it: the lower one wins when two
/// change the group at once (§4.8.7.2).
fn trip_where(bob_is_lower: bool, other: fn(&Trip) -> [u8; 32]) -> Trip {
    for _ in 0..100 {
        let t = trip();
        if (t.bob.root() < other(&t)) == bob_is_lower {
            return t;
        }
    }
    panic!("the roots always sort the same way");
}

fn take_all(to: &mut Core, mail: &[Envelope], now: i64) {
    for e in mail {
        to.receive(e, now).expect("receive");
    }
}

/// Everyone comes together after two changes for one epoch: the winner's name, one epoch higher
/// because of the one healing rekey, and a key that all of them have.
fn all_end_with(t: Trip, mut laptop: Core, name: &str, epoch: u64, now: i64) {
    let Trip { mut phone, mut bob, mut chan, uid } = t;
    settle_groups(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now);
    sync_all(&mut laptop, &mut phone, now + HOUR);
    settle_groups(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 2 * HOUR);
    sync_all(&mut phone, &mut laptop, now + 3 * HOUR);
    let now = now + 4 * HOUR;
    bob.send_text(&uid, "together", None, now).expect("send");
    settle_groups(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], now + 1);
    for d in [&phone, &laptop, &bob, &chan] {
        let g = d.group_at(&uid, now).expect("group").expect("known");
        assert_eq!((g.title.as_str(), g.epoch), (name, epoch), "{}", d.name());
        assert!(group_texts(d, &uid).contains(&"together".to_string()), "{}", d.name());
    }
    same(&phone, &laptop, &uid, now);
}

/// Bob and Chan rename the group at once. The phone gets one change, hands the group over, and gets
/// the other one while the laptop is still loading. `known`: Bob writes to the laptop already.
fn bob_and_chan_at_once(bob_is_first: bool, bob_is_lower: bool, known: bool) {
    let mut t = trip_where(bob_is_lower, |t| t.chan.root());
    let uid = t.uid;
    t.bob.make_group_admins(&uid, &[t.chan.root()], T1).expect("admin");
    settle_groups(&mut [&mut t.phone, &mut t.bob, &mut t.chan], T1 + 1);
    let epoch = t.phone.group_at(&uid, T1).expect("group").expect("known").epoch;
    let mut laptop = link(&mut t.phone, T1 + HOUR);
    if known {
        settle(&mut [&mut t.phone, &mut laptop, &mut t.bob, &mut t.chan], T1 + HOUR + MINUTE);
    }
    let now = T1 + 2 * HOUR;
    let mut moved = Moved::default();
    assert!(sync_round(&mut laptop, &mut t.phone, now, &mut moved), "both take groups");

    t.bob.update_group(&uid, Some("By Bob"), None, now + 1).expect("rename");
    t.chan.update_group(&uid, Some("By Chan"), None, now + 1).expect("rename");
    let by_bob = (post(&mut t.bob, &t.phone, now + 2), post(&mut t.bob, &laptop, now + 2));
    let by_chan = (post(&mut t.chan, &t.phone, now + 2), post(&mut t.chan, &laptop, now + 2));
    assert_eq!(by_bob.1.is_empty(), !known);
    let (first, second) = if bob_is_first { (by_bob, by_chan) } else { (by_chan, by_bob) };
    take_all(&mut t.phone, &first.0, now + 3);
    take_all(&mut laptop, &first.1, now + 3);
    let before = queued(&laptop, now + 4);
    assert!(sync_round(&mut laptop, &mut t.phone, now + 4, &mut moved), "the group came");
    assert_eq!(title(&laptop, &uid), title(&t.phone, &uid));
    take_all(&mut t.phone, &second.0, now + 4);
    take_all(&mut laptop, &second.1, now + 4);
    while sync_round(&mut laptop, &mut t.phone, now + 4, &mut moved) {
        assert!(moved.rounds < 10, "{moved:?}");
    }
    let name = if bob_is_lower { "By Bob" } else { "By Chan" };
    assert_eq!(title(&t.phone, &uid).as_deref(), Some(name));
    // Loading made no rekey, vote or answer.
    assert_eq!(queued(&laptop, now + 4), before);
    assert_eq!(laptop.group_at(&uid, now).expect("group").expect("known").epoch, epoch + 1);
    all_end_with(t, laptop, name, epoch + 2, now + MINUTE);
}

#[test]
fn two_admins_change_a_group_while_a_new_device_loads_it() {
    for bob_is_first in [true, false] {
        for bob_is_lower in [true, false] {
            for known in [true, false] {
                bob_and_chan_at_once(bob_is_first, bob_is_lower, known);
            }
        }
    }
}

/// The same with the account itself as the other admin: the laptop loads the phone's own change.
fn bob_and_the_phone_at_once(bob_is_lower: bool, known: bool) {
    let mut t = trip_where(bob_is_lower, |t| t.phone.root());
    let uid = t.uid;
    t.bob.make_group_admins(&uid, &[t.phone.root()], T1).expect("admin");
    settle_groups(&mut [&mut t.phone, &mut t.bob, &mut t.chan], T1 + 1);
    let epoch = t.phone.group_at(&uid, T1).expect("group").expect("known").epoch;
    let mut laptop = link(&mut t.phone, T1 + HOUR);
    if known {
        settle(&mut [&mut t.phone, &mut laptop, &mut t.bob, &mut t.chan], T1 + HOUR + MINUTE);
    }
    let now = T1 + 2 * HOUR;
    let mut moved = Moved::default();
    assert!(sync_round(&mut laptop, &mut t.phone, now, &mut moved), "both take groups");

    t.phone.update_group(&uid, Some("By Alice"), None, now + 1).expect("rename");
    t.bob.update_group(&uid, Some("By Bob"), None, now + 1).expect("rename");
    let before = queued(&laptop, now + 4);
    assert!(sync_round(&mut laptop, &mut t.phone, now + 2, &mut moved), "the group came");
    assert_eq!(title(&laptop, &uid).as_deref(), Some("By Alice"));
    let (to_phone, to_laptop) = (post(&mut t.bob, &t.phone, now + 3), post(&mut t.bob, &laptop, now + 3));
    assert_eq!(to_laptop.is_empty(), !known);
    take_all(&mut t.phone, &to_phone, now + 4);
    take_all(&mut laptop, &to_laptop, now + 4);
    while sync_round(&mut laptop, &mut t.phone, now + 4, &mut moved) {
        assert!(moved.rounds < 10, "{moved:?}");
    }
    let name = if bob_is_lower { "By Bob" } else { "By Alice" };
    assert_eq!(title(&t.phone, &uid).as_deref(), Some(name));
    assert_eq!(queued(&laptop, now + 4), before);
    assert_eq!(laptop.group_at(&uid, now).expect("group").expect("known").epoch, epoch + 1);
    all_end_with(t, laptop, name, epoch + 2, now + MINUTE);
}

#[test]
fn a_change_of_our_own_crosses_with_another_while_a_new_device_loads_it() {
    for bob_is_lower in [true, false] {
        for known in [true, false] {
            bob_and_the_phone_at_once(bob_is_lower, known);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_arrives_over_a_real_connection() {
    let now =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64;
    let cfg = || NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        device_name: "test".into(),
        own_relays_only: true,
        ..NetConfig::default()
    };
    let (mut phone, mut bob) = (new("Alice", now - DAY), new("Bob", now - DAY));
    meet(&mut phone, &mut bob, now - DAY + 1);
    let g = bob.create_group("Trip", &[phone.root()], now - HOUR).expect("group");
    let uid = uid_of(&g.uid_hex);
    carry(&mut bob, &mut phone, now - HOUR + 1);
    phone.send_text(&uid, "hello", None, now - HOUR + 2).expect("send");
    let laptop = link(&mut phone, now - MINUTE);
    let key = phone.cert().device_sign_pub;
    let p = Node::start(phone, cfg()).await.expect("phone online");
    let l = Node::start(laptop, cfg()).await.expect("laptop online");
    let mut events = l.subscribe();
    for s in p.bound_sockets() {
        let s = std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port());
        l.add_addr(&key, iroh::TransportAddr::Ip(s));
    }
    l.sync_history(&key).await.expect("sync");
    assert_eq!(group_texts(&l.core(), &uid), ["hello"]);
    let mut changed = false;
    while let Ok(ev) = events.try_recv() {
        assert!(!matches!(ev, Event::MessageAdded { .. }), "old messages are quiet");
        changed |= matches!(ev, Event::GroupChanged { .. });
    }
    assert!(changed, "the app hears of the group");
    l.shutdown().await;
    p.shutdown().await;
}
