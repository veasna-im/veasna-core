//! Which of the account's own devices get its groups (PROTOCOL §7.2.3), with envelopes carried by hand
//! and syncs run message by message.

mod common;
use common::*;
use veasna_core::{Core, Event, Store};
use veasna_proto::group_approval::GroupApproval;
use veasna_proto::group_sync::{GroupList, GroupPart};
use veasna_proto::identity::DeviceKeys;

const DAY: i64 = 24 * HOUR;

/// Another device of the account, set up from the 24 words, which gets the contacts from `old`.
fn words(old: &mut Core, at: i64) -> Core {
    let mut d = linked(old, at);
    introduce(&mut d, old, at + 1);
    d
}

/// Another device of the account, linked with an approval on `old`.
fn link(old: &mut Core, at: i64) -> Core {
    let mut d = link_in(store(), old, at);
    introduce(&mut d, old, at + 1);
    d
}

/// What the app on `d` is told now.
fn check(d: &mut Core, now: i64) -> Vec<Event> {
    d.check_group_devices(now).expect("check")
}

fn ask(devices: &[&Core]) -> Event {
    Event::GroupsAsk { devices_hex: devices.iter().map(|d| hex::encode(key(d))).collect() }
}

fn answered(device: &Core) -> Event {
    Event::GroupsAnswered { device_hex: hex::encode(key(device)) }
}

/// Whether `of` hands groups to `to`.
fn lists(of: &Core, to: &Core, now: i64) -> bool {
    let id = hex::encode(key(to));
    of.own_devices(now).expect("devices").iter().any(|d| d.device_hex == id && d.groups)
}

fn knows(of: &Core, uid: &[u8; 32], now: i64) -> bool {
    of.group_at(uid, now).expect("group").is_some()
}

/// What `from` said in a sync.
fn said_by(moved: &Moved, from: &Core) -> String {
    let me = key(from);
    moved.said.iter().filter(|(k, _)| *k == me).map(|(_, json)| json.as_str()).collect()
}

/// Syncs both ways, a few times. Returns everything `from` said.
fn sync_and_listen(from: &mut Core, to: &mut Core, now: i64) -> String {
    let mut said = String::new();
    for r in 0..3 {
        said += &said_by(&sync_all(from, to, now + r * 10 * MINUTE), from);
        said += &said_by(&sync_all(to, from, now + r * 10 * MINUTE + 1), from);
    }
    said
}

/// Bob's file reaches the phone, with its content. Returns the file's address.
fn file(bob: &mut Core, phone: &mut Core, chat: &[u8; 32], name: &str, at: i64) -> String {
    bob.send_file(chat, name.as_bytes(), name, "text/plain", at).expect("file");
    carry(bob, phone, at + 1);
    let missing = phone.missing_blobs().expect("missing");
    let sha = missing.iter().find(|b| b.file_name == name).expect("the file").sha256_hex.clone();
    let data = bob.blob(&sha).expect("blob").expect("held");
    phone.store_blob(&sha, &data, at + 2).expect("store");
    sha
}

#[test]
fn a_linked_device_gets_the_groups_without_a_question() {
    let Trip { mut phone, uid, .. } = trip();
    let mut laptop = link(&mut phone, T1);
    assert!(lists(&phone, &laptop, T1) && lists(&laptop, &phone, T1));
    let mut now = T1 + MINUTE;
    for d in [&mut phone, &mut laptop] {
        assert!(check(d, now).is_empty());
    }
    sync_all(&mut laptop, &mut phone, now);
    assert_eq!(group_texts(&laptop, &uid), group_texts(&phone, &uid));
    for _ in 0..30 {
        now += HOUR;
        for d in [&mut phone, &mut laptop] {
            assert!(check(d, now).is_empty());
            assert!(
                !d.groups_wait(now).expect("wait") && d.waiting_for_groups(now).expect("list").is_empty()
            );
        }
    }
}

#[test]
fn a_device_from_the_24_words_gets_no_groups_in_the_sync_before_the_tap_and_all_after_it() {
    let Trip { mut phone, mut bob, uid, .. } = trip();
    bob.send_text(&phone.root(), "one to one", None, T1).expect("send");
    let alice = phone.root();
    let in_chat = file(&mut bob, &mut phone, &alice, "chat.txt", T1 + 1);
    let in_group = file(&mut bob, &mut phone, &uid, "group.txt", T1 + 10);
    let mut tablet = words(&mut phone, T1 + HOUR);
    let mut now = T1 + 2 * HOUR;

    let mut secrets = vec![hex::encode(uid), in_group.clone()];
    secrets.extend(phone.messages(&uid, 100).expect("messages").into_iter().map(|m| m.env_id));
    assert!(secrets.len() > 5);
    let said = sync_and_listen(&mut phone, &mut tablet, now);
    assert!(said.contains(r#""wait":true"#));
    assert!(secrets.iter().all(|s| !said.contains(s.as_str())), "{said}");
    assert!(has(&tablet, &bob, "one to one"), "the chats with contacts come");
    // Asked for by name, too.
    let (cert, list) =
        (tablet.cert().clone(), GroupList { group_uid_hex: hex::encode(uid), ..Default::default() });
    let part = GroupPart { list: Some(vec![list.clone()]), ask: vec![list], ..GroupPart::marker() };
    let a = phone.sync_respond(&[], 0, Some(&part), &cert, now).expect("respond");
    let g = a.groups.expect("part");
    assert_eq!(g, GroupPart { wait: true, name: g.name.clone(), ..GroupPart::marker() });
    assert!(a.envelopes.iter().all(|e| e.group_epoch.is_none()));
    let mut round = phone.sync_open(&cert.device_sign_pub, now).expect("open").round;
    let rest = phone.sync_rest(&mut round, &secrets[2..], Some(&part), &cert, now).expect("rest");
    assert!(rest.is_none(), "{rest:?}");
    assert!(phone.sync_blob(&in_group, &cert, now).expect("blob").is_none());
    assert!(phone.sync_blob(&in_chat, &cert, now).expect("blob").is_some());
    assert!(tablet.sync_blobs(phone.cert()).expect("files").iter().all(|b| b.sha256_hex != in_group));
    // No note about what was read.
    let before = queued(&phone, now);
    phone.mark_read(&uid, now).expect("read");
    assert!(!phone.send_group_reads(now).expect("marks"));
    assert_eq!(queued(&phone, now), before);
    assert!(!knows(&tablet, &uid, now));

    // The person is asked on the phone, and the tablet says that its groups wait.
    assert_eq!(check(&mut tablet, now), [Event::GroupsWait { waits: true }]);
    assert!(check(&mut phone, now).is_empty());
    now += MINUTE;
    assert_eq!(check(&mut phone, now), [ask(&[&tablet])]);
    assert_eq!(phone.waiting_for_groups(now).expect("list").len(), 1);
    assert!(phone.approve_for_groups(&[key(&tablet)], now).expect("approve"));
    carry(&mut phone, &mut tablet, now + 1);
    assert_eq!(check(&mut tablet, now + 2), [Event::GroupsWait { waits: false }]);
    sync_all(&mut phone, &mut tablet, now + 3);
    assert_eq!(group_texts(&tablet, &uid), group_texts(&phone, &uid));
    assert_eq!(unread(&tablet, &uid, now + 3), 0);
    let files = tablet.sync_blobs(phone.cert()).expect("files");
    let wanted = files.iter().find(|b| b.sha256_hex == in_group).expect("asked for");
    assert!(wanted.file_key_hex.is_empty(), "the tablet doesn't list the phone");
    assert!(phone.sync_blob(&in_group, &cert, now + 3).expect("blob").is_some());
    // What is read from now on is told.
    bob.send_text(&uid, "later", None, now + MINUTE).expect("send");
    for d in [&mut phone, &mut tablet] {
        carry(&mut bob, d, now + MINUTE);
    }
    phone.mark_read(&uid, now + 2 * MINUTE).expect("read");
    assert!(phone.send_group_reads(now + 2 * MINUTE).expect("marks"));
}

#[test]
fn a_device_can_not_approve_itself_and_two_waiting_ones_not_each_other() {
    let Trip { mut phone, uid, .. } = trip();
    let mut one = words(&mut phone, T1);
    let mut two = words(&mut phone, T1 + MINUTE);
    settle(&mut [&mut phone, &mut one, &mut two], T1 + HOUR);
    let now = T1 + 2 * HOUR;
    let me = key(&one);
    assert!(!one.approve_for_groups(&[me], now).expect("itself"));
    assert!(one.approve_for_groups(&[key(&two)], now).expect("approve"));
    assert!(two.approve_for_groups(&[key(&one)], now).expect("approve"));
    settle(&mut [&mut phone, &mut one, &mut two], now + 1);
    // One in a sync counts only when a device on the list gave it.
    let unlisted = DeviceKeys::generate();
    let approval = GroupApproval::sign(&unlisted, &phone.root(), &me, now, false);
    let part = GroupPart { approvals: vec![approval], ..GroupPart::marker() };
    let cert = one.cert().clone();
    phone.sync_respond(&[], 0, Some(&part), &cert, now + HOUR).expect("respond");
    for d in [&mut one, &mut two] {
        sync_and_listen(d, &mut phone, now + HOUR);
        assert!(!lists(&phone, d, now + 2 * HOUR));
        assert!(!knows(d, &uid, now + 2 * HOUR));
    }
}

#[test]
fn a_removal_ends_the_approvals_of_the_device() {
    for known_first in [true, false] {
        let Trip { mut phone, uid, .. } = trip();
        let mut laptop = link(&mut phone, T1);
        let mut desk = link(&mut phone, T1 + MINUTE);
        let mut tablet = words(&mut phone, T1 + 2 * MINUTE);
        settle(&mut [&mut phone, &mut laptop, &mut desk, &mut tablet], T1 + HOUR);
        sync_all(&mut desk, &mut phone, T1 + 2 * HOUR);
        let now = T1 + 3 * HOUR;
        laptop.approve_for_groups(&[key(&tablet)], now).expect("approve");
        let note = post(&mut laptop, &phone, now);
        for e in post(&mut laptop, &desk, now) {
            desk.receive(&e, now).expect("note");
        }
        assert!(lists(&desk, &tablet, now));
        let gone = key(&laptop);
        if known_first {
            phone.remove_own_device(&gone, now + 1).expect("remove");
            assert!(
                note.iter().all(|e| !matches!(phone.receive(e, now + 2), Ok(Event::DevicesChanged { .. })))
            );
        } else {
            for e in &note {
                phone.receive(e, now + 1).expect("note");
            }
            assert!(lists(&phone, &tablet, now + 1));
            phone.remove_own_device(&gone, now + 2).expect("remove");
        }
        assert!(!lists(&phone, &tablet, now + 3));
        // The other device passes on what it holds.
        sync_all(&mut desk, &mut phone, now + HOUR);
        sync_all(&mut phone, &mut desk, now + HOUR + 1);
        assert!(!lists(&phone, &tablet, now + HOUR + 1));
        let said = sync_and_listen(&mut phone, &mut tablet, now + 2 * HOUR);
        assert!(!said.contains(&hex::encode(uid)));
        // It hears of it, and the approval ends there too.
        settle(&mut [&mut phone, &mut desk, &mut tablet], now + 3 * HOUR);
        assert!(!lists(&desk, &tablet, now + 4 * HOUR));
        // A removed device isn't approved again.
        assert!(phone.approve_for_groups(&[gone], now + 4 * HOUR).is_err());
    }
}

#[test]
fn an_approval_on_one_device_takes_the_question_away_on_the_others() {
    let Trip { mut phone, .. } = trip();
    let mut laptop = link(&mut phone, T1);
    let mut desk = link(&mut phone, T1 + MINUTE);
    settle(&mut [&mut phone, &mut laptop, &mut desk], T1 + 2 * MINUTE);
    for r in 0..2 {
        sync_all(&mut laptop, &mut phone, T1 + HOUR + r);
        sync_all(&mut desk, &mut phone, T1 + HOUR + r);
    }
    let mut tablet = words(&mut phone, T1 + 2 * HOUR);
    settle(&mut [&mut phone, &mut laptop, &mut desk, &mut tablet], T1 + 3 * HOUR);
    let now = T1 + 4 * HOUR;
    for d in [&mut phone, &mut laptop, &mut desk] {
        assert!(check(d, now).is_empty());
        assert_eq!(check(d, now + MINUTE), [ask(&[&tablet])]);
    }
    let now = now + HOUR;
    assert!(laptop.approve_for_groups(&[key(&tablet)], now).expect("approve"));
    assert_eq!(laptop.own_mail_due().expect("mail").len(), 1, "one note");
    assert!(!laptop.approve_for_groups(&[key(&tablet)], now).expect("again"), "once");
    // The note reaches the phone, and the other laptop misses it.
    direct(&mut laptop, &mut phone, now + 1);
    let ids: Vec<String> = laptop.own_mail_due().expect("mail").iter().map(|e| e.id.clone()).collect();
    laptop.delivered(&key(&desk), &ids).expect("lost");
    laptop.own_mailed(&ids, now + 1).expect("mailed");
    assert!(check(&mut laptop, now + 2).is_empty(), "answered here");
    assert_eq!(check(&mut phone, now + 2), [answered(&tablet)]);
    assert!(check(&mut desk, now + 2).is_empty());
    assert_eq!(own_queue(&phone, now + 2), 0, "taking it sends nothing");
    sync_all(&mut phone, &mut desk, now + MINUTE);
    assert_eq!(check(&mut desk, now + MINUTE), [answered(&tablet)]);
    assert!(lists(&desk, &tablet, now + MINUTE));
}

/// An hour as the engine runs it: mail, syncs between every two devices, and what the app is told. Also
/// says how much was given or asked for in the syncs.
fn hour(all: &mut [Core], now: i64) -> (Vec<Vec<Event>>, usize) {
    let mut refs: Vec<&mut Core> = all.iter_mut().collect();
    settle_groups(&mut refs, now);
    let now = now + 30 * MINUTE;
    let mut given = 0;
    for i in 0..refs.len() {
        for j in (0..refs.len()).filter(|j| *j != i) {
            let (a, b) = two(&mut refs, i, j);
            let m = sync_all(a, b, now);
            given += m.states + m.envelopes + m.wanted;
        }
    }
    (refs.iter_mut().map(|d| check(d, now + MINUTE)).collect(), given)
}

/// What waits in `of` for the account's other devices and for its relay mailbox.
fn own_queue(of: &Core, now: i64) -> usize {
    let due = of.due(now).expect("due");
    due.iter().filter(|o| o.root == of.root()).map(|o| o.envelopes.len()).sum::<usize>()
        + of.own_mail_due().expect("own mail").len()
}

/// Closes every device's app and opens it again.
fn restart(all: &mut Vec<Core>, open: impl Fn(usize) -> Store) {
    let n = all.len();
    all.clear();
    all.extend((0..n).map(|i| Core::load(open(i)).expect("load")));
}

/// Phone, laptop and a waiting tablet for two days with restarts and repeated syncs, and later for two
/// days in which all of them renew their certificates.
fn days_with_a_waiting_device(approve: bool) {
    let dir = tempfile::tempdir().expect("dir");
    let open = |i: usize| {
        let path = dir.path().join(format!("{i}.db"));
        Store::open(path.to_str().expect("path"), &[7; 32]).expect("store")
    };
    let mut bob = new("Bob", T0);
    let mut phone = Core::create(open(0), "Alice", T0).expect("phone");
    meet(&mut phone, &mut bob, T0 + 1);
    let uid = uid_of(&phone.create_group("Trip", &[bob.root()], T0 + MINUTE).expect("group").uid_hex);
    phone.send_text(&uid, "hello", None, T0 + 2 * MINUTE).expect("send");
    let mut laptop = link_in(open(1), &mut phone, T0 + HOUR);
    introduce(&mut laptop, &mut phone, T0 + HOUR + 1);
    let tablet = Core::restore(open(2), &phone.phrase(), "Alice", T0 + 2 * HOUR).expect("tablet");
    let id = key(&tablet);
    let mut all = vec![phone, laptop, tablet];

    let mut asked = [0; 3];
    let mut answers = [0; 3];
    let mut count = |events: Vec<Vec<Event>>| {
        for (i, ev) in events.into_iter().enumerate() {
            asked[i] += ev.iter().filter(|e| matches!(e, Event::GroupsAsk { .. })).count();
            answers[i] += ev.iter().filter(|e| matches!(e, Event::GroupsAnswered { .. })).count();
        }
        (asked, answers)
    };
    let from = T0 + 3 * HOUR;
    let mut seen = ([0; 3], [0; 3]);
    for h in 0..6 {
        seen = count(hour(&mut all, from + h * HOUR).0);
        restart(&mut all, open);
    }
    assert_eq!(seen, ([1, 1, 0], [0, 0, 0]), "one question on each device in use");
    let at = from + 6 * HOUR;
    let before = own_queue(&all[0], at);
    if approve {
        assert!(all[0].approve_for_groups(&[id], at).expect("approve"));
        assert_eq!(own_queue(&all[0], at), before + 3, "one note: two devices and the relay mailbox");
    } else {
        for d in &mut all[..2] {
            d.groups_not_now(&id).expect("not now");
        }
        assert_eq!(own_queue(&all[0], at), before);
    }
    for start in [at + HOUR, T0 + 276 * DAY] {
        for h in 0..48 {
            let (events, given) = hour(&mut all, start + h * HOUR);
            assert!(given == 0 || h < 3, "hour {h}: {given}");
            seen = count(events);
            if h % 5 == 0 {
                restart(&mut all, open);
            }
        }
    }
    assert!(all[2].cert().seq > 1, "renewed");
    assert_eq!(seen.0, [1, 1, 0], "never asked again");
    assert_eq!(seen.1, if approve { [0, 1, 0] } else { [0, 0, 0] });
    let now = T0 + 279 * DAY;
    // The group itself may have come with the account's own mail (§4.8.2); its older messages only so.
    let older: &[&str] = if approve { &["hello"] } else { &[] };
    assert_eq!(group_texts(&all[2], &uid), older);
    assert_eq!(all[2].groups_wait(now).expect("wait"), !approve);
    for (i, d) in all.iter().enumerate() {
        assert_eq!(own_queue(d, now), 0, "device {i} has nothing left to send to its own devices");
    }
    if !approve {
        // It can still be approved from the list of devices.
        assert!(all[0].waiting_for_groups(now).expect("list")[0].not_now);
        assert!(all[0].approve_for_groups(&[id], now).expect("approve"));
        assert!(lists(&all[0], &all[2], now));
    }
}

#[test]
fn one_question_and_one_note_and_then_silence() {
    days_with_a_waiting_device(true);
}

#[test]
fn not_now_is_the_end_of_the_question() {
    days_with_a_waiting_device(false);
}

#[test]
fn many_waiting_devices_are_one_question_a_day() {
    let mut phone = new("Alice", T0);
    let five: Vec<Core> = (0..5).map(|i| words(&mut phone, T0 + HOUR + i * MINUTE)).collect();
    let now = T0 + 2 * HOUR;
    assert!(check(&mut phone, now).is_empty());
    let events = check(&mut phone, now + MINUTE);
    let [Event::GroupsAsk { devices_hex }] = events.as_slice() else { panic!("{events:?}") };
    let mut named = devices_hex.clone();
    named.sort();
    let mut all: Vec<String> = five.iter().map(|d| hex::encode(key(d))).collect();
    all.sort();
    assert_eq!(named, all);
    // One more, an hour later: its turn comes a day after the first question.
    let late = words(&mut phone, now + HOUR);
    for h in 1..24 {
        assert!(check(&mut phone, now + h * HOUR + 30 * MINUTE).is_empty(), "hour {h}");
    }
    assert_eq!(phone.waiting_for_groups(now + 23 * HOUR).expect("list").len(), 6);
    assert_eq!(check(&mut phone, now + 25 * HOUR), [ask(&[&late])]);
    for h in 26..80 {
        assert!(check(&mut phone, now + h * HOUR).is_empty(), "hour {h}");
    }
}

/// An app that starts brings back only a question that was asked before.
#[test]
fn an_open_question_is_known_after_a_restart_and_a_new_one_keeps_its_turn() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("phone.db");
    let open = || Store::open(path.to_str().expect("path"), &[7; 32]).expect("store");
    let asked = |d: &Core, of: &Core, now: i64| {
        let id = hex::encode(key(of));
        let list = d.waiting_for_groups(now).expect("list");
        let w = list.iter().find(|w| w.device_hex == id).expect("waits");
        (w.asked, w.not_now)
    };
    let mut phone = Core::create(open(), "Alice", T0).expect("phone");
    let tablet = words(&mut phone, T0 + HOUR);
    let now = T0 + 2 * HOUR;
    assert!(check(&mut phone, now).is_empty());
    assert_eq!(asked(&phone, &tablet, now), (false, false));
    drop(phone);
    // Closed before the question: it is still to come.
    let mut phone = Core::load(open()).expect("load");
    assert_eq!(asked(&phone, &tablet, now), (false, false));
    assert_eq!(check(&mut phone, now + MINUTE), [ask(&[&tablet])]);
    assert_eq!(asked(&phone, &tablet, now + MINUTE), (true, false));
    drop(phone);
    // Closed without an answer: the question is open, and the engine doesn't ask it again.
    let mut phone = Core::load(open()).expect("load");
    assert_eq!(asked(&phone, &tablet, now + 2 * MINUTE), (true, false));
    assert!(check(&mut phone, now + 2 * MINUTE).is_empty());
    // Another device comes an hour later. Its turn is a day after the first question.
    let late = words(&mut phone, now + HOUR);
    assert!(check(&mut phone, now + HOUR + MINUTE).is_empty());
    drop(phone);
    let mut phone = Core::load(open()).expect("load");
    assert!(check(&mut phone, now + 23 * HOUR).is_empty());
    assert_eq!(asked(&phone, &late, now + 23 * HOUR), (false, false));
    assert_eq!(asked(&phone, &tablet, now + 23 * HOUR), (true, false));
    assert_eq!(check(&mut phone, now + 25 * HOUR), [ask(&[&late])]);
    phone.groups_not_now(&key(&late)).expect("not now");
    drop(phone);
    let phone = Core::load(open()).expect("load");
    assert!(asked(&phone, &late, now + 26 * HOUR).1, "answered with Not now");
    assert_eq!(asked(&phone, &tablet, now + 26 * HOUR), (true, false));
}

#[test]
fn when_the_approving_device_is_removed_there_is_one_new_question() {
    let Trip { mut phone, .. } = trip();
    let laptop = link(&mut phone, T1);
    let desk = link(&mut phone, T1 + MINUTE);
    let tablet = words(&mut phone, T1 + 2 * MINUTE);
    let mut all = vec![phone, laptop, desk, tablet];
    let start = T1 + HOUR;
    for h in 0..3 {
        hour(&mut all, start + h * HOUR);
    }
    let id = key(&all[3]);
    all[1].approve_for_groups(&[id], start + 3 * HOUR).expect("approve");
    hour(&mut all, start + 4 * HOUR);
    assert!([0, 1, 2].iter().all(|i| lists(&all[*i], &all[3], start + 5 * HOUR)));
    let now = start + 2 * DAY;
    let gone = key(&all[1]);
    all[0].remove_own_device(&gone, now).expect("remove");
    all.remove(1);
    let mut asked = [0; 3];
    for h in 0..40 {
        for (i, ev) in hour(&mut all, now + h * HOUR + 1).0.iter().enumerate() {
            asked[i] += ev.iter().filter(|e| matches!(e, Event::GroupsAsk { .. })).count();
        }
        assert!([0, 1].iter().all(|i| !lists(&all[*i], &all[2], now + h * HOUR + HOUR - 1)));
    }
    assert_eq!(asked, [1, 1, 0]);
}

#[test]
fn groups_wait_for_nobody_when_there_is_no_other_device() {
    let phone = new("Alice", T0);
    let mut tablet = linked(&phone, T0 + HOUR);
    for h in 1..30 {
        assert!(!tablet.groups_wait(T0 + h * HOUR).expect("wait"));
        assert!(check(&mut tablet, T0 + h * HOUR).is_empty());
    }
}

#[test]
fn a_device_that_does_not_know_the_field_keeps_its_contacts_and_chats() {
    let Trip { mut phone, mut bob, .. } = trip();
    bob.send_text(&phone.root(), "one to one", None, T1).expect("send");
    carry(&mut bob, &mut phone, T1 + 1);
    let mut old = words(&mut phone, T1 + HOUR);
    let (cert, phone_cert) = (old.cert().clone(), phone.cert().clone());
    for r in 0..4 {
        let now = T1 + 2 * HOUR + r * DAY;
        let offer = old.sync_offer_to(&key(&phone), 0).expect("offer");
        let a = phone.sync_respond(&offer, 0, None, &cert, now).expect("respond");
        assert!(a.groups.is_none());
        assert_eq!(a.envelopes.is_empty(), r > 0, "once");
        old.take_history(&a.envelopes, &phone_cert, now);
        let back = old.sync_give(&a.want, &phone_cert).expect("give");
        phone.take_history(&back, &cert, now);
    }
    assert!(has(&old, &bob, "one to one"));
}

#[test]
fn a_device_from_the_24_words_gives_its_groups_to_nobody_until_one_is_approved_there() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut tablet = words(&mut phone, T1);
    settle_groups(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], T1 + MINUTE);
    let now = T1 + HOUR;
    phone.approve_for_groups(&[key(&tablet)], now).expect("approve");
    sync_all(&mut phone, &mut tablet, now + 1);
    assert!(knows(&tablet, &uid, now + 1) && !lists(&tablet, &phone, now + 1));
    // A message that only the tablet gets.
    let only = bob.send_text(&uid, "for the tablet", None, now + MINUTE).expect("send").env_id;
    direct(&mut bob, &mut tablet, now + MINUTE);
    assert!(group_texts(&tablet, &uid).contains(&"for the tablet".to_string()));
    tablet.mark_read(&uid, now + 2 * MINUTE).expect("read");
    assert!(!tablet.send_group_reads(now + 2 * MINUTE).expect("marks"));
    let said = sync_and_listen(&mut tablet, &mut phone, now + HOUR);
    assert!(!said.contains(&only) && !said.contains(r#""states""#) && !said.contains(r#""list""#));
    assert!(!said.contains(r#""reads""#) && !said.contains(r#""approvals""#));
    assert!(!group_texts(&phone, &uid).contains(&"for the tablet".to_string()));
    // Nothing is asked about the phone, which is older. About a later device it asks.
    for h in 2..40 {
        assert!(check(&mut tablet, now + h * HOUR).iter().all(|e| !matches!(e, Event::GroupsAsk { .. })));
    }
    let now = now + 40 * HOUR;
    let mut third = words(&mut phone, now);
    settle(&mut [&mut phone, &mut tablet, &mut third], now + 1);
    check(&mut tablet, now + HOUR);
    assert_eq!(check(&mut tablet, now + HOUR + MINUTE), [ask(&[&third])]);
    // Approved there, the phone gets what it lacks.
    assert!(tablet.approve_for_groups(&[key(&phone)], now + 2 * HOUR).expect("approve"));
    sync_all(&mut tablet, &mut phone, now + 2 * HOUR + 1);
    assert!(group_texts(&phone, &uid).contains(&"for the tablet".to_string()));
}

#[test]
fn a_linked_device_trusts_the_one_that_linked_it_and_whom_that_one_approved() {
    let Trip { mut phone, uid, .. } = trip();
    let mut desk = link(&mut phone, T1);
    let mut laptop = link(&mut phone, T1 + HOUR);
    settle(&mut [&mut phone, &mut desk, &mut laptop], T1 + HOUR + MINUTE);
    let now = T1 + 2 * HOUR;
    assert!(lists(&laptop, &phone, now) && !lists(&laptop, &desk, now));
    assert!(lists(&desk, &laptop, now), "the phone told it");
    sync_all(&mut laptop, &mut phone, now);
    assert!(lists(&laptop, &desk, now), "the phone passed it on");
    sync_all(&mut desk, &mut laptop, now + 1);
    sync_all(&mut laptop, &mut desk, now + 2);
    assert_eq!(group_texts(&desk, &uid), group_texts(&phone, &uid));
    for d in [&mut phone, &mut desk, &mut laptop] {
        assert!(check(d, now + 3).is_empty() && check(d, now + HOUR).is_empty());
    }
}

/// Phone, a linked desk, a waiting tablet, and a laptop linked after all of them. They know each
/// other, and nothing was synced yet.
fn linked_last() -> [Core; 4] {
    let mut phone = trip().phone;
    let mut desk = link(&mut phone, T1);
    let mut tablet = words(&mut phone, T1 + MINUTE);
    let mut laptop = link(&mut phone, T1 + HOUR);
    settle(&mut [&mut phone, &mut desk, &mut tablet, &mut laptop], T1 + HOUR + MINUTE);
    assert_eq!(laptop.own_devices(T1 + 2 * HOUR).expect("devices").len(), 4);
    [phone, desk, tablet, laptop]
}

#[test]
fn a_linked_device_asks_about_older_ones_after_a_sync_with_the_one_that_linked_it() {
    let [mut phone, desk, tablet, mut laptop] = linked_last();
    let start = T1 + 2 * HOUR;
    for h in 0..5 {
        assert!(check(&mut laptop, start + h * HOUR).is_empty(), "hour {h}");
    }
    let now = start + 5 * HOUR;
    sync_all(&mut laptop, &mut phone, now);
    assert!(lists(&laptop, &desk, now) && !lists(&laptop, &tablet, now));
    assert!(check(&mut laptop, now).is_empty());
    assert_eq!(check(&mut laptop, now + MINUTE), [ask(&[&tablet])], "not about the desk");
    for h in 1..60 {
        sync_all(&mut laptop, &mut phone, now + h * HOUR);
        assert!(check(&mut laptop, now + h * HOUR + MINUTE).is_empty(), "hour {h}");
    }
}

#[test]
fn a_linked_device_without_that_sync_asks_after_a_day() {
    let [_, desk, tablet, mut laptop] = linked_last();
    let linked_at = T1 + HOUR;
    for h in 1..24 {
        assert!(check(&mut laptop, linked_at + h * HOUR).is_empty(), "hour {h}");
    }
    assert!(check(&mut laptop, linked_at + DAY).is_empty(), "seen just now");
    let events = check(&mut laptop, linked_at + DAY + MINUTE);
    let [Event::GroupsAsk { devices_hex }] = events.as_slice() else { panic!("{events:?}") };
    let mut named = devices_hex.clone();
    named.sort();
    let mut both = [&desk, &tablet].map(|d| hex::encode(key(d)));
    both.sort();
    assert_eq!(named, both);
    for h in 25..80 {
        assert!(check(&mut laptop, linked_at + h * HOUR).is_empty(), "hour {h}");
    }
}

#[test]
fn the_note_is_not_part_of_the_history() {
    let Trip { mut phone, .. } = trip();
    let mut laptop = link(&mut phone, T1);
    let mut tablet = words(&mut phone, T1 + MINUTE);
    settle(&mut [&mut phone, &mut laptop, &mut tablet], T1 + HOUR);
    let now = T1 + 2 * HOUR;
    assert!(phone.own_mail_due().expect("mail").is_empty());
    phone.approve_for_groups(&[key(&tablet)], now).expect("approve");
    let note = phone.own_mail_due().expect("mail").remove(0);
    assert_eq!((note.kind.as_str(), note.group_epoch), ("edit", None));
    // A device the phone doesn't know holds the same account, but can't open it.
    assert!(linked(&phone, now).receive(&note, now + 1).is_err());
    direct(&mut phone, &mut laptop, now + 1);
    for d in [&mut phone, &mut laptop] {
        let said = sync_and_listen(d, &mut tablet, now + HOUR);
        assert!(!said.contains(&note.id));
        assert!(d.sync_give(std::slice::from_ref(&note.id), tablet.cert()).expect("give").is_empty());
    }
}
