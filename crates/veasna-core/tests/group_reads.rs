//! Reading a group clears it on the account's other devices (PROTOCOL §7.2.2).

mod common;
use common::*;
use veasna_core::{Core, Event, Store};
use veasna_proto::body::Body;
use veasna_proto::envelope::{DEFAULT_TTL_MS, Kind, Seal, seal};
use veasna_proto::group_sync::GroupRead;
use veasna_proto::identity::{DeviceCert, DeviceKeys, RootKey, dm_conv_uid, mailbox_tag, phrase_to_seed};

const SEC: i64 = 1000;
/// When the tests start reading.
const T2: i64 = T1 + 10 * HOUR;

/// Alice's three devices in the group, all in step and with nothing left to send.
struct Own {
    phone: Core,
    laptop: Core,
    tablet: Core,
    bob: Core,
    chan: Core,
    uid: [u8; 32],
}

fn own() -> Own {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut laptop = link_in(store(), &mut phone, T1);
    introduce(&mut laptop, &mut phone, T1 + 1);
    let mut tablet = link_in(store(), &mut phone, T1 + MINUTE);
    introduce(&mut tablet, &mut phone, T1 + MINUTE + 1);
    settle(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob, &mut chan], T1 + 2 * MINUTE);
    sync_all(&mut laptop, &mut phone, T1 + HOUR);
    sync_all(&mut tablet, &mut phone, T1 + HOUR);
    settle_groups(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob, &mut chan], T1 + 2 * HOUR);
    for d in [&mut phone, &mut laptop, &mut tablet] {
        d.send_group_reads(T1 + 3 * HOUR).expect("marks");
    }
    settle_groups(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob, &mut chan], T1 + 4 * HOUR);
    Own { phone, laptop, tablet, bob, chan, uid }
}

/// Bob writes, and all of Alice's devices get it.
fn write(o: &mut Own, text: &str, at: i64) {
    o.bob.send_text(&o.uid, text, None, at).expect("send");
    for d in [&mut o.phone, &mut o.laptop, &mut o.tablet] {
        direct(&mut o.bob, d, at);
    }
    direct(&mut o.bob, &mut o.chan, at);
}

fn counts(o: &Own, now: i64) -> [u32; 3] {
    [&o.phone, &o.laptop, &o.tablet].map(|d| unread(d, &o.uid, now))
}

fn read_event(uid: &[u8; 32]) -> Event {
    Event::GroupsRead { groups_hex: vec![hex::encode(uid)] }
}

#[test]
fn a_mark_goes_only_as_far_as_the_person_read() {
    let mut o = own();
    for (n, text) in ["one", "two", "three"].into_iter().enumerate() {
        write(&mut o, text, T2 + n as i64);
    }
    let id = |d: &Core, text: &str| {
        let all = d.messages(&o.uid, 100).expect("messages");
        all.into_iter().find(|m| m.text == text).expect("message").id
    };
    let (two, three) = (id(&o.phone, "two"), id(&o.phone, "three"));
    assert!(o.phone.mark_read_to(&o.uid, two, T2 + SEC).expect("read"));
    assert!(o.phone.send_group_reads(T2 + SEC).expect("send"));
    direct(&mut o.phone, &mut o.laptop, T2 + SEC + 1);
    direct(&mut o.phone, &mut o.tablet, T2 + SEC + 1);
    assert_eq!(counts(&o, T2 + 2 * SEC), [1, 1, 1], "\"three\" wasn't seen yet");
    // Looking at an older one again changes and sends nothing.
    assert!(!o.phone.mark_read_to(&o.uid, two, T2 + MINUTE).expect("again"));
    assert!(!o.phone.send_group_reads(T2 + MINUTE).expect("nothing"));
    assert!(o.phone.mark_read_to(&o.uid, three, T2 + MINUTE).expect("read"));
    assert!(o.phone.send_group_reads(T2 + MINUTE).expect("send"));
    direct(&mut o.phone, &mut o.laptop, T2 + MINUTE + 1);
    direct(&mut o.phone, &mut o.tablet, T2 + MINUTE + 1);
    assert_eq!(counts(&o, T2 + 2 * MINUTE), [0, 0, 0]);
}

#[test]
fn reading_on_one_device_clears_the_others() {
    let mut o = own();
    write(&mut o, "one", T2);
    write(&mut o, "two", T2 + 1);
    assert_eq!(counts(&o, T2 + 2), [2, 2, 2]);
    assert!(o.phone.mark_read(&o.uid, T2 + SEC).expect("read"));
    assert!(o.phone.send_group_reads(T2 + SEC).expect("send"));
    // Only own devices are told.
    let due = o.phone.due(T2 + SEC).expect("due");
    assert_eq!(due.len(), 2);
    assert!(due.iter().all(|d| d.root == o.phone.root()));
    assert_eq!(o.phone.own_mail_due().expect("own").len(), 1);
    // The app hears which group it was.
    for d in [&mut o.laptop, &mut o.tablet] {
        assert_eq!(direct(&mut o.phone, d, T2 + 2 * SEC), [read_event(&o.uid)]);
    }
    assert_eq!(counts(&o, T2 + 2 * SEC), [0, 0, 0]);
    // Taking it sends nothing.
    for d in [&mut o.laptop, &mut o.tablet] {
        assert!(!d.send_group_reads(T2 + MINUTE).expect("send"));
        assert_eq!(queued(d, T2 + MINUTE), 0);
    }
    // A newer message is unread again, everywhere.
    write(&mut o, "three", T2 + 2 * MINUTE);
    assert_eq!(counts(&o, T2 + 2 * MINUTE), [1, 1, 1]);
}

#[test]
fn the_note_is_sealed_to_the_devices_only() {
    let mut o = own();
    write(&mut o, "one", T2);
    o.phone.mark_read(&o.uid, T2 + SEC).expect("read");
    o.phone.send_group_reads(T2 + SEC).expect("send");
    let note = o.phone.own_mail_due().expect("own").remove(0);
    assert_eq!((note.kind.as_str(), note.group_epoch), ("edit", None));
    assert_eq!(note.expires_at_ms, note.hlc_ms + DEFAULT_TTL_MS);
    // A device the phone doesn't know holds the same account, but can't open it.
    let mut other = linked(&o.phone, T2);
    assert!(other.receive(&note, T2 + 2 * SEC).is_err());
    // It isn't in what a sync hands on.
    let mut late = link_in(store(), &mut o.phone, T2 + MINUTE);
    introduce(&mut late, &mut o.phone, T2 + MINUTE + 1);
    let offer = late.sync_offer(0).expect("offer");
    let (give, _) = o.phone.sync_answer(&offer, 0, late.cert()).expect("answer");
    assert!(give.iter().all(|e| e.id != note.id));
    assert!(o.phone.sync_give(std::slice::from_ref(&note.id), late.cert()).expect("give").is_empty());
    sync_all(&mut late, &mut o.phone, T2 + HOUR);
    assert_eq!(unread(&late, &o.uid, T2 + HOUR), 0, "the mark comes with the groups");
}

#[test]
fn both_read_at_once_and_the_later_mark_wins_in_every_order() {
    for order in [[0, 1], [1, 0]] {
        let mut o = own();
        write(&mut o, "one", T2);
        // The phone reads "one", and the laptop, which has "two" already, both.
        o.bob.send_text(&o.uid, "two", None, T2 + 1).expect("send");
        direct(&mut o.bob, &mut o.laptop, T2 + 1);
        o.phone.mark_read(&o.uid, T2 + SEC).expect("read");
        o.laptop.mark_read(&o.uid, T2 + SEC).expect("read");
        direct(&mut o.bob, &mut o.phone, T2 + SEC);
        direct(&mut o.bob, &mut o.tablet, T2 + SEC);
        assert!(o.phone.send_group_reads(T2 + 2 * SEC).expect("send"));
        assert!(o.laptop.send_group_reads(T2 + 2 * SEC).expect("send"));
        for i in order {
            if i == 0 {
                direct(&mut o.phone, &mut o.laptop, T2 + 3 * SEC);
                direct(&mut o.phone, &mut o.tablet, T2 + 3 * SEC);
            } else {
                direct(&mut o.laptop, &mut o.phone, T2 + 3 * SEC);
                direct(&mut o.laptop, &mut o.tablet, T2 + 3 * SEC);
            }
        }
        assert_eq!(counts(&o, T2 + 4 * SEC), [0, 0, 0], "{order:?}");
        for d in [&mut o.phone, &mut o.laptop, &mut o.tablet] {
            for s in 1..20 {
                assert!(!d.send_group_reads(T2 + s * MINUTE).expect("send"), "silence");
            }
        }
    }
}

#[test]
fn an_old_note_that_comes_late_changes_nothing() {
    let mut o = own();
    write(&mut o, "one", T2);
    o.phone.mark_read(&o.uid, T2 + SEC).expect("read");
    o.phone.send_group_reads(T2 + SEC).expect("send");
    let old = o.phone.own_mail_due().expect("own");
    write(&mut o, "two", T2 + MINUTE);
    o.laptop.mark_read(&o.uid, T2 + MINUTE + SEC).expect("read");
    for e in &old {
        assert_eq!(o.laptop.receive(e, T2 + HOUR).expect("late"), Event::Ignored);
        assert_eq!(o.tablet.receive(e, T2 + HOUR).expect("late"), read_event(&o.uid));
    }
    assert_eq!(counts(&o, T2 + HOUR), [1, 0, 1], "\"two\" is newer than the old mark");
}

#[test]
fn a_restart_neither_loses_nor_repeats_a_mark() {
    let mut o = own();
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("fourth.db");
    let path = path.to_str().expect("path");
    let open = || Store::open(path, &[7; 32]).expect("store");
    let mut d = link_in(open(), &mut o.phone, T1 + 5 * HOUR);
    introduce(&mut d, &mut o.phone, T1 + 5 * HOUR + 1);
    sync_all(&mut d, &mut o.phone, T1 + 6 * HOUR);
    settle_groups(
        &mut [&mut d, &mut o.phone, &mut o.laptop, &mut o.tablet, &mut o.bob, &mut o.chan],
        T1 + 7 * HOUR,
    );
    write(&mut o, "one", T2);
    direct(&mut o.bob, &mut d, T2);
    let before = queued(&d, T2 + SEC);
    assert!(d.mark_read(&o.uid, T2 + SEC).expect("read"));
    // Closed before the note was made: it isn't lost.
    drop(d);
    let mut d = Core::load(open()).expect("load");
    assert!(d.send_group_reads(T2 + 2 * SEC).expect("send"));
    let after = queued(&d, T2 + 2 * SEC);
    assert_eq!(after, before + 4, "three devices and the relay mailbox");
    // Closed after it: it isn't repeated.
    drop(d);
    let mut d = Core::load(open()).expect("load");
    for s in 0..10 {
        assert!(!d.send_group_reads(T2 + 3 * SEC + s * MINUTE).expect("send"));
    }
    assert_eq!(queued(&d, T2 + 2 * SEC), after);
}

/// The marks in every `group_reads` note that `of` left for its relay mailbox and this device can
/// open.
fn notes(of: &Core, reader: &mut Core, now: i64) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    for e in of.own_mail_due().expect("own") {
        if let Ok(Event::GroupsRead { groups_hex }) = reader.receive(&e, now) {
            out.push(groups_hex);
        }
    }
    out
}

#[test]
fn fast_reading_makes_one_note_per_ten_seconds() {
    let mut o = own();
    let mut groups = vec![o.uid];
    for i in 0..3 {
        let root = o.phone.root();
        let g = o.bob.create_group(&format!("Group {i}"), &[root], T2 + i).expect("group");
        groups.push(uid_of(&g.uid_hex));
    }
    for d in [&mut o.phone, &mut o.laptop] {
        direct(&mut o.bob, d, T2 + 10);
    }
    // For 40 seconds a message comes every second, in one group after the other, and is read.
    let mut sent = Vec::new();
    for s in 0..40 {
        let now = T2 + MINUTE + s * SEC;
        let g = groups[s as usize % groups.len()];
        o.bob.send_text(&g, "x", None, now).expect("send");
        direct(&mut o.bob, &mut o.phone, now);
        direct(&mut o.bob, &mut o.laptop, now);
        assert!(o.phone.mark_read(&g, now).expect("read"));
        if o.phone.send_group_reads(now).expect("send") {
            sent.push(s);
        }
    }
    assert_eq!(sent, [0, 10, 20, 30], "the first at once");
    let end = T2 + MINUTE + 40 * SEC;
    assert!(o.phone.send_group_reads(end).expect("send"));
    let marks = notes(&o.phone, &mut o.laptop, end);
    assert_eq!(marks.len(), 5);
    assert!(marks.iter().all(|m| m.len() <= groups.len()), "one mark per group in a note");
    for g in &groups {
        assert_eq!(unread(&o.laptop, g, end), 0, "the last mark arrives");
    }
}

#[test]
fn a_device_that_missed_the_note_gets_the_mark_with_the_next_sync() {
    let mut o = own();
    sync_all(&mut o.tablet, &mut o.phone, T2 - HOUR);
    sync_all(&mut o.phone, &mut o.tablet, T2 - HOUR);
    write(&mut o, "one", T2);
    o.phone.mark_read(&o.uid, T2 + SEC).expect("read");
    o.phone.send_group_reads(T2 + SEC).expect("send");
    // The laptop fetches it from the mailbox and clears it there.
    let note = o.phone.own_mail_due().expect("own");
    for e in &note {
        o.laptop.receive(e, T2 + 2 * SEC).expect("note");
    }
    assert_eq!(counts(&o, T2 + 2 * SEC), [0, 0, 1]);
    // Whoever dials.
    sync_all(&mut o.phone, &mut o.tablet, T2 + MINUTE);
    assert_eq!(counts(&o, T2 + MINUTE), [0, 0, 0]);
    write(&mut o, "two", T2 + HOUR);
    o.phone.mark_read(&o.uid, T2 + HOUR + SEC).expect("read");
    sync_all(&mut o.tablet, &mut o.phone, T2 + HOUR + MINUTE);
    assert_eq!(unread(&o.tablet, &o.uid, T2 + HOUR + MINUTE), 0);
    // The repair makes no note of its own.
    assert!(!o.tablet.send_group_reads(T2 + 2 * HOUR).expect("send"));
}

#[test]
fn a_device_that_drops_the_note_does_not_keep_it_from_the_others() {
    let mut o = own();
    write(&mut o, "one", T2);
    o.phone.mark_read(&o.uid, T2 + SEC).expect("read");
    o.phone.send_group_reads(T2 + SEC).expect("send");
    // The laptop acknowledges it, directly and in the mailbox, and does nothing with it.
    let ids: Vec<String> = o.phone.own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
    let laptop = o.laptop.cert().device_sign_pub;
    o.phone.delivered(&laptop, &ids).expect("delivered");
    o.phone.own_mailed(&ids, T2 + 2 * SEC).expect("mailed");
    assert_eq!(direct(&mut o.phone, &mut o.tablet, T2 + 3 * SEC), [read_event(&o.uid)]);
    assert_eq!(counts(&o, T2 + 3 * SEC), [0, 1, 0]);
    // Nothing is sent again for it.
    for s in 1..10 {
        let now = T2 + s * MINUTE;
        assert!(!o.phone.send_group_reads(now).expect("send"));
        assert_eq!(queued(&o.phone, now), 0);
    }
}

#[test]
fn a_note_from_elsewhere_or_from_a_removed_device_is_refused() {
    let mut o = own();
    write(&mut o, "one", T2);
    // Bob's own note, for his other device.
    let mut bob2 = link_in(store(), &mut o.bob, T2);
    introduce(&mut bob2, &mut o.bob, T2 + 1);
    settle(&mut [&mut o.bob, &mut bob2], T2 + 2);
    let now = T2 + HOUR;
    o.phone.send_text(&o.uid, "for Bob", None, now).expect("send");
    direct(&mut o.phone, &mut o.bob, now);
    assert!(o.bob.mark_read(&o.uid, now + SEC).expect("read"));
    assert!(o.bob.send_group_reads(now + SEC).expect("send"));
    for e in o.bob.own_mail_due().expect("own") {
        assert!(o.phone.receive(&e, now + 2 * SEC).is_err());
    }
    // The tablet's note comes after it was removed.
    o.tablet.mark_read(&o.uid, now + SEC).expect("read");
    o.tablet.send_group_reads(now + SEC).expect("send");
    let gone = o.tablet.cert().device_sign_pub;
    o.phone.remove_own_device(&gone, now + MINUTE).expect("remove");
    for e in o.tablet.own_mail_due().expect("own") {
        assert!(o.phone.receive(&e, now + 2 * MINUTE).is_err());
    }
    assert_eq!(unread(&o.phone, &o.uid, now + 2 * MINUTE), 1);
}

#[test]
fn a_note_of_another_account_changes_nothing() {
    let mut o = own();
    write(&mut o, "one", T2);
    let bob = RootKey::from_seed(&phrase_to_seed(&o.bob.phrase()).expect("seed"));
    let dev = DeviceKeys::generate();
    let cert = DeviceCert::issue(&bob, dev.sign_public(), dev.enc_public(), 1, T2, T2 + 30 * 24 * HOUR);
    let body = Body::note(|b| {
        b.group_reads = Some(vec![GroupRead { group_uid_hex: hex::encode(o.uid), read_ms: T2 }]);
    });
    let (me, him) = (o.phone.root(), o.bob.root());
    // In the phone's own conversation, and in the chat of the two.
    for (n, conv_uid) in [dm_conv_uid(&me, &me), dm_conv_uid(&me, &him)].into_iter().enumerate() {
        let note = seal(&Seal {
            kind: Kind::Edit,
            conv_uid,
            mailbox_tag: mailbox_tag(&me),
            hlc_ms: T2 + 1,
            random_id: 1 + n as i64,
            expires_at_ms: T2 + DEFAULT_TTL_MS,
            body_json: &body.to_json(),
            sender: &dev,
            sender_cert: &cert,
            recipients: &[o.phone.cert().device_enc_pub],
            pq_keys: &[],
            pq_signer: None,
        })
        .expect("seal");
        let taken = o.phone.receive(&note, T2 + SEC);
        assert!(!matches!(taken, Ok(Event::GroupsRead { .. })), "{taken:?}");
        assert_eq!(unread(&o.phone, &o.uid, T2 + SEC), 1);
    }
}

#[test]
fn a_message_dated_ahead_does_not_hide_the_ones_after_it() {
    let mut o = own();
    write(&mut o, "now", T2);
    // Bob's clock is 3 minutes ahead, Chan's far.
    let far = T2 + 5 * HOUR;
    let at = T2 + MINUTE;
    o.bob.send_text(&o.uid, "on its way", None, at).expect("send");
    let on_its_way = [post(&mut o.bob, &o.phone, at), post(&mut o.bob, &o.laptop, at)];
    o.bob.send_text(&o.uid, "3 minutes ahead", None, T2 + 3 * MINUTE).expect("send");
    o.chan.send_text(&o.uid, "far ahead", None, far).expect("send");
    for e in o.bob.due(T2 + 3 * MINUTE).expect("due").iter().chain(&o.chan.due(far).expect("due")) {
        let to = [&mut o.phone, &mut o.laptop].into_iter();
        for d in to.filter(|d| d.cert().device_sign_pub == e.device_sign_pub) {
            for env in &e.envelopes {
                d.receive(env, T2 + SEC).expect("receive");
            }
        }
    }
    assert_eq!(unread(&o.phone, &o.uid, T2 + SEC), 2, "the one far ahead doesn't count yet");
    assert!(o.phone.mark_read(&o.uid, T2 + SEC).expect("read"));
    assert_eq!(unread(&o.phone, &o.uid, T2 + SEC), 0);
    // The note names nothing later than the phone's clock; the rest follows when it is time.
    assert!(o.phone.send_group_reads(T2 + SEC).expect("send"));
    direct(&mut o.phone, &mut o.laptop, T2 + 2 * SEC);
    assert_eq!(unread(&o.laptop, &o.uid, T2 + 2 * SEC), 1);
    // A message that comes meanwhile makes no note: nothing was read since.
    for (d, mail) in [&mut o.phone, &mut o.laptop].into_iter().zip(&on_its_way) {
        assert_eq!(mail.len(), 1);
        d.receive(&mail[0], at).expect("receive");
    }
    assert!(!o.phone.send_group_reads(at).expect("send"));
    assert!(o.phone.send_group_reads(T2 + 4 * MINUTE).expect("send"));
    let note = o.phone.own_mail_due().expect("own").pop().expect("note");
    // A device whose clock is more than 10 minutes behind ignores it.
    assert_eq!(o.tablet.receive(&note, T2 - 8 * MINUTE).expect("receive"), Event::Ignored);
    direct(&mut o.phone, &mut o.laptop, T2 + 4 * MINUTE);
    assert_eq!(unread(&o.laptop, &o.uid, T2 + 4 * MINUTE), 0);
    // What comes after is unread as always, and in its time the other message too.
    write(&mut o, "later", T2 + HOUR);
    assert_eq!(unread(&o.phone, &o.uid, T2 + HOUR), 1);
    assert_eq!(unread(&o.phone, &o.uid, far), 2);
}

#[test]
fn a_note_names_200_groups_and_the_next_one_the_rest() {
    let (mut phone, mut bob) = (new("Alice", T0), new("Bob", T0));
    meet(&mut phone, &mut bob, T0 + 1);
    let mut laptop = link_in(store(), &mut phone, T0 + HOUR);
    introduce(&mut laptop, &mut phone, T0 + HOUR + 1);
    settle(&mut [&mut phone, &mut laptop, &mut bob], T0 + 2 * HOUR);
    let now = T0 + 3 * HOUR;
    for i in 0..210 {
        let g = bob.create_group(&format!("Group {i}"), &[phone.root()], now + i).expect("group");
        bob.send_text(&uid_of(&g.uid_hex), "x", None, now + i).expect("send");
    }
    for r in 0..5 {
        for d in [&mut phone, &mut laptop] {
            direct(&mut bob, d, now + MINUTE + r);
        }
    }
    let groups = phone.groups().expect("groups");
    assert_eq!(groups.len(), 210);
    for g in &groups {
        assert!(phone.mark_read(&uid_of(&g.uid_hex), now + HOUR).expect("read"));
    }
    let mut sent = 0;
    while phone.send_group_reads(now + HOUR + sent * 10 * SEC).expect("send") {
        sent += 1;
    }
    let marks = notes(&phone, &mut laptop, now + 2 * HOUR);
    assert_eq!(marks.len() as i64, sent);
    assert!(marks.iter().all(|m| m.len() <= 200));
    assert_eq!(marks.iter().map(Vec::len).sum::<usize>(), 210);
}
