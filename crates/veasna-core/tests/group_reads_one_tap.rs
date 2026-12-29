//! Read marks of groups for a device that approved this one and isn't on its list (PROTOCOL §7.2.2).

mod common;
use common::*;
use veasna_core::{Core, Event, Store};
use veasna_proto::body::Body;
use veasna_proto::envelope::{DEFAULT_TTL_MS, Envelope, Kind, Seal, seal};
use veasna_proto::group_approval::GroupApproval;
use veasna_proto::group_sync::{GroupList, GroupPart, key_proof};
use veasna_proto::identity::{DeviceCert, DeviceKeys, RootKey, dm_conv_uid, mailbox_tag, phrase_to_seed};

const SEC: i64 = 1000;
/// When the phone approves the tablet, and when the tests start reading.
const TAP: i64 = T1 + 10 * HOUR;
const T2: i64 = T1 + 20 * HOUR;

/// Alice's phone, and her tablet set up from the 24 words, which was approved on the phone and has its
/// groups from there. The phone isn't on the tablet's list. Nothing is left to send.
fn one_tap(tablet: Store) -> (Trip, Core) {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut tablet = Core::restore(tablet, &phone.phrase(), "Alice", T1).expect("tablet");
    introduce(&mut tablet, &mut phone, T1 + 1);
    settle_groups(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], T1 + MINUTE);
    phone.approve_for_groups(&[key(&tablet)], TAP).expect("approve");
    carry(&mut phone, &mut tablet, TAP + 1);
    sync_all(&mut phone, &mut tablet, TAP + 2);
    assert_eq!(group_texts(&tablet, &uid), group_texts(&phone, &uid));
    all_told(&mut [&mut phone, &mut tablet, &mut bob, &mut chan], TAP + HOUR);
    assert!(lists(&phone, &tablet, T2) && !lists(&tablet, &phone, T2));
    (Trip { phone, bob, chan, uid }, tablet)
}

/// Sends and delivers everything that waits, with the marks.
fn all_told(all: &mut [&mut Core], at: i64) {
    settle_groups(all, at);
    for d in all.iter_mut() {
        d.send_group_reads(at + HOUR).expect("marks");
    }
    settle_groups(all, at + 2 * HOUR);
}

fn lists(of: &Core, to: &Core, now: i64) -> bool {
    let id = hex::encode(key(to));
    of.own_devices(now).expect("devices").iter().any(|d| d.device_hex == id && d.groups)
}

/// Bob writes, and these devices get it.
fn write(bob: &mut Core, uid: &[u8; 32], to: &mut [&mut Core], text: &str, at: i64) {
    bob.send_text(uid, text, None, at).expect("send");
    for d in to {
        direct(bob, d, at);
    }
}

/// What waits in `of` for the account's other devices.
fn for_own(of: &Core, now: i64) -> Vec<([u8; 32], Envelope)> {
    let due = of.due(now).expect("due").into_iter().filter(|o| o.root == of.root());
    due.flat_map(|o| o.envelopes.into_iter().map(move |e| (o.device_sign_pub, e))).collect()
}

fn read_event(uid: &[u8; 32]) -> Event {
    Event::GroupsRead { groups_hex: vec![hex::encode(uid)] }
}

fn message(of: &Core, uid: &[u8; 32], text: &str) -> veasna_core::Message {
    of.messages(uid, 100).expect("messages").into_iter().find(|m| m.text == text).expect("message")
}

#[test]
fn one_tap_is_enough_for_the_marks_in_both_directions() {
    let (Trip { mut phone, mut bob, uid, .. }, mut tablet) = one_tap(store());
    write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "one", T2);
    write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "two", T2 + 1);
    let mut now = T2 + MINUTE;
    for (n, tablet_reads) in [true, false].into_iter().enumerate() {
        let (from, to) = if tablet_reads { (&mut tablet, &mut phone) } else { (&mut phone, &mut tablet) };
        assert_eq!((unread(from, &uid, now), unread(to, &uid, now)), (2, 2));
        // Half way, and to the end.
        for left in [1, 0] {
            let newest = if left == 1 { "one" } else { "two" };
            let newest = if n == 0 { newest.to_string() } else { format!("{newest} again") };
            let id = message(from, &uid, &newest).id;
            assert!(from.mark_read_to(&uid, id, now).expect("read"));
            assert!(from.send_group_reads(now).expect("send"));
            let waits = for_own(from, now);
            assert_eq!(waits.iter().map(|(d, _)| *d).collect::<Vec<_>>(), [key(to)], "one note");
            assert_eq!(direct(from, to, now + 1), [read_event(&uid)]);
            assert_eq!(unread(to, &uid, now + 1), left);
            assert!(!from.send_group_reads(now + MINUTE).expect("again"));
            assert!(!to.send_group_reads(now + MINUTE).expect("an answer"));
            now += HOUR;
        }
        if n == 0 {
            write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "one again", now);
            write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "two again", now + 1);
            now += MINUTE;
        }
    }
    assert!(!lists(&tablet, &phone, now), "nobody was put on the list");
}

#[test]
fn everything_else_still_waits_for_the_tap_on_the_tablet() {
    let (Trip { mut phone, mut bob, uid, .. }, mut tablet) = one_tap(store());
    write(&mut bob, &uid, &mut [&mut tablet], "for the tablet", T2);
    let only = message(&tablet, &uid, "for the tablet").env_id;
    bob.send_file(&uid, b"content", "group.txt", "text/plain", T2 + 1).expect("file");
    direct(&mut bob, &mut tablet, T2 + 2);
    let missing = tablet.missing_blobs().expect("missing");
    let sha = missing.iter().find(|b| b.file_name == "group.txt").expect("the file").sha256_hex.clone();
    let data = bob.blob(&sha).expect("blob").expect("held");
    tablet.store_blob(&sha, &data, T2 + 3).expect("store");
    tablet.mark_read(&uid, T2 + SEC).expect("read");
    assert!(tablet.send_group_reads(T2 + SEC).expect("send"));
    direct(&mut tablet, &mut phone, T2 + 2 * SEC);
    for r in 0..3 {
        let now = T2 + HOUR + r * HOUR;
        for tablet_dials in [true, false] {
            let moved = if tablet_dials {
                sync_all(&mut tablet, &mut phone, now)
            } else {
                sync_all(&mut phone, &mut tablet, now + 1)
            };
            let said: String =
                moved.said.iter().filter(|(k, _)| *k == key(&tablet)).map(|(_, s)| s.as_str()).collect();
            assert!(said.contains(r#""wait":true"#), "{said}");
            for no in [only.as_str(), r#""states":"#, r#""list":"#, r#""reads":"#, r#""approvals":"#] {
                assert!(!said.contains(no), "{no}: {said}");
            }
        }
    }
    assert!(!group_texts(&phone, &uid).contains(&"for the tablet".to_string()));
    assert!(tablet.sync_blob(&sha, phone.cert(), T2 + 5 * HOUR).expect("blob").is_none());
    assert!(!lists(&tablet, &phone, T2 + 5 * HOUR));
}

#[test]
fn a_third_device_gets_the_mark_from_the_one_that_approved() {
    let (Trip { mut phone, mut bob, mut chan, uid }, mut tablet) = one_tap(store());
    let mut laptop = link_in(store(), &mut phone, T2);
    introduce(&mut laptop, &mut phone, T2 + 1);
    settle_groups(&mut [&mut phone, &mut tablet, &mut laptop, &mut bob, &mut chan], T2 + MINUTE);
    sync_all(&mut laptop, &mut phone, T2 + HOUR);
    all_told(&mut [&mut phone, &mut tablet, &mut laptop, &mut bob, &mut chan], T2 + 2 * HOUR);
    let now = T2 + 10 * HOUR;
    write(&mut bob, &uid, &mut [&mut phone, &mut tablet, &mut laptop], "one", now);
    tablet.mark_read(&uid, now + SEC).expect("read");
    assert!(tablet.send_group_reads(now + SEC).expect("send"));
    let to: Vec<_> = for_own(&tablet, now + SEC).into_iter().map(|(d, _)| d).collect();
    assert_eq!(to, [key(&phone)], "only the one that approved it");
    direct(&mut tablet, &mut phone, now + 2 * SEC);
    assert_eq!((unread(&phone, &uid, now + MINUTE), unread(&laptop, &uid, now + MINUTE)), (0, 1));
    sync_all(&mut phone, &mut laptop, now + MINUTE);
    assert_eq!(unread(&laptop, &uid, now + MINUTE), 0);
}

#[test]
fn a_mark_waits_until_the_device_is_known_to_have_the_group() {
    // The laptop gives the tablet the groups; the phone is the one that approved it.
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut laptop = link_in(store(), &mut phone, T1);
    introduce(&mut laptop, &mut phone, T1 + 1);
    settle_groups(&mut [&mut phone, &mut laptop, &mut bob, &mut chan], T1 + MINUTE);
    sync_all(&mut laptop, &mut phone, T1 + HOUR);
    let mut tablet = linked(&phone, T1 + 2 * HOUR);
    introduce(&mut tablet, &mut phone, T1 + 2 * HOUR + 1);
    settle_groups(&mut [&mut phone, &mut laptop, &mut tablet, &mut bob, &mut chan], T1 + 3 * HOUR);
    phone.approve_for_groups(&[key(&tablet)], TAP).expect("approve");
    settle(&mut [&mut phone, &mut laptop, &mut tablet], TAP + 1);
    assert!(lists(&laptop, &tablet, TAP + HOUR));
    sync_all(&mut laptop, &mut tablet, TAP + HOUR);
    assert_eq!(group_texts(&tablet, &uid), group_texts(&phone, &uid));

    write(&mut bob, &uid, &mut [&mut phone, &mut laptop, &mut tablet], "one", T2);
    tablet.mark_read(&uid, T2 + SEC).expect("read");
    let before = queued(&tablet, T2 + SEC);
    for m in 1..100 {
        assert!(!tablet.send_group_reads(T2 + m * MINUTE).expect("nobody to tell"));
    }
    assert_eq!(queued(&tablet, T2 + SEC), before);
    // The phone's next list proves that it holds the group's key.
    let now = T2 + 2 * HOUR;
    sync_all(&mut phone, &mut tablet, now);
    assert!(tablet.send_group_reads(now + 1).expect("send"));
    assert_eq!(direct(&mut tablet, &mut phone, now + 2), [read_event(&uid)]);
    assert_eq!(unread(&phone, &uid, now + 2), 0);
    assert!(!tablet.send_group_reads(now + HOUR).expect("again"));
}

#[test]
fn a_group_the_other_device_does_not_have_stays_out_of_its_note() {
    let (Trip { mut phone, mut bob, uid, .. }, mut tablet) = one_tap(store());
    write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "one", T2);
    let g = bob.create_group("New", &[phone.root()], T2 + 1).expect("group");
    let new = uid_of(&g.uid_hex);
    bob.send_text(&new, "first", None, T2 + 2).expect("send");
    direct(&mut bob, &mut tablet, T2 + 3);
    for u in [&uid, &new] {
        assert!(tablet.mark_read(u, T2 + SEC).expect("read"));
    }
    assert!(tablet.send_group_reads(T2 + SEC).expect("send"));
    assert!(!tablet.send_group_reads(T2 + MINUTE).expect("nothing more"));
    // The group reaches the phone before the note does, so it would take that mark.
    direct(&mut bob, &mut phone, T2 + 2 * MINUTE);
    assert_eq!(unread(&phone, &new, T2 + 2 * MINUTE), 1);
    assert_eq!(direct(&mut tablet, &mut phone, T2 + 3 * MINUTE), [read_event(&uid)]);
    assert_eq!(unread(&phone, &new, T2 + 3 * MINUTE), 1);
    // Once the phone lists the group, the mark that waited goes out.
    sync_all(&mut phone, &mut tablet, T2 + HOUR);
    assert!(tablet.send_group_reads(T2 + HOUR + 1).expect("send"));
    assert_eq!(direct(&mut tablet, &mut phone, T2 + HOUR + 2), [read_event(&new)]);
}

/// Another own device, by its bare keys, so that a test says what it sends and reads what it gets.
struct Bare {
    dev: DeviceKeys,
    cert: DeviceCert,
}

impl Bare {
    fn new(of: &Core, at: i64) -> Self {
        let root = RootKey::from_seed(&phrase_to_seed(&of.phrase()).expect("seed"));
        let dev = DeviceKeys::generate();
        let cert = DeviceCert::issue(&root, dev.sign_public(), dev.enc_public(), 1, at, at + 300 * 24 * HOUR);
        Self { dev, cert }
    }

    fn approves(&self, to: &Core, at_ms: i64, start: bool) -> GroupApproval {
        GroupApproval::sign(&self.dev, &to.root(), &key(to), at_ms, start)
    }

    /// An own-device note with approvals.
    fn note(&self, to: &Core, approvals: Vec<GroupApproval>, at: i64) -> Envelope {
        let me = to.root();
        seal(&Seal {
            kind: Kind::Edit,
            conv_uid: dm_conv_uid(&me, &me),
            mailbox_tag: mailbox_tag(&me),
            hlc_ms: at,
            random_id: 1,
            expires_at_ms: at + DEFAULT_TTL_MS,
            body_json: &Body::note(|b| b.group_approvals = Some(approvals)).to_json(),
            sender: &self.dev,
            sender_cert: &self.cert,
            recipients: &[to.cert().device_enc_pub],
            pq_keys: &[],
            pq_signer: None,
        })
        .expect("seal")
    }

    /// `l` with the proof that this device, sending it to `to`, holds the group key `k` for its epoch.
    fn proves(&self, to: &Core, l: &GroupList, k: &[u8; 32]) -> GroupList {
        let uid = uid_of(&l.group_uid_hex);
        proven(l, key_proof(k, &to.root(), &uid, l.epoch, &self.cert.device_sign_pub, &key(to)))
    }

    /// Lists groups in a sync with `to`. Nothing about groups comes back.
    fn lists(&self, to: &mut Core, list: Vec<GroupList>, now: i64) {
        let part = GroupPart { list: Some(list), ..GroupPart::marker() };
        let a = to.sync_respond(&[], 0, Some(&part), &self.cert, now).expect("respond");
        assert!(a.envelopes.iter().all(|e| e.group_epoch.is_none()));
        let g = a.groups.expect("the field");
        assert!(g.wait && g.list.is_none() && g.states.is_empty() && g.reads.is_empty());
        assert!(g.approvals.is_empty());
    }

    /// What the notes that wait for this device say.
    fn told(&self, by: &Core, now: i64) -> Vec<Body> {
        let mine = for_own(by, now).into_iter().filter(|(d, _)| *d == self.cert.device_sign_pub);
        let open = |e: Envelope| e.open(&self.dev, now, &[]).ok().map(|o| Body::parse(&o.body_json));
        mine.filter_map(|(_, e)| open(e)).filter(|b| b.group_reads.is_some()).collect()
    }
}

fn proven(l: &GroupList, proof: [u8; 32]) -> GroupList {
    GroupList { key_proof: Some(hex::encode(proof)), ..l.clone() }
}

/// The key of the group's epoch, as another member hands it to a new device of theirs.
fn group_key(member: &mut Core, uid: &[u8; 32], now: i64) -> [u8; 32] {
    let new = Bare::new(member, T1);
    member.receive(&new.note(member, Vec::new(), now), now).expect("known");
    member.approve_for_groups(&[new.cert.device_sign_pub], now).expect("approve");
    let part = GroupPart { list: Some(Vec::new()), ..GroupPart::marker() };
    let a = member.sync_respond(&[], 0, Some(&part), &new.cert, now).expect("respond");
    let states = a.groups.expect("the field").states;
    let s = states.iter().find(|s| s.group_uid_hex == hex::encode(uid)).expect("the group");
    s.epoch_keys().into_iter().find(|(e, _)| *e == s.epoch).expect("its key").1
}

/// The entry of a device that says it holds the group as `of` does, with these messages and no proof: all
/// of it stands on the outside of an envelope.
fn entry(of: &Core, uid: &[u8; 32], ids: Vec<String>) -> GroupList {
    let epoch = of.group_at(uid, T2).expect("group").expect("known").epoch;
    GroupList {
        group_uid_hex: hex::encode(uid),
        epoch,
        keys: vec![(1, epoch)],
        hlcs: vec![T1; ids.len()],
        ids,
        ..GroupList::default()
    }
}

#[test]
fn only_a_proof_of_the_key_is_enough() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let k = group_key(&mut chan, &uid, T2);
    let other = Bare::new(&phone, T1);
    let note = other.note(&phone, vec![other.approves(&phone, T2, false)], T2);
    phone.receive(&note, T2).expect("note");
    write(&mut bob, &uid, &mut [&mut phone], "one", T2);
    let g = bob.create_group("New", &[phone.root()], T2 + 1).expect("group");
    let new = uid_of(&g.uid_hex);
    bob.send_text(&new, "first", None, T2 + 2).expect("send");
    direct(&mut bob, &mut phone, T2 + 3);
    phone.mark_read(&uid, T2 + SEC).expect("read");
    phone.mark_read(&new, T2 + SEC).expect("read");
    let held = message(&phone, &uid, "one").env_id;
    let claim = entry(&phone, &uid, vec![held.clone()]);
    let good = other.proves(&phone, &entry(&phone, &uid, Vec::new()), &k);
    let (root, e, a, me) = (phone.root(), claim.epoch, other.cert.device_sign_pub, key(&phone));
    let foreign = DeviceKeys::generate().sign_public();
    let next = GroupList { epoch: e + 1, keys: vec![(1, e + 1)], ..claim.clone() };
    let forged = [
        GroupList { group_uid_hex: hex::encode(uid), ..GroupList::default() },
        // It knows the outside of an envelope and claims the key.
        claim.clone(),
        other.proves(&phone, &claim, &[0; 32]),
        GroupList { key_proof: Some(String::new()), ..claim.clone() },
        // The proof of another device, for another device, and another account's.
        proven(&claim, key_proof(&k, &root, &uid, e, &foreign, &me)),
        proven(&claim, key_proof(&k, &root, &uid, e, &a, &foreign)),
        proven(&claim, key_proof(&k, &bob.root(), &uid, e, &a, &me)),
        // Of another group and epoch.
        proven(&claim, key_proof(&k, &root, &new, e, &a, &me)),
        proven(&claim, key_proof(&k, &root, &uid, e + 1, &a, &me)),
        GroupList { key_proof: good.key_proof.clone(), ..entry(&phone, &new, vec![held]) },
        GroupList { key_proof: good.key_proof.clone(), ..next.clone() },
        // Good in itself, for an epoch that isn't the one held here, and for a group it left.
        other.proves(&phone, &next, &k),
        GroupList { left: true, ..good.clone() },
    ];
    let mut now = T2 + HOUR;
    for (n, l) in forged.into_iter().enumerate() {
        other.lists(&mut phone, vec![l], now);
        assert!(!phone.send_group_reads(now + SEC).expect("send"), "case {n}");
        assert!(other.told(&phone, now + SEC).is_empty());
        now += HOUR;
    }
    // It has the group: only that one is named.
    other.lists(&mut phone, vec![good.clone()], now);
    assert!(phone.send_group_reads(now + SEC).expect("send"));
    let told = other.told(&phone, now + SEC);
    let [body] = told.as_slice() else { panic!("{} notes", told.len()) };
    let reads = body.group_reads.as_ref().expect("marks");
    assert_eq!(reads.iter().map(|r| r.group_uid_hex.as_str()).collect::<Vec<_>>(), [hex::encode(uid)]);
    // Left there: nothing more about it.
    now += HOUR;
    other.lists(&mut phone, vec![GroupList { left: true, ..good }], now);
    write(&mut bob, &uid, &mut [&mut phone], "two", now);
    phone.mark_read(&uid, now + SEC).expect("read");
    assert!(!phone.send_group_reads(now + MINUTE).expect("send"));
}

#[test]
fn only_a_valid_approval_that_counts_makes_a_note() {
    let foreign = DeviceKeys::generate();
    for case in 0..9 {
        let Trip { mut phone, mut bob, mut chan, uid } = trip();
        let k = group_key(&mut chan, &uid, T2);
        let other = Bare::new(&phone, T1);
        let ok = other.approves(&phone, T2, false);
        let (root, me) = (phone.root(), key(&phone));
        let approvals = match case {
            0 | 1 => vec![ok],
            2 => Vec::new(),
            // Signed by another device, in its name.
            3 => {
                let by_hex = hex::encode(other.cert.device_sign_pub);
                vec![GroupApproval { by_hex, ..GroupApproval::sign(&foreign, &root, &me, T2, false) }]
            }
            // For another account, and for another device.
            4 => vec![GroupApproval::sign(&other.dev, &bob.root(), &me, T2, false)],
            5 => vec![GroupApproval::sign(&other.dev, &root, &foreign.sign_public(), T2, false)],
            6 => vec![other.approves(&phone, T2 + 11 * MINUTE, false)],
            7 => vec![GroupApproval { at_ms: T2 - 1, ..ok }],
            _ => vec![other.approves(&phone, T2, true)],
        };
        phone.receive(&other.note(&phone, approvals, T2), T2).expect("note");
        write(&mut bob, &uid, &mut [&mut phone], "one", T2 + 1);
        // It says that this device's groups don't wait there; alone that isn't an approval.
        let l = other.proves(&phone, &entry(&phone, &uid, Vec::new()), &k);
        other.lists(&mut phone, vec![l], T2 + MINUTE);
        phone.mark_read(&uid, T2 + MINUTE).expect("read");
        if case == 1 {
            phone.remove_own_device(&other.cert.device_sign_pub, T2 + 2 * MINUTE).expect("remove");
        }
        let now = T2 + 3 * MINUTE;
        assert_eq!(phone.send_group_reads(now).expect("send"), case == 0, "case {case}");
        assert_eq!(other.told(&phone, now).len(), usize::from(case == 0), "case {case}");
    }
}

#[test]
fn a_mark_from_before_the_approval_is_kept_for_the_giver() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let k = group_key(&mut chan, &uid, T2);
    let other = Bare::new(&phone, T1);
    // Known, with the group, and without an approval.
    phone.receive(&other.note(&phone, Vec::new(), T2), T2).expect("note");
    write(&mut bob, &uid, &mut [&mut phone], "one", T2 + 1);
    let one = message(&phone, &uid, "one");
    phone.mark_read(&uid, T2 + SEC).expect("read");
    let l = other.proves(&phone, &entry(&phone, &uid, Vec::new()), &k);
    other.lists(&mut phone, vec![l], T2 + MINUTE);
    for h in 1..30 {
        assert!(!phone.send_group_reads(T2 + h * HOUR).expect("send"), "hour {h}");
    }
    assert!(other.told(&phone, T2 + 30 * HOUR).is_empty());
    let now = T2 + 30 * HOUR;
    let approval = other.approves(&phone, now, false);
    phone.receive(&other.note(&phone, vec![approval], now), now).expect("note");
    assert!(phone.send_group_reads(now + SEC).expect("send"));
    let told = other.told(&phone, now + SEC);
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].group_reads.as_ref().expect("marks")[0].read_ms, one.hlc_ms);
    for h in 1..30 {
        assert!(!phone.send_group_reads(now + h * HOUR).expect("send"), "hour {h}");
    }
}

#[test]
fn a_device_that_comes_onto_the_list_later_gets_no_second_note() {
    for told_before in [true, false] {
        let (Trip { mut phone, mut bob, uid, .. }, mut tablet) = one_tap(store());
        write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "one", T2);
        tablet.mark_read(&uid, T2 + SEC).expect("read");
        let mut now = T2 + SEC;
        if told_before {
            assert!(tablet.send_group_reads(now).expect("send"));
            direct(&mut tablet, &mut phone, now);
        }
        now += MINUTE;
        tablet.approve_for_groups(&[key(&phone)], now).expect("approve");
        direct(&mut tablet, &mut phone, now);
        now += MINUTE;
        assert_eq!(tablet.send_group_reads(now).expect("send"), !told_before);
        direct(&mut tablet, &mut phone, now);
        assert_eq!(unread(&phone, &uid, now), 0);
        for h in 1..30 {
            assert!(!tablet.send_group_reads(now + h * HOUR).expect("send"), "hour {h}");
        }
        now += 30 * HOUR;
        write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "two", now);
        tablet.mark_read(&uid, now + SEC).expect("read");
        assert!(tablet.send_group_reads(now + SEC).expect("send"));
        let to: Vec<_> = for_own(&tablet, now + SEC).into_iter().map(|(d, _)| d).collect();
        assert_eq!(to, [key(&phone)], "one note");
    }
}

#[test]
fn an_older_app_is_told_nothing() {
    let Trip { mut phone, mut bob, mut chan, uid } = trip();
    let mut old = linked(&phone, T1);
    introduce(&mut old, &mut phone, T1 + 1);
    settle_groups(&mut [&mut phone, &mut old, &mut bob, &mut chan], T1 + MINUTE);
    write(&mut bob, &uid, &mut [&mut phone], "one", T2);
    phone.mark_read(&uid, T2 + SEC).expect("read");
    for r in 0..3 {
        let now = T2 + (r + 1) * HOUR;
        // It neither approves nor lists: the field is missing in what it says.
        let offer = old.sync_offer_to(&key(&phone), 0).expect("offer");
        let a = phone.sync_respond(&offer, 0, None, old.cert(), now).expect("respond");
        assert!(a.groups.is_none());
        let before = queued(&phone, now);
        assert!(!phone.send_group_reads(now + SEC).expect("send"));
        assert_eq!(queued(&phone, now), before);
    }
}

#[test]
fn a_restart_neither_loses_nor_repeats_a_mark_and_then_it_is_quiet_for_a_day() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("tablet.db");
    let open = || Store::open(path.to_str().expect("path"), &[7; 32]).expect("store");
    let (Trip { mut phone, mut bob, uid, .. }, mut tablet) = one_tap(open());
    write(&mut bob, &uid, &mut [&mut phone, &mut tablet], "one", T2);
    tablet.mark_read(&uid, T2 + SEC).expect("read");
    drop(tablet);
    let mut tablet = Core::load(open()).expect("load");
    assert!(tablet.send_group_reads(T2 + 2 * SEC).expect("send"));
    drop(tablet);
    let mut tablet = Core::load(open()).expect("load");
    assert!(!tablet.send_group_reads(T2 + MINUTE).expect("again"));
    assert_eq!(direct(&mut tablet, &mut phone, T2 + MINUTE), [read_event(&uid)]);
    let mailed: Vec<String> = tablet.own_mail_due().expect("mail").into_iter().map(|e| e.id).collect();
    tablet.own_mailed(&mailed, T2 + MINUTE).expect("mailed");

    let start = T2 + HOUR;
    for m in 0..24 * 6 {
        let now = start + m * 10 * MINUTE;
        let a = sync_all(&mut tablet, &mut phone, now);
        let b = sync_all(&mut phone, &mut tablet, now + SEC);
        if m > 2 {
            assert!(a.nothing() && b.nothing(), "round {m}: {a:?} {b:?}");
        }
        for d in [&mut phone, &mut tablet] {
            assert!(!d.send_group_reads(now + 2 * SEC).expect("send"), "round {m}");
            assert!(for_own(d, now + 2 * SEC).is_empty(), "round {m}");
        }
        if m == 70 {
            drop(tablet);
            tablet = Core::load(open()).expect("load");
        }
    }
    assert_eq!((unread(&phone, &uid, start), unread(&tablet, &uid, start)), (0, 0));
}
