//! What an own device that isn't on the list says about a group, with states and events made here.

use super::*;
use crate::Store;
use veasna_proto::ballot::Ballot;
use veasna_proto::envelope::{self, Kind, Seal};
use veasna_proto::group::{GroupEvent, GroupSeal, seal_group};
use veasna_proto::group_admin::GroupRemoved;
use veasna_proto::group_approval::GroupApproval;
use veasna_proto::group_sync::{GroupPart, StateFields};
use veasna_proto::identity::{CERT_LIFE_MS, DeviceCert, DeviceKeys, mailbox_tag};

const T0: i64 = 1_767_225_600_000;
const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const UID: [u8; 32] = [5; 32];
/// Someone whom only an unproved state names.
const NOBODY_KNOWN: PublicKey = [3; 32];
const FAR: u64 = 1 << 40;

fn open(path: &str) -> Store {
    Store::open(path, &[7; 32]).expect("store")
}

/// Another device of the account, by its bare keys.
struct Dev {
    keys: DeviceKeys,
    cert: DeviceCert,
}

impl Dev {
    fn new(of: &Core, at: i64) -> Self {
        let keys = DeviceKeys::generate();
        let cert =
            DeviceCert::issue(&of.root, keys.sign_public(), keys.enc_public(), 1, at, at + CERT_LIFE_MS);
        of.store_cert(&cert).expect("store");
        Self { keys, cert }
    }

    fn id(&self) -> PublicKey {
        self.cert.device_sign_pub
    }
}

/// Alice's device from the 24 words, two others of her account that it doesn't know, and Bob.
struct World {
    n: Core,
    a: Dev,
    x: Dev,
    bob: Core,
}

fn deliver(from: &mut Core, to: &mut Core, now: i64) {
    for o in from.due(now).expect("due") {
        if o.device_sign_pub == to.cert().device_sign_pub {
            for e in &o.envelopes {
                let _ = to.receive(e, now);
            }
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
    }
}

fn world_in(store: Store) -> World {
    let phone = Core::create(open(":memory:"), "Alice", T0).expect("phone");
    let mut n = Core::restore(store, &phone.phrase(), "Alice", T0).expect("restore");
    let mut bob = Core::create(open(":memory:"), "Bob", T0).expect("bob");
    let link = bob.card_link("https://relay.example.org/", &[], T0).expect("link");
    n.add_contact(&link, "hi", T0).expect("add");
    deliver(&mut n, &mut bob, T0 + 1);
    bob.accept_contact(&n.root(), T0 + 2).expect("accept");
    deliver(&mut bob, &mut n, T0 + 3);
    let (a, x) = (Dev::new(&n, T0), Dev::new(&n, T0));
    World { n, a, x, bob }
}

fn world() -> World {
    world_in(open(":memory:"))
}

/// The order is the one that an event without `order_hex` leaves, as [`event`] makes them.
fn state(members: &[PublicKey], title: &str, epoch: u64, key: u8) -> GroupState {
    let st = State {
        members: members.to_vec(),
        order: Vec::new(),
        admins: Vec::new(),
        owner: None,
        title: title.into(),
        succession: None,
    }
    .tidy();
    GroupState {
        group_uid_hex: hex::encode(UID),
        epoch,
        state: Some(StateFields::from(&st)),
        keys: vec![(epoch, hex::encode([key; 32]))],
        ..GroupState::default()
    }
}

impl World {
    fn people(&self) -> Vec<PublicKey> {
        vec![self.n.root(), self.bob.root()]
    }

    /// The group as it is: epoch 3.
    fn real(&self) -> GroupState {
        state(&self.people(), "Trip", 3, 3)
    }

    /// The same group with other people, another key and an epoch far ahead.
    fn far_off(&self) -> GroupState {
        let mut people = self.people();
        people.push(NOBODY_KNOWN);
        state(&people, "Other", FAR, 9)
    }

    fn row(&self) -> Row {
        self.n.group_row(&UID).expect("row").expect("held")
    }

    fn shown(&self) -> (String, u64, i64) {
        let g = self.row();
        (g.title, g.epoch, g.basis)
    }

    fn asked(&self) -> Vec<String> {
        match self.n.group_question(&UID).expect("question") {
            Some(q) => q.devices.into_iter().filter(|d| !d.said_no).map(|d| d.device_hex).collect(),
            None => Vec::new(),
        }
    }

    /// Bob changes the group, and this device hears of it.
    fn bob_changes(&mut self, epoch: u64, key: u8, at: i64) -> Result<Event> {
        let people = self.people();
        let cert = self.bob.cert().clone();
        event(&mut self.n, &cert, &people, epoch, key, at)
    }

    /// A message by Bob, sealed with this key.
    fn bob_writes(&self, epoch: u64, key: u8, text: &str, at: i64) -> Envelope {
        written(&self.bob, epoch, key, text, at)
    }

    /// Bob's own device holds the group like this.
    fn bob_holds(&mut self, title: &str, epoch: u64, key: u8) {
        let own = self.bob.cert().device_sign_pub;
        let s = state(&self.people(), title, epoch, key);
        give(&mut self.bob, &own, s);
    }

    fn texts(&self) -> Vec<String> {
        texts(&self.n)
    }

    /// Epoch 3 is proved, and the other device gave a state for this epoch, with key 9.
    fn waiting(epoch: u64) -> Self {
        let mut w = world();
        w.bob_changes(3, 3, T0 + HOUR).expect("event");
        let (a, s) = (w.a.id(), state(&w.people(), "Later", epoch, 9));
        give(&mut w.n, &a, s);
        assert_eq!(w.asked(), [hex::encode(a)]);
        w
    }
}

fn texts(c: &Core) -> Vec<String> {
    c.messages(&UID, 50).expect("messages").into_iter().map(|m| m.text).collect()
}

fn written(by: &Core, epoch: u64, key: u8, text: &str, at: i64) -> Envelope {
    seal_group(&GroupSeal {
        kind: Kind::Message,
        group_uid: UID,
        epoch,
        epoch_key: &[key; 32],
        hlc_ms: at,
        random_id: at,
        expires_at_ms: at + 30 * 24 * HOUR,
        body_json: &Body { text: Some(text.into()), ..Body::default() }.to_json(),
        sender: &by.dev,
        sender_cert: by.cert(),
        pq_signer: Some(by.pq_signer()),
    })
    .expect("seal")
}

fn give(n: &mut Core, from: &PublicKey, s: GroupState) -> Vec<Event> {
    give_at(n, from, s, T0 + HOUR)
}

fn give_at(n: &mut Core, from: &PublicKey, s: GroupState, now: i64) -> Vec<Event> {
    let part = GroupPart { states: vec![s], ..GroupPart::marker() };
    n.take_group_part(&part, from, now).expect("take")
}

fn event(n: &mut Core, by: &DeviceCert, people: &[PublicKey], epoch: u64, key: u8, at: i64) -> Result<Event> {
    let ev = GroupEvent::new("rotate_key", &UID, "Trip", epoch, &[key; 32], people);
    n.take_group_event(&opened(by, at), &ev, at)
}

fn opened(by: &DeviceCert, at: i64) -> Opened {
    Opened {
        id: format!("{at}"),
        kind: Kind::GroupEvent,
        conv_uid: UID,
        mailbox_tag: [0; 32],
        hlc_ms: at,
        random_id: 0,
        expires_at_ms: 0,
        sender_cert: by.clone(),
        body_json: String::new(),
        sender_pq_sig: None,
    }
}

/// Envelopes that concern a group, for anyone.
fn about_groups(c: &Core, now: i64) -> usize {
    let own = c.own_mail_due().expect("own");
    let due = c.due(now).expect("due").into_iter().flat_map(|o| o.envelopes);
    due.chain(own).filter(|e| e.group_epoch.is_some() || e.kind == "group_event").count()
}

fn count(c: &Core, sql: &str) -> i64 {
    c.store.db.query_row(&format!("SELECT count(*) FROM {sql}"), [], |r| r.get(0)).expect("count")
}

fn yes(n: &mut Core, d: &Dev, now: i64) {
    n.answer_group_device(&d.id(), true, now).expect("yes");
}

#[test]
fn a_group_from_an_unknown_device_is_read_but_not_written_in() {
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    assert_eq!(give(&mut w.n, &a, real).len(), 1);
    assert_eq!(w.shown(), ("Trip".into(), 3, OFFERED));
    let env = w.bob_writes(3, 3, "hello", T0 + HOUR);
    w.n.receive(&env, T0 + HOUR).expect("receive");
    assert_eq!(w.texts(), ["hello"]);
    assert_eq!(w.n.search("hello", 5).expect("search").len(), 1);

    let now = T0 + 2 * HOUR;
    let (bob, id) = (w.bob.root(), env.id.clone());
    let tried = [
        w.n.send_text(&UID, "hi", None, now).map(|_| ()),
        w.n.react(&UID, &id, "👍", now),
        w.n.send_file(&UID, b"x", "x.txt", "text/plain", now).map(|_| ()),
        w.n.update_group(&UID, Some("Name"), None, now).map(|_| ()),
        w.n.update_group(&UID, None, Some(&[bob]), now).map(|_| ()),
        w.n.invite_to_group(&UID, &bob, now),
        w.n.leave_group(&UID, now),
    ];
    for (i, r) in tried.into_iter().enumerate() {
        match r {
            Err(Error::AskAboutDevices(d)) => assert_eq!(d, [hex::encode(a)], "{i}"),
            other => panic!("{i}: {other:?}"),
        }
    }
    assert_eq!(about_groups(&w.n, now), 0);
    let q = w.n.group_question(&UID).expect("question").expect("asked");
    assert_eq!((q.devices.len(), q.disagree), (1, false));
    assert_eq!((q.devices[0].added_ms, q.devices[0].removed, q.devices[0].said_no), (T0, false, false));

    yes(&mut w.n, &w.a, now);
    assert_eq!(w.shown(), ("Trip".into(), 3, PROVED));
    assert!(w.n.is_group_device(&a).expect("list"));
    assert_eq!(w.n.group_question(&UID).expect("question"), None);
    w.n.send_text(&UID, "hi", None, now + 1).expect("send");
    assert_eq!(count(&w.n, "group_offers") + count(&w.n, "group_offer_keys"), 0);
}

#[test]
fn one_yes_settles_every_group_of_the_device() {
    let mut w = world();
    let a = w.a.id();
    for i in 1..=3u8 {
        let s = GroupState { group_uid_hex: hex::encode([i; 32]), ..w.real() };
        give(&mut w.n, &a, s);
        assert!(w.n.group_question(&[i; 32]).expect("question").is_some());
    }
    yes(&mut w.n, &w.a, T0 + 2 * HOUR);
    for i in 1..=3u8 {
        assert_eq!(w.n.group_question(&[i; 32]).expect("question"), None);
        w.n.send_text(&[i; 32], "hi", None, T0 + 2 * HOUR).expect("send");
    }
}

#[test]
fn a_proved_state_wins_whatever_its_epoch_and_unproved_people_get_nothing() {
    for proof in 0..2 {
        let mut w = world();
        let (x, far_off) = (w.x.id(), w.far_off());
        give(&mut w.n, &x, far_off.clone());
        assert_eq!(w.shown(), ("Other".into(), FAR, OFFERED));
        let now = T0 + 2 * HOUR;
        if proof == 0 {
            w.bob_changes(3, 3, now).expect("event");
        } else {
            let (a, real) = (w.a.id(), w.real());
            give(&mut w.n, &a, real);
            yes(&mut w.n, &w.a, now);
        }
        assert_eq!(w.shown(), ("Trip".into(), 3, PROVED), "{proof}");
        // The other device goes on saying it, and says more.
        give(&mut w.n, &x, far_off.clone());
        give(
            &mut w.n,
            &x,
            GroupState { epoch: FAR + 5, keys: vec![(FAR + 5, hex::encode([8; 32]))], ..far_off },
        );
        assert_eq!(w.shown(), ("Trip".into(), 3, PROVED));
        assert_eq!(w.n.group_key(&UID, 3).expect("key"), Some([3; 32]));

        // It says something later, so it is asked about first. After a no the group goes on as proved.
        assert_eq!(w.asked(), [hex::encode(x)]);
        assert!(matches!(w.n.send_text(&UID, "hi", None, now), Err(Error::AskAboutDevices(_))));
        w.n.answer_group_device(&x, false, now).expect("no");
        assert_eq!(w.n.group_question(&UID).expect("question"), None);
        w.n.send_text(&UID, "hi", None, now + 1).expect("send");
        w.n.update_group(&UID, Some("New name"), None, now + 2).expect("change");
        assert_eq!(w.shown(), ("New name".into(), 4, PROVED));
        assert!(!w.row().members.contains(&NOBODY_KNOWN));
        assert!(w.n.due(now + 3).expect("due").iter().all(|o| o.root != NOBODY_KNOWN));
        // The group goes on with its members.
        w.bob_changes(5, 5, now + HOUR).expect("event");
        assert_eq!(w.row().epoch, 5);
    }
}

/// A member's event for an epoch before the one another own device gave: an old one that comes late, or
/// the real one beside an unproved state.
#[test]
fn a_later_state_that_waits_is_asked_about_before_anything_is_sent() {
    for (later, answer) in [(5, true), (5, false), (FAR, true), (FAR, false)] {
        let mut w = world();
        let a = w.a.id();
        // In the later state someone else is in the group, and Bob isn't.
        let s = state(&[w.n.root(), NOBODY_KNOWN], "Later", later, 9);
        give(&mut w.n, &a, s);
        let now = T0 + 2 * HOUR;
        w.bob_changes(3, 3, now).expect("event");
        assert_eq!(w.shown(), ("Trip".into(), 3, PROVED));
        assert_eq!(w.asked(), [hex::encode(a)]);
        for m in 0..60 {
            w.n.run_group_tasks(now + m * HOUR).expect("tasks");
            assert_eq!(about_groups(&w.n, now + m * HOUR), 0, "{m}");
        }
        let now = now + 60 * HOUR;
        assert!(matches!(w.n.send_text(&UID, "hi", None, now), Err(Error::AskAboutDevices(_))));
        assert!(matches!(w.n.update_group(&UID, None, None, now), Err(Error::AskAboutDevices(_))));

        w.n.answer_group_device(&a, answer, now).expect("answer");
        assert_eq!(w.n.group_question(&UID).expect("question"), None);
        let (title, epoch) = if answer { ("Later", later) } else { ("Trip", 3) };
        assert_eq!(w.shown(), (title.into(), epoch, PROVED));
        w.n.send_text(&UID, "hi", None, now + 1).expect("send");
        assert_eq!(w.row().members.contains(&w.bob.root()), !answer);
    }
}

/// Key hand-outs for Bob that wait here, by epoch.
fn keys_for_bob(w: &World, now: i64) -> Vec<u64> {
    let bob = w.bob.root();
    let due = w.n.due(now).expect("due").into_iter().filter(|o| o.root == bob).flat_map(|o| o.envelopes);
    let epochs = due.filter_map(|e| {
        let o = e.open(&w.bob.dev, now, &[]).ok()?;
        Body::parse(&o.body_json).group_event.map(|ev| ev.epoch)
    });
    let mut epochs: Vec<u64> = epochs.collect();
    epochs.sort_unstable();
    epochs
}

/// Two days of timers: the group stays at this epoch, and Bob gets no key but these.
fn silent(w: &mut World, start: i64, epoch: u64, keys: &[u64]) {
    for m in 0..48 * 6 {
        w.n.run_group_tasks(start + m * 10 * MINUTE).expect("tasks");
    }
    assert_eq!(w.row().epoch, epoch);
    assert_eq!(keys_for_bob(w, start + 48 * HOUR), keys);
}

#[test]
fn removing_a_device_gives_a_proved_group_its_new_key_at_once() {
    for later in [4, 5, FAR] {
        // The device that the question is about.
        let mut w = world();
        let a = w.a.id();
        w.bob_changes(3, 3, T0 + HOUR).expect("event");
        let s = state(&w.people(), "Later", later, 9);
        give(&mut w.n, &a, s);
        assert_eq!(w.asked(), [hex::encode(a)]);
        let now = T0 + 2 * HOUR;
        let done = w.n.remove_own_device(&a, now).expect("remove");
        assert_eq!((done.groups_changed, done.groups_open.len()), (1, 0));
        assert_eq!(w.shown(), ("Trip".into(), 4, PROVED));
        assert_eq!(keys_for_bob(&w, now), [4]);
        // That was a no, for good.
        assert_eq!(w.n.group_question(&UID).expect("question"), None);
        silent(&mut w, now, 4, &[4]);
        let _ = w.n.answer_group_device(&a, true, now + 50 * HOUR);
        silent(&mut w, now + 50 * HOUR, 4, &[4]);
        assert_eq!(w.shown(), ("Trip".into(), 4, PROVED));
        w.n.send_text(&UID, "hi", None, now + 100 * HOUR).expect("send");

        // Another device, while the question is open: the key goes, and nothing else.
        for answer in [true, false] {
            let mut w = world();
            let (a, x) = (w.a.id(), w.x.id());
            w.bob_changes(3, 3, T0 + HOUR).expect("event");
            let s = state(&w.people(), "Later", later, 9);
            give(&mut w.n, &a, s);
            w.n.remove_own_device(&x, now).expect("remove");
            assert_eq!(keys_for_bob(&w, now), [4]);
            silent(&mut w, now, 4, &[4]);
            assert_eq!(w.asked(), [hex::encode(a)], "the question stays");
            let then = now + 50 * HOUR;
            assert!(matches!(w.n.send_text(&UID, "hi", None, then), Err(Error::AskAboutDevices(_))));
            w.n.answer_group_device(&a, answer, then).expect("answer");
            if answer {
                // The removed device may hold the key of the later state too: that gets a new one, once.
                assert_eq!(w.shown(), ("Later".into(), later + 1, PROVED));
                silent(&mut w, then, later + 1, &[4, later + 1]);
            } else {
                assert_eq!(w.shown(), ("Trip".into(), 4, PROVED));
                silent(&mut w, then, 4, &[4]);
            }
            w.n.send_text(&UID, "hi", None, then + 50 * HOUR).expect("send");
        }
    }
}

/// Bob is further than this device when it removes another one.
#[test]
fn members_who_are_ahead_keep_the_new_key_and_answer_nothing() {
    let mut w = world();
    w.bob_changes(3, 3, T0 + HOUR).expect("event");
    let own = w.bob.cert().device_sign_pub;
    let s = state(&w.people(), "Ahead", 6, 6);
    give(&mut w.bob, &own, s);
    w.bob.run_group_tasks(T0 + HOUR).expect("tasks");
    let now = T0 + 2 * HOUR;
    let x = w.x.id();
    w.n.remove_own_device(&x, now).expect("remove");
    let before = about_groups(&w.bob, now + 48 * HOUR);
    deliver(&mut w.n, &mut w.bob, now);
    for m in 0..48 * 6 {
        w.bob.run_group_tasks(now + m * 10 * MINUTE).expect("tasks");
    }
    assert_eq!(about_groups(&w.bob, now + 48 * HOUR), before, "nothing goes back");
    let g = w.bob.group_row(&UID).expect("row").expect("held");
    assert_eq!((g.title.as_str(), g.epoch), ("Ahead", 6));
    assert!(w.bob.kept_key(&UID, 4).expect("key").is_some());
    // Bob's next change brings this device to where he is.
    w.bob_changes(7, 7, now + 50 * HOUR).expect("event");
    assert_eq!((w.row().epoch, w.row().basis), (7, PROVED));
}

#[test]
fn a_no_holds_for_what_the_device_says_afterwards() {
    let mut w = world();
    let x = w.x.id();
    w.bob_changes(3, 3, T0 + HOUR).expect("event");
    let far_off = w.far_off();
    give(&mut w.n, &x, far_off);
    w.n.answer_group_device(&x, false, T0 + 2 * HOUR).expect("no");
    let s = state(&w.people(), "Again", FAR + 7, 7);
    give(&mut w.n, &x, s);
    w.n.send_text(&UID, "hi", None, T0 + 3 * HOUR).expect("send");
    assert_eq!(w.shown(), ("Trip".into(), 3, PROVED));
}

#[test]
fn someone_only_a_state_names_proves_nothing() {
    let mut w = world();
    let x = w.x.id();
    let chan = Core::create(open(":memory:"), "Chan", T0).expect("chan");
    let mut people = w.people();
    people.push(chan.root());
    let s = state(&people, "Other", 7, 7);
    give(&mut w.n, &x, s);
    for epoch in [6, 7, 8] {
        let r = event(&mut w.n, chan.cert(), &people, epoch, 6, T0 + 2 * HOUR);
        assert!(matches!(r, Err(Error::NotAllowed)), "{epoch}: {r:?}");
    }
    assert_eq!(w.shown(), ("Other".into(), 7, OFFERED));
    // A contact who isn't in the group they hand out doesn't prove it either.
    let rest = [w.n.root(), chan.root()];
    let bob = w.bob.cert().clone();
    assert!(event(&mut w.n, &bob, &rest, 8, 8, T0 + 2 * HOUR).is_err());
    assert_eq!(w.shown(), ("Other".into(), 7, OFFERED));
    // Once a contact proved it, its members count.
    event(&mut w.n, &bob, &people, 7, 7, T0 + 3 * HOUR).expect("event");
    event(&mut w.n, chan.cert(), &people, 8, 8, T0 + 4 * HOUR).expect("event");
    assert_eq!((w.row().epoch, w.row().basis), (8, PROVED));
}

#[test]
fn an_epoch_above_the_highest_is_refused() {
    let mut w = world();
    let x = w.x.id();
    let mut s = w.far_off();
    s.epoch = MAX_EPOCH + 1;
    s.keys = vec![(s.epoch, hex::encode([9; 32]))];
    assert!(give(&mut w.n, &x, s).is_empty());
    assert!(w.bob_changes(MAX_EPOCH + 1, 1, T0 + HOUR).is_err());
    assert!(w.n.group_row(&UID).expect("row").is_none());
}

#[test]
fn a_message_waits_until_the_right_key_is_here() {
    for proof in 0..3 {
        let mut w = world();
        let (a, x, real) = (w.a.id(), w.x.id(), w.real());
        // Another key for the epoch that Bob writes in.
        let wrong = state(&w.people(), "Trip", 3, 8);
        give(&mut w.n, &x, wrong);
        let env = w.bob_writes(3, 3, "hello", T0 + HOUR);
        assert_eq!(w.n.receive(&env, T0 + HOUR).expect("waits"), Event::Ignored);
        assert!(w.texts().is_empty() && w.n.is_waiting(&env.id).expect("waiting"));
        for m in 0..5 {
            w.n.run_group_tasks(T0 + HOUR + m * MINUTE).expect("tasks");
            assert!(w.n.is_waiting(&env.id).expect("waiting"));
        }
        let now = T0 + 2 * HOUR;
        match proof {
            // Only another device that isn't on the list: enough to read.
            0 => {
                give(&mut w.n, &a, real);
                assert!(w.n.group_question(&UID).expect("question").expect("asked").disagree);
            }
            1 => {
                w.bob_changes(3, 3, now).expect("event");
            }
            _ => {
                yes(&mut w.n, &w.a, now);
                give(&mut w.n, &a, real);
            }
        }
        assert_eq!(w.texts(), ["hello"], "{proof}");
        assert_eq!(count(&w.n, "group_waiting"), 0);
        // One by a member that is sealed with the other key opens too.
        let other = w.bob_writes(3, 8, "other key", now + MINUTE);
        w.n.receive(&other, now + MINUTE).expect("receive");
        assert_eq!(w.texts().len(), 2, "{proof}");
    }
}

#[test]
fn devices_that_disagree_are_named_in_either_order() {
    for first in [true, false] {
        let mut w = world();
        let (a, x, real, far_off) = (w.a.id(), w.x.id(), w.real(), w.far_off());
        for (i, turn) in [first, !first].into_iter().enumerate() {
            let (from, s) = if turn { (&a, real.clone()) } else { (&x, far_off.clone()) };
            give_at(&mut w.n, from, s, T0 + HOUR + i as i64);
        }
        let mut both = [hex::encode(a), hex::encode(x)];
        if !first {
            both.reverse();
        }
        assert_eq!(w.shown().0, if first { "Trip" } else { "Other" });
        let mut asked = w.asked();
        assert_eq!(asked[..1], both[..1], "the one shown comes first");
        asked.sort();
        both.sort();
        assert_eq!(asked, both);
        // The same epoch with other people.
        let mut people = w.people();
        people.push(NOBODY_KNOWN);
        let mut same = state(&people, "Trip", FAR + 1, 3);
        give(&mut w.n, &a, same.clone());
        same.state = Some(StateFields::from(
            &State { members: w.people(), title: "Trip".into(), ..State::default() }.tidy(),
        ));
        give(&mut w.n, &x, same);
        assert!(w.n.group_question(&UID).expect("question").expect("asked").disagree);

        // A no to the one shown brings the other one forward, and only that one is still asked about.
        w.n.answer_group_device(&x, false, T0 + 2 * HOUR).expect("no");
        assert_eq!(w.row().given_by, Some(a));
        assert_eq!(w.asked(), [hex::encode(a)]);
        yes(&mut w.n, &w.a, T0 + 3 * HOUR);
        assert_eq!((w.row().basis, w.asked().len()), (PROVED, 0));
    }
}

#[test]
fn no_closes_the_group_for_writing_and_a_later_yes_opens_it() {
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    give(&mut w.n, &a, real);
    let now = T0 + 2 * HOUR;
    w.n.answer_group_device(&a, false, now).expect("no");
    assert!(matches!(w.n.send_text(&UID, "hi", None, now), Err(Error::GroupNotConfirmed)));
    let q = w.n.group_question(&UID).expect("question").expect("closed");
    assert!(q.devices.iter().all(|d| d.said_no));
    assert_eq!(w.n.own_devices(now).expect("devices").len(), 3, "nothing was removed");
    let env = w.bob_writes(3, 3, "still here", now);
    w.n.receive(&env, now).expect("receive");
    assert_eq!(w.texts(), ["still here"]);
    // The question doesn't come back by itself.
    for h in 1..50 {
        w.n.run_group_tasks(now + h * HOUR).expect("tasks");
        assert!(w.asked().is_empty());
    }
    yes(&mut w.n, &w.a, now + 60 * HOUR);
    w.n.send_text(&UID, "hi", None, now + 60 * HOUR).expect("send");
}

#[test]
fn a_member_proves_the_group_after_a_no() {
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    give(&mut w.n, &a, real);
    w.n.answer_group_device(&a, false, T0 + HOUR).expect("no");
    w.bob_changes(4, 4, T0 + 2 * HOUR).expect("event");
    assert_eq!(w.n.group_question(&UID).expect("question"), None);
    w.n.send_text(&UID, "hi", None, T0 + 3 * HOUR).expect("send");
}

#[test]
fn yes_needs_nothing_from_the_device() {
    // Its certificate has ended.
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    give(&mut w.n, &a, real);
    let late = T0 + CERT_LIFE_MS + 24 * HOUR;
    w.n.renew_cert(late).expect("renew");
    yes(&mut w.n, &w.a, late);
    assert_eq!(w.shown().2, PROVED);

    // It was removed since: what it gave counts, and it isn't put on the list.
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    give(&mut w.n, &a, real);
    let now = T0 + 2 * HOUR;
    w.n.remove_own_device(&a, now).expect("remove");
    assert_eq!(about_groups(&w.n, now), 0, "no new key yet");
    let q = w.n.group_question(&UID).expect("question").expect("asked");
    assert!(q.devices.iter().any(|d| d.device_hex == hex::encode(a) && d.removed));
    yes(&mut w.n, &w.a, now + 1);
    assert!(!w.n.is_group_device(&a).expect("list"));
    // With the new key that the removal asked for, once.
    assert_eq!(w.shown(), ("Trip".into(), 4, PROVED));
    w.n.run_group_tasks(now + MINUTE).expect("tasks");
    assert_eq!(w.row().epoch, 4);
}

#[test]
fn an_unknown_key_cannot_be_answered() {
    let mut w = world();
    assert!(w.n.answer_group_device(&[8; 32], true, T0 + HOUR).is_err());
}

/// 48 hours with a removal and a change of owner due.
#[test]
fn nothing_about_the_group_leaves_by_itself() {
    let mut w = world();
    let (a, x) = (w.a.id(), w.x.id());
    let mut s = w.real();
    let st = State {
        members: w.people(),
        order: w.people(),
        admins: vec![w.bob.root()],
        owner: Some(w.bob.root()),
        title: "Trip".into(),
        succession: None,
    };
    s.state = Some(StateFields::from(&st.tidy()));
    give(&mut w.n, &a, s);
    let start = T0 + 2 * HOUR;
    w.n.remove_own_device(&x, start).expect("remove");
    // Bob writes, and that proves nothing.
    let env = w.bob_writes(3, 3, "hello", start);
    w.n.receive(&env, start).expect("receive");
    // The owner hasn't been heard for a year.
    let bob = w.bob.root();
    w.n.store
        .db
        .execute("UPDATE heard SET hlc_ms = ?2 WHERE root = ?1", params![&bob[..], T0 - 365 * 24 * HOUR])
        .expect("silent");
    w.n.mark_read(&UID, start).expect("read");
    for m in 0..48 * 6 {
        let now = start + m * 10 * MINUTE;
        w.n.run_group_tasks(now).expect("tasks");
        w.n.send_group_reads(now).expect("reads");
        w.n.renew_cert(now).expect("renew");
        w.n.announce_self(now).expect("announce");
        assert_eq!(about_groups(&w.n, now), 0, "{m}");
        for e in w.n.due(now).expect("due").iter().filter(|o| o.root == bob).flat_map(|o| &o.envelopes) {
            if let Ok(o) = e.open(&w.bob.dev, now, &[]) {
                let b = Body::parse(&o.body_json);
                assert!(b.group_devices.is_none() && b.group_event.is_none(), "{m}");
            }
        }
    }
    assert_eq!(w.row().basis, OFFERED);
    for table in ["group_heals", "group_asks", "group_votes", "group_keys"] {
        assert_eq!(count(&w.n, table), 0, "{table}");
    }
}

#[test]
fn a_restart_at_each_step_changes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("n.db");
    let path = path.to_str().expect("path");
    let mut w = world_in(open(path));
    let (a, x, real, far_off) = (w.a.id(), w.x.id(), w.real(), w.far_off());
    let env = w.bob_writes(3, 3, "hello", T0 + HOUR);
    for step in 0..6 {
        let now = T0 + (2 + step) * HOUR;
        match step {
            0 => drop(give_at(&mut w.n, &x, far_off.clone(), now)),
            1 => drop(w.n.receive(&env, now).expect("receive")),
            2 => drop(give_at(&mut w.n, &a, real.clone(), now)),
            3 => w.n.answer_group_device(&x, false, now).expect("no"),
            // The answer was stored, and the app stopped before the groups were settled.
            4 => w.n.say(&a, ONCE).expect("answer"),
            _ => {
                w.n.run_group_tasks(now).expect("tasks");
            }
        }
        let World { n, a: d, x: e, bob } = w;
        drop(n);
        w = World { n: Core::load(open(path)).expect("load"), a: d, x: e, bob };
        let want = match step {
            0 | 1 => ("Other".to_string(), FAR, OFFERED),
            2 => ("Other".into(), FAR, OFFERED),
            3 | 4 => ("Trip".into(), 3, OFFERED),
            _ => ("Trip".into(), 3, PROVED),
        };
        assert_eq!(w.shown(), want, "{step}");
        assert_eq!(w.texts().len(), usize::from(step >= 2), "{step}");
    }
    w.n.send_text(&UID, "hi", None, T0 + 10 * HOUR).expect("send");
}

#[test]
fn events_of_an_unknown_own_device_are_kept_apart_too() {
    let mut w = world();
    let (people, x, a) = (w.people(), w.x.cert.clone(), w.a.cert.clone());
    let now = T0 + HOUR;
    event(&mut w.n, &x, &people, 1, 1, now).expect("event");
    assert_eq!((w.shown().1, w.shown().2, w.asked()), (1, OFFERED, vec![hex::encode(w.x.id())]));
    event(&mut w.n, &x, &people, 2, 2, now + 1).expect("event");
    assert_eq!(w.row().epoch, 2);
    // It leaves for the account: only its own word ends.
    let rest = [w.bob.root()];
    event(&mut w.n, &a, &people, 2, 2, now + 2).expect("event");
    event(&mut w.n, &x, &rest, 3, 3, now + 3).expect("event");
    assert!(w.n.is_group(&UID).expect("group"));
    assert_eq!(w.asked(), [hex::encode(w.a.id())]);
    event(&mut w.n, &a, &rest, 3, 3, now + 4).expect("event");
    assert!(!w.n.is_group(&UID).expect("group"));
    // Bob brings it back.
    w.bob_changes(4, 4, now + 5).expect("event");
    assert_eq!((w.row().left, w.shown().2), (false, PROVED));
}

#[test]
fn a_proved_group_keeps_events_of_an_unknown_own_device_apart() {
    let now = T0 + 2 * HOUR;
    for (leaves, answer) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut w = world();
        let (people, x) = (w.people(), w.x.cert.clone());
        w.bob_changes(1, 1, T0 + HOUR).expect("event");
        let to = if leaves { vec![w.bob.root()] } else { people.clone() };
        event(&mut w.n, &x, &to, 2, 2, now).expect("event");
        if leaves {
            let r = GroupRemoved { v: 1, group_uid_hex: hex::encode(UID), epoch: 2, left: true };
            w.n.take_group_removed(&opened(&x, now), &r, now).expect("removed");
        }
        assert_eq!((w.row().epoch, w.row().basis, w.row().left), (1, PROVED, false));
        assert_eq!(w.asked(), [hex::encode(w.x.id())]);
        assert!(matches!(w.n.send_text(&UID, "hi", None, now), Err(Error::AskAboutDevices(_))));
        // It is read at once.
        let env = w.bob_writes(2, 2, "hello", now);
        w.n.receive(&env, now).expect("receive");
        assert_eq!(w.texts(), ["hello"]);

        w.n.answer_group_device(&w.x.id(), answer, now + 1).expect("answer");
        assert!(w.asked().is_empty());
        assert_eq!(w.row().left, leaves && answer);
        assert_eq!(w.row().epoch, if answer { 2 } else { 1 });
        if !w.row().left {
            w.n.send_text(&UID, "hi", None, now + 2).expect("send");
        }
        if answer && !leaves {
            // On the list now: what it changes counts at once.
            event(&mut w.n, &x, &people, 3, 3, now + 3).expect("event");
            assert_eq!((w.row().epoch, w.asked().len()), (3, 0));
        }
    }
    // The same in a group from before the update.
    let mut w = world();
    let (people, x, real) = (w.people(), w.x.cert.clone(), w.real());
    updated(&mut w, real);
    event(&mut w.n, &x, &people, 4, 4, now).expect("event");
    assert_eq!((w.shown(), w.asked().len()), (("Trip".into(), 3, BEFORE), 1));
}

// ---------------------------------------------------------------------------------------------
// A removal while a later state waits

#[test]
fn an_epoch_that_was_handed_out_is_never_used_again() {
    for (epoch, removals) in [(4, 2), (6, 4)] {
        let mut w = World::waiting(epoch);
        w.bob_holds("Trip", 3, 3);
        let mut now = T0 + 2 * HOUR;
        for i in 0..removals {
            let gone = Dev::new(&w.n, T0 + 10 + i as i64).id();
            w.n.remove_own_device(&gone, now).expect("remove");
            now += HOUR;
            deliver(&mut w.n, &mut w.bob, now);
        }
        assert_eq!(w.row().epoch, 3 + removals);
        yes(&mut w.n, &w.a, now);
        w.n.send_text(&UID, "from Alice", None, now + 1).expect("send");
        assert_eq!(w.shown(), ("Later".into(), 4 + removals, PROVED));
        deliver(&mut w.n, &mut w.bob, now + 2);
        assert!(texts(&w.bob).contains(&"from Alice".to_string()), "{epoch}");
        w.bob.send_text(&UID, "from Bob", None, now + 3).expect("send");
        deliver(&mut w.bob, &mut w.n, now + 4);
        assert!(w.texts().contains(&"from Bob".to_string()), "{epoch}");
    }
}

/// What was handed out before the update counts too.
#[test]
fn the_update_finds_the_epochs_handed_out() {
    let mut w = world();
    let (own, real) = (w.n.cert().device_sign_pub, w.real());
    give(&mut w.n, &own, real);
    w.n.update_group(&UID, Some("Mine"), None, T0 + 2 * HOUR).expect("change");
    w.n.store.db.execute("DELETE FROM meta WHERE k = ?1", params![META_SINCE]).expect("before");
    w.n.store.db.execute("UPDATE groups SET used = 0", []).expect("before");
    w.n.first_basis().expect("update");
    w.n.make_room(&UID).expect("room");
    assert_eq!((w.n.highest_epoch(&UID).expect("keys"), w.n.next_epoch(&UID, 0).expect("next")), (0, 5));
}

/// Bob is at the epoch of the state that waits, and this device makes a key of its own for that epoch.
#[test]
fn what_members_write_with_the_waiting_key_is_read() {
    let now = T0 + 2 * HOUR;
    for sync in [false, true] {
        for answer in [None, Some(false), Some(true)] {
            let mut w = World::waiting(4);
            let x = w.x.id();
            w.n.remove_own_device(&x, now).expect("remove");
            assert_eq!(w.shown(), ("Trip".into(), 4, PROVED));
            let mut want = Vec::new();
            for (i, text) in ["one", "two"].into_iter().enumerate() {
                let at = now + (1 + i as i64) * MINUTE;
                let env = w.bob_writes(4, 9, text, at);
                if sync {
                    let from = w.a.cert.clone();
                    assert_eq!(w.n.take_history(&[env], &from, at).0, 1);
                } else {
                    w.n.receive(&env, at).expect("receive");
                }
                want.push(text);
                assert_eq!(w.texts(), want, "{sync} {answer:?}");
                if let (0, Some(yes)) = (i, answer) {
                    w.n.answer_group_device(&w.a.id(), yes, at + 1).expect("answer");
                }
            }
        }
    }
}

/// Someone whom only the waiting state names is read after a yes, also when the message came in a sync.
#[test]
fn a_message_that_does_not_fit_what_is_proved_waits_for_the_answer() {
    let now = T0 + 2 * HOUR;
    for sync in [false, true] {
        let mut w = world();
        let chan = Core::create(open(":memory:"), "Chan", T0).expect("chan");
        w.bob_changes(3, 3, T0 + HOUR).expect("event");
        let mut people = w.people();
        people.push(chan.root());
        let a = w.a.id();
        give(&mut w.n, &a, state(&people, "Later", 4, 9));
        let env = written(&chan, 4, 9, "hello", now);
        if sync {
            let from = w.a.cert.clone();
            w.n.take_history(std::slice::from_ref(&env), &from, now);
        } else {
            w.n.receive(&env, now).expect("waits");
        }
        assert!(w.texts().is_empty() && w.n.is_waiting(&env.id).expect("waiting"), "{sync}");
        yes(&mut w.n, &w.a, now + 1);
        w.n.run_group_tasks(now + 2).expect("tasks");
        assert_eq!(w.texts(), ["hello"], "{sync}");
    }
}

/// The limit: members who hold another key for the same epoch can't read what is written here until the
/// next change by a member.
#[test]
fn the_next_change_by_a_member_brings_everyone_together() {
    let mut w = World::waiting(4);
    w.bob_holds("Later", 4, 9);
    let (a, now) = (w.a.id(), T0 + 2 * HOUR);
    w.n.remove_own_device(&a, now).expect("remove");
    w.n.send_text(&UID, "not read", None, now + 1).expect("send");
    deliver(&mut w.n, &mut w.bob, now + 2);
    assert!(!texts(&w.bob).contains(&"not read".to_string()));
    w.bob.send_text(&UID, "from Bob", None, now + 3).expect("send");
    deliver(&mut w.bob, &mut w.n, now + 4);
    assert!(w.texts().contains(&"from Bob".to_string()));

    w.bob.update_group(&UID, None, None, now + HOUR).expect("change");
    deliver(&mut w.bob, &mut w.n, now + HOUR + 1);
    assert_eq!(w.shown(), ("Later".into(), 5, PROVED));
    w.n.send_text(&UID, "read", None, now + HOUR + 2).expect("send");
    deliver(&mut w.n, &mut w.bob, now + HOUR + 3);
    assert!(texts(&w.bob).contains(&"read".to_string()));
}

#[test]
fn the_real_event_closes_the_question_when_the_waiting_state_agrees() {
    for title in ["Later", "Other"] {
        let mut w = World::waiting(4);
        let (x, now) = (w.x.id(), T0 + 2 * HOUR);
        w.n.remove_own_device(&x, now).expect("remove");
        assert_eq!(w.asked().len(), 1);
        let ev = GroupEvent::new("rotate_key", &UID, title, 4, &[9; 32], &w.people());
        let by = opened(w.bob.cert(), now + MINUTE);
        w.n.take_group_event(&by, &ev, now + MINUTE).expect("event");
        assert_eq!(w.shown(), (title.into(), 4, PROVED));
        if title == "Later" {
            assert!(w.asked().is_empty());
            // One new key, and then it is quiet.
            silent(&mut w, now + 2 * MINUTE, 5, &[4, 5]);
        } else {
            assert_eq!(w.asked(), [hex::encode(w.a.id())]);
            silent(&mut w, now + 2 * MINUTE, 4, &[4]);
        }
    }
}

/// Group keys for the device `d`, or for the whole account, that wait here.
fn keys_for_own(w: &World, d: &Dev, now: i64) -> usize {
    let due = w.n.due(now).expect("due").into_iter().filter(|o| o.device_sign_pub == d.id());
    let mail = w.n.own_mail_due().expect("own");
    let sync = w.n.sync_keys();
    due.flat_map(|o| o.envelopes)
        .chain(mail)
        .filter(|e| e.kind == "group_event")
        .filter(|e| e.open(&d.keys, now, &[]).is_ok() || e.open(&sync, now, &[]).is_ok())
        .count()
}

#[test]
fn a_device_that_is_asked_about_gets_no_new_key() {
    for answer in [true, false] {
        let mut w = World::waiting(4);
        let (x, now) = (w.x.id(), T0 + 2 * HOUR);
        w.n.remove_own_device(&x, now).expect("remove");
        assert_eq!((keys_for_bob(&w, now), keys_for_own(&w, &w.a, now)), (vec![4], 0));
        w.n.answer_group_device(&w.a.id(), answer, now + 1).expect("answer");
        w.n.update_group(&UID, Some("Next"), None, now + 2).expect("change");
        assert_eq!(keys_for_own(&w, &w.a, now + 3) > 0, answer);
    }
}

#[test]
fn the_first_message_after_a_removal_uses_the_new_key() {
    for by_member in [false, true] {
        let mut w = world();
        let (a, x, real, now) = (w.a.id(), w.x.id(), w.real(), T0 + 2 * HOUR);
        give(&mut w.n, &a, real);
        w.n.remove_own_device(&x, now).expect("remove");
        assert_eq!(about_groups(&w.n, now), 0);
        if by_member {
            w.bob_changes(3, 3, now + 1).expect("event");
        } else {
            yes(&mut w.n, &w.a, now + 1);
        }
        w.n.send_text(&UID, "hi", None, now + 2).expect("send");
        let due = w.n.due(now + 2).expect("due").into_iter().flat_map(|o| o.envelopes);
        let epochs: Vec<u64> = due.filter_map(|e| e.group_epoch).collect();
        assert!(!epochs.is_empty() && epochs.iter().all(|e| *e == 4), "{epochs:?}");
        silent(&mut w, now + 3, 4, &[4]);
    }
}

#[test]
fn a_removal_by_a_member_ends_only_what_names_them_admin() {
    let mut w = world();
    let (a, x, bob) = (w.a.id(), w.x.id(), w.bob.root());
    let mut s = w.real();
    let st = State {
        members: w.people(),
        order: w.people(),
        admins: vec![bob],
        owner: Some(bob),
        title: "Trip".into(),
        succession: None,
    };
    s.state = Some(StateFields::from(&st.tidy()));
    give(&mut w.n, &a, s);
    let far_off = w.far_off();
    give(&mut w.n, &x, far_off);
    let r = GroupRemoved { v: 1, group_uid_hex: hex::encode(UID), epoch: 4, left: false };
    let by = opened(w.bob.cert(), T0 + 2 * HOUR);
    w.n.take_group_removed(&by, &r, T0 + 2 * HOUR).expect("removed");
    assert_eq!(w.asked(), [hex::encode(x)]);
    // With nobody left who says otherwise the group is over here.
    let mut w = world();
    let (a, mut s) = (w.a.id(), w.real());
    let st =
        State { admins: vec![w.bob.root()], members: w.people(), title: "Trip".into(), ..State::default() };
    s.state = Some(StateFields::from(&st.tidy()));
    give(&mut w.n, &a, s);
    let by = opened(w.bob.cert(), T0 + 2 * HOUR);
    w.n.take_group_removed(&by, &r, T0 + 2 * HOUR).expect("removed");
    assert_eq!((w.row().left, w.row().removed), (true, true));
}

#[test]
fn a_group_with_nobody_else_needs_no_answer() {
    let mut w = world();
    let (a, me, bob) = (w.a.id(), w.n.root(), w.bob.root());
    give(&mut w.n, &a, state(&[me], "Notes", 2, 2));
    assert_eq!(w.n.group_question(&UID).expect("question"), None);
    w.n.send_text(&UID, "mine", None, T0 + 2 * HOUR).expect("send");
    // The first change makes it this device's own, with a new key.
    w.n.update_group(&UID, None, Some(&[me, bob]), T0 + 3 * HOUR).expect("add");
    assert_eq!((w.row().epoch, w.row().basis), (3, PROVED));
    assert!(!w.n.is_group_device(&a).expect("list"));
}

#[test]
fn a_limited_number_of_devices_is_heard() {
    let mut w = world();
    for i in 0..10 {
        let d = Dev::new(&w.n, T0 + i);
        let part = GroupPart { states: vec![w.real()], ..GroupPart::marker() };
        // What doesn't fit is left out; the sync goes on.
        w.n.take_group_part(&part, &d.id(), T0 + HOUR).expect("take");
    }
    assert_eq!(count(&w.n, "group_offers"), MAX_GIVERS as i64);
}

#[test]
fn a_device_is_heard_beside_eight_with_a_no() {
    let mut w = world();
    let far_off = w.far_off();
    for i in 0..8 {
        let d = Dev::new(&w.n, T0 + i).id();
        give(&mut w.n, &d, far_off.clone());
        w.n.answer_group_device(&d, false, T0 + HOUR).expect("no");
    }
    let (a, real) = (w.a.id(), w.real());
    give(&mut w.n, &a, real);
    assert_eq!((w.shown(), w.asked()), (("Trip".into(), 3, OFFERED), vec![hex::encode(a)]));
}

#[test]
fn the_oldest_without_an_answer_makes_room_and_they_take_no_turns() {
    let mut w = world();
    let devices: Vec<PublicKey> = (0..9).map(|i| Dev::new(&w.n, T0 + i).id()).collect();
    for (i, d) in devices.iter().enumerate() {
        let s = w.real();
        assert_eq!(give_at(&mut w.n, d, s, T0 + HOUR + i as i64).len(), 1);
    }
    let hexes = |l: &[PublicKey]| l.iter().map(hex::encode).collect::<Vec<_>>();
    assert_eq!(w.asked(), hexes(&devices[1..]));
    // The first one doesn't push another one out.
    let (first, real) = (devices[0], w.real());
    assert!(!w.n.room_for(&UID, &first).expect("room"));
    assert!(give(&mut w.n, &first, real.clone()).is_empty());
    assert_eq!(w.asked(), hexes(&devices[1..]));
    // An answer frees a place.
    w.n.answer_group_device(&devices[1], false, T0 + 2 * HOUR).expect("no");
    assert_eq!(give_at(&mut w.n, &first, real, T0 + 3 * HOUR).len(), 1);
    assert_eq!(w.asked().len(), 8);
    assert!(w.asked().contains(&hex::encode(first)));
}

#[test]
fn a_group_closed_after_a_no_can_be_left_here() {
    for by_member in [false, true] {
        let mut w = world();
        let (a, real, now) = (w.a.id(), w.real(), T0 + 2 * HOUR);
        give(&mut w.n, &a, real);
        let env = w.bob_writes(3, 3, "hello", now);
        w.n.receive(&env, now).expect("receive");
        w.n.answer_group_device(&a, false, now).expect("no");
        w.n.leave_group(&UID, now + 1).expect("leave");
        // What it says later doesn't bring the group back.
        let s = state(&w.people(), "Trip", 4, 4);
        give(&mut w.n, &a, s);
        w.n.run_group_tasks(now + 2).expect("tasks");
        assert!(w.n.groups().expect("groups").is_empty() && !w.n.is_group(&UID).expect("group"));
        assert!(w.n.search("hello", 5).expect("search").is_empty());
        assert_eq!(about_groups(&w.n, now + 2), 0);
        if by_member {
            w.bob_changes(5, 5, now + 3).expect("event");
        } else {
            yes(&mut w.n, &w.a, now + 3);
        }
        assert_eq!(w.n.groups().expect("groups").len(), 1);
        assert_eq!((w.row().basis, w.row().left), (PROVED, false));
        assert_eq!(w.texts(), ["hello"]);
    }
}

/// What was asked for once isn't asked for again, and no such group is given on.
#[test]
fn a_sync_with_an_unknown_device_comes_to_rest() {
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    let list = veasna_proto::group_sync::GroupList {
        group_uid_hex: hex::encode(UID),
        epoch: 3,
        keys: vec![(3, 3)],
        ..Default::default()
    };
    assert_eq!(w.n.only_ask(std::slice::from_ref(&list), &a).expect("ask").part.ask.len(), 1);
    give(&mut w.n, &a, real);
    assert!(w.n.only_ask(std::slice::from_ref(&list), &a).expect("ask").part.ask.is_empty());
    assert!(w.n.held_groups().expect("held").is_empty());
    assert!(w.n.group_list(&a, T0 + HOUR).expect("list").0.is_empty());
}

// ---------------------------------------------------------------------------------------------
// What members change meanwhile

/// An event of a group that Alice owns and nobody else is an admin of.
fn owned(w: &World, people: &[PublicKey], epoch: u64) -> GroupEvent {
    let alice = hex::encode(w.n.root());
    GroupEvent {
        admins_hex: Some(vec![alice.clone()]),
        owner_hex: Some(alice),
        ..GroupEvent::new("rotate_key", &UID, "Trip", epoch, &[epoch as u8; 32], people)
    }
}

/// The event as `by` sends it to the device `to`.
fn mailed(by: &Core, to: &Core, ev: &GroupEvent, at: i64) -> Envelope {
    envelope::seal(&Seal {
        kind: Kind::GroupEvent,
        conv_uid: UID,
        mailbox_tag: mailbox_tag(&to.root()),
        hlc_ms: at,
        random_id: 0,
        expires_at_ms: at + 30 * 24 * HOUR,
        body_json: &Body { group_event: Some(ev.clone()), ..Body::default() }.to_json(),
        sender: &by.dev,
        sender_cert: by.cert(),
        recipients: &[to.cert().device_enc_pub],
        pq_keys: &[],
        pq_signer: Some(by.pq_signer()),
    })
    .expect("seal")
}

fn notice(w: &World) -> String {
    w.n.store.db.query_row("SELECT notice FROM groups", [], |r| r.get(0)).expect("notice")
}

/// Epoch 3 is held, and another own device added Dan with epoch 4.
fn dan_added() -> (World, Core, Vec<PublicKey>) {
    let (mut w, dan) = (world(), Core::create(open(":memory:"), "Dan", T0).expect("dan"));
    let (bob, a) = (w.bob.cert().clone(), w.a.cert.clone());
    let people = w.people();
    let now = T0 + HOUR;
    let ev = owned(&w, &people, 3);
    w.n.take_group_event(&opened(&bob, now), &ev, now).expect("event");
    assert!(!w.n.group_question(&UID).expect("question").is_some_and(|q| q.waits));
    let all = [people, vec![dan.root()]].concat();
    let ev = owned(&w, &all, 4);
    w.n.take_group_event(&opened(&a, now + 1), &ev, now + 1).expect("event");
    let q = w.n.group_question(&UID).expect("question").expect("asked");
    assert!(q.waits && q.changed);
    assert_eq!((w.row().epoch, w.asked()), (3, vec![hex::encode(w.a.id())]));
    (w, dan, all)
}

#[test]
fn what_members_change_meanwhile_is_taken_after_the_answer() {
    for (answer, dan_first) in [(true, false), (false, false), (true, true)] {
        let (mut w, dan, all) = dan_added();
        let now = T0 + 2 * HOUR;
        let mut mail = vec![
            mailed(&w.bob, &w.n, &owned(&w, &all, 5), now),
            mailed(&dan, &w.n, &owned(&w, &all, 6), now + 1),
        ];
        if dan_first {
            mail.reverse();
        }
        mail.push(written(&w.bob, 5, 5, "from Bob", now + 2));
        mail.push(written(&dan, 6, 6, "from Dan", now + 3));
        for e in &mail {
            assert_eq!(w.n.receive(e, now + 4).expect("receive"), Event::Ignored);
        }
        // Again after a round, and when they come twice, nothing happens.
        w.n.run_group_tasks(now + 5).expect("tasks");
        for e in &mail {
            assert_eq!(w.n.receive(e, now + 6).expect("receive"), Event::Ignored);
        }
        assert_eq!((w.row().epoch, notice(&w)), (3, String::new()));
        assert_eq!((count(&w.n, "group_events_waiting"), count(&w.n, "group_heals")), (2, 0));
        assert!(w.texts().is_empty());

        w.n.answer_group_device(&w.a.id(), answer, now + 7).expect("answer");
        assert_eq!(count(&w.n, "group_events_waiting"), 0);
        assert_eq!(notice(&w), "", "nobody is said to have an older app");
        if answer {
            assert_eq!((w.row().epoch, w.row().members.len()), (6, 3));
            let mut texts = w.texts();
            texts.sort();
            assert_eq!(texts, ["from Bob", "from Dan"]);
        } else {
            assert_eq!((w.row().epoch, w.row().members.len()), (3, 2));
            // One healing key, above every refused one, and no other later.
            for m in [10, 20, 60] {
                w.n.run_group_tasks(now + m * MINUTE).expect("tasks");
            }
            assert_eq!(w.row().epoch, 7);
            assert_eq!(keys_for_bob(&w, now + HOUR), [7]);
        }
        assert_eq!(w.n.group_question(&UID).expect("question"), None);
    }
}

#[test]
fn an_event_that_fits_nothing_is_refused_as_always() {
    let (mut w, _, people) = dan_added();
    let now = T0 + 2 * HOUR;
    let ev = owned(&w, &[people, vec![NOBODY_KNOWN]].concat(), 5);
    let env = mailed(&w.bob, &w.n, &ev, now);
    w.n.receive(&env, now).expect("receive");
    assert_eq!(count(&w.n, "group_events_waiting"), 0);
    assert!(notice(&w).contains("Bob"));
}

#[test]
fn a_limited_number_of_events_waits() {
    let (mut w, dan, people) = dan_added();
    let now = T0 + 2 * HOUR;
    let first = mailed(&dan, &w.n, &owned(&w, &people, 5), now);
    w.n.receive(&first, now).expect("receive");
    for i in 1..40 {
        let env = mailed(&w.bob, &w.n, &owned(&w, &people, 5 + i), now + i as i64);
        w.n.receive(&env, now + i as i64).expect("receive");
    }
    // The newest 8 of one member, and what another one sent stays.
    assert_eq!(count(&w.n, "group_events_waiting"), 9);
    let has = |n: &Core, id: &str| -> bool {
        let sql = "SELECT EXISTS (SELECT 1 FROM group_events_waiting WHERE env_id = ?1)";
        n.store.db.query_row(sql, params![id], |r| r.get(0)).expect("waits")
    };
    assert!(has(&w.n, &first.id));
    yes(&mut w.n, &w.a, now + HOUR);
    assert_eq!((w.row().epoch, count(&w.n, "group_events_waiting")), (44, 0));
}

#[test]
fn a_group_left_on_another_device_is_left_after_a_yes_only() {
    for answer in [true, false] {
        let mut w = world();
        let (x, rest, now) = (w.x.cert.clone(), [w.bob.root()], T0 + 2 * HOUR);
        w.bob_changes(1, 1, T0 + HOUR).expect("event");
        event(&mut w.n, &x, &rest, 2, 2, now).expect("event");
        w.n.answer_group_device(&w.x.id(), answer, now + 1).expect("answer");
        assert_eq!(w.row().left, answer);
        assert_eq!(about_groups(&w.n, now + 2), 0);
    }
}

#[test]
fn a_yes_after_a_no_brings_the_key_in_use() {
    let mut w = World::waiting(4);
    let (a, now) = (w.a.id(), T0 + 2 * HOUR);
    w.n.answer_group_device(&a, false, now).expect("no");
    w.n.update_group(&UID, Some("One"), None, now + 1).expect("change");
    w.n.update_group(&UID, Some("Two"), None, now + 2).expect("change");
    assert_eq!(keys_for_own(&w, &w.a, now + 3), 0);
    let held = w.row().epoch;
    yes(&mut w.n, &w.a, now + 4);
    // This device waits by its place in the account, then sends one, once.
    for m in [10, 20, 60] {
        w.n.run_group_tasks(now + m * MINUTE).expect("tasks");
        assert_eq!((w.row().epoch, w.shown().0), (held + 1, "Two".to_string()));
    }
    assert!(keys_for_own(&w, &w.a, now + HOUR) > 0);
}

#[test]
fn a_device_with_a_no_gets_no_new_key_of_any_group() {
    let mut w = world();
    let now = T0 + 2 * HOUR;
    w.bob_changes(3, 3, T0 + HOUR).expect("event");
    w.n.answer_group_device(&w.x.id(), false, now).expect("no");
    w.n.update_group(&UID, Some("Next"), None, now + 1).expect("change");
    assert_eq!(keys_for_own(&w, &w.x, now + 2), 0);
    assert!(!keys_for_bob(&w, now + 2).is_empty());
}

/// The no was given here, and the yes on another device. From then on the device gets new keys, and one
/// that it missed is made up for once.
#[test]
fn a_yes_on_another_device_ends_the_no_here() {
    for (missed, removes, last) in [(false, true, 4), (true, true, 5), (true, false, 5)] {
        let mut w = world();
        let (a, x, now) = (w.a.id(), w.x.id(), T0 + 2 * HOUR);
        w.bob_changes(3, 3, T0 + HOUR).expect("event");
        yes(&mut w.n, &w.a, now);
        w.n.answer_group_device(&x, false, now + 1).expect("no");
        if missed {
            w.n.update_group(&UID, Some("Next"), None, now + 2).expect("change");
        }
        assert_eq!(keys_for_own(&w, &w.x, now + 3), 0);
        let ok = GroupApproval::sign(&w.a.keys, &w.n.root(), &x, now + 4, false);
        w.n.take_approval_note(&[ok], &a, now + 4).expect("note");
        w.n.settle_offers(now + 4).expect("settle");
        assert!(w.n.is_group_device(&x).expect("list") && !w.n.said_no(&x).expect("said"));
        if removes {
            let other = Dev::new(&w.n, T0).id();
            w.n.remove_own_device(&other, now + 5).expect("remove");
            assert!(keys_for_own(&w, &w.x, now + 6) > 0, "{missed}");
        }
        silent(&mut w, now + MINUTE, last, &(4..=last).collect::<Vec<_>>());
        assert!(keys_for_own(&w, &w.x, now + 48 * HOUR) > 0, "{missed} {removes}");
    }
}

/// Another device approved it once, and was removed since.
#[test]
fn a_no_counts_also_after_an_approval_that_ended() {
    let mut w = world();
    let (a, x, now) = (w.a.id(), w.x.id(), T0 + 2 * HOUR);
    w.bob_changes(3, 3, T0 + HOUR).expect("event");
    w.n.store
        .db
        .execute(
            "INSERT INTO group_ok (device, by_device, at_ms, start, sig) VALUES (?1, ?2, 1, 0, x'01')",
            params![&x[..], &a[..]],
        )
        .expect("approved");
    w.n.remove_own_device(&a, now).expect("remove");
    assert!(!w.n.is_group_device(&x).expect("list"));
    w.n.answer_group_device(&x, false, now + 1).expect("no");
    let before = keys_for_own(&w, &w.x, now + 2);
    w.n.update_group(&UID, Some("Next"), None, now + 3).expect("change");
    assert_eq!(keys_for_own(&w, &w.x, now + 4), before);
}

#[test]
fn after_a_no_the_app_is_not_told_to_ask_when_the_group_is_opened() {
    let mut w = world();
    let (a, real, now) = (w.a.id(), w.real(), T0 + 2 * HOUR);
    give(&mut w.n, &a, real);
    w.n.answer_group_device(&a, false, now).expect("no");
    let q = w.n.group_question(&UID).expect("question").expect("closed");
    assert!(q.devices.iter().all(|d| d.said_no) && !q.waits);
}

/// Two devices that had each other before the update: the other one changes the group a week later.
#[test]
fn devices_that_knew_each_other_before_the_update_ask_nothing() {
    let mut w = world();
    let (people, a) = (w.people(), w.a.cert.clone());
    let db = &w.n.store.db;
    db.execute("DELETE FROM group_ok", []).expect("before");
    db.execute("DELETE FROM meta WHERE k = 'group_list_since'", []).expect("before");
    w.n.first_group_list().expect("update");
    for (i, at) in [T0 + HOUR, T0 + 7 * 24 * HOUR].into_iter().enumerate() {
        event(&mut w.n, &a, &people, 3 + i as u64, 3, at).expect("event");
        assert_eq!((w.shown().2, w.n.group_question(&UID).expect("question")), (PROVED, None));
    }
}

#[test]
fn the_answer_also_ends_the_question_about_older_messages() {
    for answer in [true, false] {
        let mut w = World::waiting(4);
        let (a, now) = (w.a.id(), T0 + 2 * HOUR);
        w.n.store
            .db
            .execute(
                "INSERT INTO group_ask (device, state, since_ms) VALUES (?1, 1, 1)
                 ON CONFLICT(device) DO UPDATE SET state = 1",
                params![&a[..]],
            )
            .expect("asks");
        let waits = |n: &Core| {
            n.waiting_for_groups(now).expect("waiting").iter().any(|d| d.device_hex == hex::encode(a))
        };
        assert!(waits(&w.n));
        w.n.take_late();
        w.n.answer_group_device(&a, answer, now).expect("answer");
        let gone = Event::GroupsAnswered { device_hex: hex::encode(a) };
        assert!(w.n.take_late().iter().any(|l| l.event == gone));
        w.n.check_group_devices(now + MINUTE).expect("check");
        assert!(!waits(&w.n));
    }
}

// ---------------------------------------------------------------------------------------------
// The update

/// The group as the version before held it, and then the update.
fn updated(w: &mut World, s: GroupState) {
    let own = w.n.cert().device_sign_pub;
    give(&mut w.n, &own, s);
    w.n.store.db.execute("DELETE FROM meta WHERE k = ?1", params![META_SINCE]).expect("before");
    w.n.first_basis().expect("update");
}

#[test]
fn nobody_is_kept_from_writing_by_the_update() {
    let mut w = world();
    let real = w.real();
    updated(&mut w, real);
    assert_eq!(w.shown(), ("Trip".into(), 3, BEFORE));
    assert_eq!(w.n.group_question(&UID).expect("question"), None);
    w.n.send_text(&UID, "hi", None, T0 + 2 * HOUR).expect("send");
    // The next change by a member fits, and proves it.
    w.n.run_group_tasks(T0 + 2 * HOUR).expect("tasks");
    w.bob_changes(4, 4, T0 + 3 * HOUR).expect("event");
    assert_eq!((w.row().epoch, w.row().basis), (4, PROVED));
}

#[test]
fn what_was_held_before_the_update_gives_way_to_what_is_proved() {
    for proof in 0..3 {
        let mut w = world();
        let far_off = w.far_off();
        updated(&mut w, far_off);
        w.n.run_group_tasks(T0 + 2 * HOUR).expect("tasks");
        // Signed before the update: judged as before.
        w.bob_changes(3, 3, T0 + HOUR).expect("event");
        assert_eq!(w.row().epoch, FAR);
        let (a, real) = (w.a.id(), w.real());
        match proof {
            0 => drop(w.bob_changes(3, 3, T0 + 3 * HOUR).expect("event")),
            1 => {
                give(&mut w.n, &a, real);
                assert_eq!(w.shown(), ("Other".into(), FAR, BEFORE));
                yes(&mut w.n, &w.a, T0 + 3 * HOUR);
            }
            _ => {
                yes(&mut w.n, &w.a, T0 + 3 * HOUR);
                give(&mut w.n, &a, real);
            }
        }
        assert_eq!(w.shown(), ("Trip".into(), 3, PROVED), "{proof}");
        // What the old key opens can still be read.
        assert!(w.n.can_open(&UID, FAR).expect("key"));
    }
}

#[test]
fn only_a_device_from_the_words_looks_back() {
    let mut phone = Core::create(open(":memory:"), "Alice", T0).expect("phone");
    let s = state(&[phone.root(), [2; 32]], "Trip", 3, 3);
    let own = phone.cert().device_sign_pub;
    give(&mut phone, &own, s);
    phone.store.db.execute("DELETE FROM meta WHERE k = ?1", params![META_SINCE]).expect("before");
    phone.first_basis().expect("update");
    assert_eq!(phone.group_row(&UID).expect("row").expect("held").basis, PROVED);
}

/// Polls: read at once, and nothing about them is sent before the answer, by a tap or by the timer.
#[test]
fn polls_in_a_group_wait_for_the_answer_too() {
    let mut w = world();
    let (a, real) = (w.a.id(), w.real());
    give(&mut w.n, &a, real);
    let places = ["Here", "There"].map(String::from);
    let env = seal_group(&GroupSeal {
        kind: Kind::Message,
        group_uid: UID,
        epoch: 3,
        epoch_key: &[3; 32],
        hlc_ms: T0 + HOUR,
        random_id: 77,
        expires_at_ms: T0 + 30 * 24 * HOUR,
        body_json: &Body::poll(Ballot::new("Where?", &places, false).expect("valid"), None).to_json(),
        sender: &w.bob.dev,
        sender_cert: w.bob.cert(),
        pq_signer: Some(w.bob.pq_signer()),
    })
    .expect("seal");
    w.n.receive(&env, T0 + HOUR).expect("receive");
    assert!(w.n.poll_of(&env.id).expect("read").is_some_and(|p| p.can_vote));

    let now = T0 + 2 * HOUR;
    let answers = ["Yes", "No"].map(String::from);
    let tried =
        [w.n.vote(&env.id, &[0], now), w.n.create_poll(&UID, "Go?", &answers, false, None, now).map(|_| ())];
    for r in tried {
        assert!(matches!(r, Err(Error::AskAboutDevices(_))), "{r:?}");
    }
    yes(&mut w.n, &w.a, now);
    let mine = w.n.create_poll(&UID, "Go?", &answers, false, None, now + 1).expect("poll").env_id;
    w.n.vote(&env.id, &[0], now + 1).expect("vote");
    w.n.vote(&env.id, &[1], now + 2).expect("held back");

    // A later state of another device waits: the second tap stays here until that is answered.
    let (x, far_off) = (w.x.id(), w.far_off());
    give(&mut w.n, &x, far_off);
    let before = about_groups(&w.n, now + HOUR);
    for m in 1..48 {
        assert!(!w.n.ballot_tasks(now + m * HOUR).expect("tasks").1);
    }
    let then = now + 48 * HOUR;
    assert!(matches!(w.n.close_poll(&mine, then), Err(Error::AskAboutDevices(_))));
    assert_eq!(about_groups(&w.n, now + HOUR), before);
    w.n.answer_group_device(&x, false, then).expect("no");
    assert!(w.n.ballot_tasks(then).expect("tasks").1, "now it goes");
    w.n.close_poll(&mine, then + 1).expect("close");
}
