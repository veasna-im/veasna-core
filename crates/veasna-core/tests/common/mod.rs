//! What the hand-carried tests share: accounts in memory, delivery rounds and history syncs with
//! clocks the test sets. For the tests over a network: a wait until everything is sent.
#![allow(dead_code)] // Each test file uses its own part of it.

use std::time::Duration;
use veasna_core::net::Node;
use veasna_core::{Core, Event, Store};
use veasna_proto::envelope::Envelope;
use veasna_proto::frames::{self, Frame, Message};
use veasna_proto::identity::{DeviceCert, DeviceKeys};
use veasna_proto::link::LinkRequest;

pub const T0: i64 = 1_767_225_600_000;
pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 60 * MINUTE;

pub fn store() -> Store {
    Store::open(":memory:", &[7; 32]).expect("store")
}

pub fn new(name: &str, at: i64) -> Core {
    Core::create(store(), name, at).expect("account")
}

/// Another device of the account, set up from the 24 words.
pub fn linked(to: &Core, at: i64) -> Core {
    Core::restore(store(), &to.phrase(), to.name(), at).expect("linked")
}

/// Another device of the account in `store`, linked with an approval on `old` (§8).
pub fn link_in(store: Store, old: &mut Core, at: i64) -> Core {
    let dev = DeviceKeys::generate();
    let req = LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Laptop", "test");
    let grant = old.grant_link(&req, at).expect("grant");
    Core::from_link(store, &grant, dev, at).expect("linked")
}

pub fn key(of: &Core) -> [u8; 32] {
    of.cert().device_sign_pub
}

/// Takes what `from` queued for `to`'s device, and what waits in the own relay mailbox.
pub fn post(from: &mut Core, to: &Core, now: i64) -> Vec<Envelope> {
    let mut mail = Vec::new();
    for o in from.due(now).expect("due") {
        if o.device_sign_pub == to.cert().device_sign_pub {
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
            mail.extend(o.envelopes);
        }
    }
    if from.root() == to.root() {
        mail.extend(from.own_mail_due().expect("own mail"));
    }
    mail
}

/// Live delivery. Says how many envelopes were new to `to`.
pub fn carry(from: &mut Core, to: &mut Core, now: i64) -> usize {
    let mail = post(from, to, now);
    mail.iter().filter(|e| !matches!(to.receive(e, now), Ok(Event::Duplicate))).count()
}

pub fn two<'a>(all: &'a mut [&mut Core], i: usize, j: usize) -> (&'a mut Core, &'a mut Core) {
    if i < j {
        let (a, b) = all.split_at_mut(j);
        (&mut *a[i], &mut *b[0])
    } else {
        let (a, b) = all.split_at_mut(i);
        (&mut *b[0], &mut *a[j])
    }
}

/// Delivery rounds, as the engine runs them, until nothing new moves.
pub fn settle(all: &mut [&mut Core], start: i64) {
    for r in 0..20 {
        let now = start + r * 30_000;
        for d in all.iter_mut() {
            d.renew_cert(now).expect("renew");
            d.announce_self(now).expect("announce");
            d.sync_contacts(now).expect("contacts");
            d.announce_pq(now).expect("keys");
            d.announce_pq_sig(now).expect("attestations");
        }
        let mut moved = 0;
        for i in 0..all.len() {
            let own: Vec<String> = all[i].own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
            for j in (0..all.len()).filter(|j| *j != i) {
                let (from, to) = two(all, i, j);
                moved += carry(from, to, now);
            }
            all[i].own_mailed(&own, now).expect("mailed");
        }
        if moved == 0 {
            return;
        }
    }
    panic!("still sending after 20 rounds");
}

pub fn meet(a: &mut Core, b: &mut Core, at: i64) {
    let link = b.card_link("https://relay.example.org/", &[], at).expect("link");
    a.add_contact(&link, "hi", at).expect("add");
    carry(a, b, at + 1);
    b.accept_contact(&a.root(), at + 2).expect("accept");
    carry(b, a, at + 3);
}

/// Another device of the account: the two find each other and it gets the contacts.
pub fn introduce(new: &mut Core, old: &mut Core, at: i64) {
    new.announce_self(at).expect("announce");
    carry(new, old, at + 1);
    old.sync_contacts(at + 2).expect("contacts");
    carry(old, new, at + 3);
}

/// One history sync, as the two sides of a connection run it (§7.2). Says how many envelopes
/// travelled or were asked for.
pub fn sync(dialer: &mut Core, server: &mut Core, now: i64) -> usize {
    let offer = dialer.sync_offer_to(&server.cert().device_sign_pub, 0).expect("offer");
    let (give, want) = server.sync_answer(&offer, 0, dialer.cert()).expect("answer");
    dialer.take_history(&give, server.cert(), now);
    let back = dialer.sync_give(&want, server.cert()).expect("give");
    server.take_history(&back, dialer.cert(), now);
    give.len() + want.len()
}

/// After the first sync nothing travels or is asked for again, whoever dials.
pub fn assert_quiet(a: &mut Core, b: &mut Core, now: i64) {
    for r in 0..5 {
        assert_eq!(sync(a, b, now + r * 20 * MINUTE), 0, "round {r}");
        assert_eq!(sync(b, a, now + r * 20 * MINUTE + 10 * MINUTE), 0, "round {r}, the other way");
    }
}

pub fn texts(of: &Core, with: &Core) -> Vec<String> {
    of.messages(&with.root(), 50).expect("messages").into_iter().map(|m| m.text).collect()
}

pub fn has(of: &Core, with: &Core, text: &str) -> bool {
    texts(of, with).iter().any(|t| t == text)
}

/// Waits until `node` has nothing to send, also not in the next `ahead_ms`. A message's delivered tick
/// doesn't say that: the profile and certificate go to a new contact in pushes of their own.
pub async fn nothing_due(node: &Node, ahead_ms: i64) {
    let limit = Duration::from_secs(10);
    let start = std::time::Instant::now();
    loop {
        let now =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis();
        let now = i64::try_from(now).expect("clock");
        let due = node.core().due(now + ahead_ms).expect("due");
        if due.is_empty() {
            return;
        }
        if start.elapsed() > limit {
            let kinds: Vec<&str> = due.iter().flat_map(|o| &o.envelopes).map(|e| e.kind.as_str()).collect();
            panic!("still to send after {limit:?}: {kinds:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
/// What travelled in a sync with groups (§7.2.1).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Moved {
    pub rounds: usize,
    /// Rounds in which the dialer listed its groups.
    pub listed: usize,
    pub states: usize,
    pub envelopes: usize,
    pub wanted: usize,
    /// Every message as it went over the connection, with the key of the device that sent it.
    pub said: Vec<([u8; 32], String)>,
}

impl Moved {
    /// Nothing was given or asked for.
    pub fn nothing(&self) -> bool {
        self.states + self.envelopes + self.wanted == 0
    }
}

/// A message as the other side reads it from the connection.
pub fn wire(m: &Message) -> Message {
    let raw = frames::encode_json(m).expect("encode");
    match frames::decode(&raw).expect("decode").expect("whole").0 {
        Frame::Json(m) => m,
        f => panic!("{f:?}"),
    }
}

fn say(m: &Message, from: &DeviceCert, moved: &mut Moved) -> Message {
    let json = serde_json::to_string(m).expect("json");
    moved.said.push((from.device_sign_pub, json));
    wire(m)
}

fn no_group_events(envelopes: &[Envelope]) {
    assert!(envelopes.iter().all(|e| e.kind != "group_event"), "a group event was handed over");
}

/// One round of a sync with groups, as the two sides of a connection run it. True when another
/// round has to follow at once.
pub fn sync_round(dialer: &mut Core, server: &mut Core, now: i64, moved: &mut Moved) -> bool {
    let (d_cert, s_cert) = (dialer.cert().clone(), server.cert().clone());
    let opening = dialer.sync_open(&s_cert.device_sign_pub, now).expect("open");
    let mut round = opening.round;
    moved.rounds += 1;
    moved.listed += usize::from(opening.groups.as_ref().is_some_and(|g| g.list.is_some()));
    let offer = Message::SyncOffer { chats: opening.chats, since_ms: 0, groups: opening.groups };
    let offer = say(&offer, &d_cert, moved);
    let Message::SyncOffer { chats, since_ms, groups } = offer else { panic!("offer") };
    let a = server.sync_respond(&chats, since_ms, groups.as_ref(), &d_cert, now).expect("respond");
    let reply = Message::SyncReply { envelopes: a.envelopes, want: a.want, groups: a.groups };
    let reply = say(&reply, &s_cert, moved);
    let Message::SyncReply { envelopes, want, groups } = reply else { panic!("reply") };
    no_group_events(&envelopes);
    moved.envelopes += envelopes.len();
    moved.wanted += want.len() + groups.as_ref().map_or(0, |g| g.ask.len());
    moved.states += groups.as_ref().map_or(0, |g| g.states.len());
    dialer.sync_take_reply(&mut round, &envelopes, groups.as_ref(), &s_cert, now).expect("take");
    let rest = dialer.sync_rest(&mut round, &want, groups.as_ref(), &s_cert, now).expect("rest");
    let mut accepted = 0;
    if let Some((envelopes, groups)) = rest {
        let rest = say(&Message::SyncWanted { envelopes, groups }, &d_cert, moved);
        let Message::SyncWanted { envelopes, groups } = rest else { panic!("wanted") };
        no_group_events(&envelopes);
        moved.envelopes += envelopes.len();
        moved.states += groups.as_ref().map_or(0, |g| g.states.len());
        let t = server.sync_take_rest(&envelopes, groups.as_ref(), &d_cert, now).expect("take rest");
        accepted = t.count + t.group_events.len() as u32;
    }
    dialer.sync_done(&round, accepted, &s_cert.device_sign_pub, now).expect("done")
}

/// A sync with groups: rounds until nothing is left, as the node runs them.
pub fn sync_all(dialer: &mut Core, server: &mut Core, now: i64) -> Moved {
    let mut moved = Moved::default();
    while sync_round(dialer, server, now, &mut moved) {
        assert!(moved.rounds < 30, "still syncing: {moved:?}");
    }
    moved
}

/// [`settle`], with the work on groups that the engine does on a timer.
pub fn settle_groups(all: &mut [&mut Core], start: i64) {
    for r in 0..20 {
        let now = start + r * 30_000;
        let mut moved = 0;
        for d in all.iter_mut() {
            d.run_group_tasks(now).expect("group tasks");
        }
        for i in 0..all.len() {
            let own: Vec<String> = all[i].own_mail_due().expect("own").iter().map(|e| e.id.clone()).collect();
            for j in (0..all.len()).filter(|j| *j != i) {
                let (from, to) = two(all, i, j);
                moved += carry(from, to, now);
            }
            all[i].own_mailed(&own, now).expect("mailed");
        }
        if moved == 0 {
            return settle(all, now + 30_000);
        }
    }
    panic!("still sending after 20 rounds");
}

/// The id of a group as bytes.
pub fn uid_of(hex: &str) -> [u8; 32] {
    hex::decode(hex).expect("hex").try_into().expect("32 bytes")
}

/// The group's messages, oldest first, without the deleted ones.
pub fn group_texts(of: &Core, uid: &[u8; 32]) -> Vec<String> {
    let mut m = of.messages(uid, 100).expect("messages");
    m.sort_by_key(|m| (m.hlc_ms, m.random_id));
    m.into_iter().filter(|m| !m.deleted).map(|m| m.text).collect()
}

pub fn unread(of: &Core, uid: &[u8; 32], now: i64) -> u32 {
    of.group_at(uid, now).expect("group").expect("known").unread
}

/// Alice's phone, Bob and Chan in Bob's group "Trip". Alice and Chan aren't contacts. Some messages
/// were written, and Alice has read them.
pub struct Trip {
    pub phone: Core,
    pub bob: Core,
    pub chan: Core,
    pub uid: [u8; 32],
}

/// When [`trip`] is over.
pub const T1: i64 = T0 + 2 * HOUR;

pub fn trip() -> Trip {
    let (mut phone, mut bob, mut chan) = (new("Alice", T0), new("Bob", T0), new("Chan", T0));
    meet(&mut bob, &mut phone, T0 + 1);
    meet(&mut bob, &mut chan, T0 + 10);
    settle(&mut [&mut phone, &mut bob, &mut chan], T0 + 20);
    let at = T0 + HOUR;
    let g = bob.create_group("Trip", &[phone.root(), chan.root()], at).expect("group");
    let uid = uid_of(&g.uid_hex);
    settle_groups(&mut [&mut phone, &mut bob, &mut chan], at + 1);
    let at = at + 20 * MINUTE;
    bob.send_text(&uid, "from Bob", None, at).expect("bob");
    chan.send_text(&uid, "from Chan", None, at + 1).expect("chan");
    phone.send_text(&uid, "from Alice", None, at + 2).expect("alice");
    settle_groups(&mut [&mut phone, &mut bob, &mut chan], at + 3);
    assert_eq!(group_texts(&phone, &uid), ["from Bob", "from Chan", "from Alice"]);
    phone.mark_read(&uid, at + 20 * MINUTE).expect("read");
    Trip { phone, bob, chan, uid }
}

/// Hands everything `from` has queued for `to`'s device over directly, without its relay mailbox.
pub fn direct(from: &mut Core, to: &mut Core, now: i64) -> Vec<Event> {
    let mut events = Vec::new();
    for o in from.due(now).expect("due") {
        if o.device_sign_pub != to.cert().device_sign_pub {
            continue;
        }
        let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
        events.extend(o.envelopes.iter().filter_map(|e| to.receive(e, now).ok()));
        from.delivered(&o.device_sign_pub, &ids).expect("delivered");
    }
    events
}

/// The envelopes queued by `of` for everyone, and for its own relay mailbox.
pub fn queued(of: &Core, now: i64) -> usize {
    of.due(now).expect("due").iter().map(|o| o.envelopes.len()).sum::<usize>()
        + of.own_mail_due().expect("own mail").len()
}
