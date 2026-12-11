//! Offline mail through a real veasna-relay (PROTOCOL §9). Runs only when one is given:
//!
//! ```text
//! VEASNA_TEST_RELAY=http://127.0.0.1:3399 VEASNA_TEST_RELAY_ID=<endpoint id hex> cargo test --test relay_mailbox
//! ```
//!
//! (`GET /imcloud/v1/caps` on the relay shows its endpoint id.)

use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{Core, Event, Store};
use veasna_proto::mailbox::MailboxAddr;

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

fn relay() -> Option<MailboxAddr> {
    Some(MailboxAddr {
        relay_url: std::env::var("VEASNA_TEST_RELAY").ok()?,
        endpoint_id_hex: std::env::var("VEASNA_TEST_RELAY_ID").ok()?,
    })
}

fn cfg(m: &MailboxAddr) -> NetConfig {
    NetConfig {
        bind: Some("127.0.0.1:0".parse().expect("addr")),
        mailboxes: vec![m.clone()],
        device_name: "test".into(),
        ..NetConfig::default()
    }
}

async fn shown(rx: &mut tokio::sync::broadcast::Receiver<Event>, secs: u64) -> Event {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        let ev = tokio::time::timeout_at(end, rx.recv()).await.expect("event in time").expect("event");
        if !matches!(ev, Event::Ignored) {
            return ev;
        }
    }
}

fn tell(from: &Node, to: &Node) {
    let dev = to.core().cert().device_sign_pub;
    for s in to.bound_sockets() {
        from.add_addr(
            &dev,
            iroh::TransportAddr::Ip(std::net::SocketAddr::new([127, 0, 0, 1].into(), s.port())),
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mail_waits_on_the_relay_while_bob_is_offline() {
    let Some(m) = relay() else {
        eprintln!("skipped: set VEASNA_TEST_RELAY and VEASNA_TEST_RELAY_ID");
        return;
    };
    let dir = tempfile::tempdir().expect("dir");
    let db = dir.path().join("bob.db");
    let db = db.to_str().expect("path");
    let a = Node::start(
        Core::create(Store::open(":memory:", &[1; 32]).expect("s"), "Alice", now()).expect("a"),
        cfg(&m),
    )
    .await
    .expect("alice");
    let b =
        Node::start(Core::create(Store::open(db, &[2; 32]).expect("s"), "Bob", now()).expect("b"), cfg(&m))
            .await
            .expect("bob");
    tell(&a, &b);
    tell(&b, &a);
    let (mut a_rx, mut b_rx) = (a.subscribe(), b.subscribe());
    let link = b.core().card_link("", &[], now()).expect("link");
    let b_root = a.core().add_contact(&link, "", now()).expect("add");
    a.kick();
    assert!(matches!(shown(&mut b_rx, 20).await, Event::ContactRequest { .. }));
    let a_root = a.core().root();
    b.core().accept_contact(&a_root, now()).expect("accept");
    b.kick();
    assert!(matches!(shown(&mut a_rx, 20).await, Event::ContactAccepted { .. }));
    // Both now know each other's mailbox and pass.
    for _ in 0..100 {
        if a.core().contact_mailboxes(&b_root).expect("q").is_some()
            && b.core().contact_mailboxes(&a_root).expect("q").is_some()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().contact_mailboxes(&b_root).expect("q").is_some(), "Alice knows Bob's mailbox");
    // Let Bob's mailbox session register Alice's pass.
    tokio::time::sleep(Duration::from_secs(3)).await;

    b.shutdown().await;
    drop(b);
    a.core().send_text(&b_root, "while you were away", None, now()).expect("send");
    a.kick();
    // The direct try fails, then the envelope goes to Bob's relay mailbox.
    for _ in 0..200 {
        if a.core().due(now() + 3_600_000).expect("due").is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().due(now() + 3_600_000).expect("due").is_empty(), "handed to the relay");
    assert!(!a.core().messages(&b_root, 1).expect("m")[0].delivered);

    // Bob comes back on a new port and nobody tells him where Alice is: the relay has his mail.
    let b = Node::start(Core::load(Store::open(db, &[2; 32]).expect("s")).expect("load"), cfg(&m))
        .await
        .expect("bob");
    let mut b_rx = b.subscribe();
    assert!(matches!(shown(&mut b_rx, 40).await, Event::MessageAdded { .. }));
    assert_eq!(b.core().messages(&a_root, 1).expect("m")[0].text, "while you were away");
    // His delivery report reaches Alice through her mailbox: the delivered tick.
    for _ in 0..400 {
        if a.core().messages(&b_root, 1).expect("m")[0].delivered {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.core().messages(&b_root, 1).expect("m")[0].delivered, "delivered tick");
    a.shutdown().await;
    b.shutdown().await;
}
