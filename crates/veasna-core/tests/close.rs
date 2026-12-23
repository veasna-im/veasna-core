//! An app may exit while other threads still use the engine: once the database is closed they get
//! errors, and the process ends without a crash. SQLCipher frees its state inside `exit`.

use std::sync::{Arc, Mutex};
use std::time::Duration;
use veasna_core::net::{NetConfig, Node};
use veasna_core::{AvatarChange, Core, Store};

const CHILD: &str = "VEASNA_CLOSE_TEST_DIR";
const NOW: i64 = 1_767_225_600_000;

fn core(dir: &std::path::Path, name: &str) -> Core {
    let path = dir.join(name);
    Core::create(Store::open(&path.to_string_lossy(), &[7; 32]).expect("store"), name, NOW).expect("create")
}

/// Runs in its own process, started by the test below.
#[test]
#[ignore = "started by exit_after_close"]
fn busy_child() {
    let Some(dir) = std::env::var_os(CHILD) else { return };
    let dir = std::path::PathBuf::from(dir);
    let cores: Vec<_> = (0..4).map(|n| Arc::new(Mutex::new(core(&dir, &format!("account-{n}"))))).collect();
    for c in &cores {
        let c = c.clone();
        std::thread::spawn(move || {
            for n in 0..=i64::MAX {
                let _ =
                    c.lock().expect("lock").set_profile(&format!("name {n}"), AvatarChange::Keep, NOW + n);
                std::thread::yield_now();
            }
        });
    }
    std::thread::sleep(Duration::from_millis(200));
    if std::env::var_os("VEASNA_CLOSE_TEST_SKIP").is_none() {
        for c in &cores {
            c.lock().expect("lock").close().expect("close");
        }
    }
    std::process::exit(0);
}

#[test]
fn exit_after_close() {
    for round in 0..10 {
        let dir = tempfile::tempdir().expect("dir");
        let out = std::process::Command::new(std::env::current_exe().expect("exe"))
            .args(["--ignored", "--exact", "busy_child"])
            .env(CHILD, dir.path())
            .output()
            .expect("run");
        assert!(out.status.success(), "round {round}: {}", out.status);
    }
}

#[tokio::test]
async fn shutdown_stops_the_loops_and_closes_the_database() {
    let dir = tempfile::tempdir().expect("dir");
    let node = Node::start(
        core(dir.path(), "account"),
        NetConfig { own_relays_only: true, beacon: false, ..NetConfig::default() },
    )
    .await
    .expect("start");
    assert!(node.core().contacts().is_ok());
    node.shutdown().await;
    assert!(node.core().contacts().is_err());
    // Nothing else holds the node once its loops have ended.
    for _ in 0..100 {
        if Arc::strong_count(&node) == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} other holders", Arc::strong_count(&node) - 1);
}
