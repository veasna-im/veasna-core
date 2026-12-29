//! Sending a file from start to end (PROTOCOL §5, §5.3): it is encrypted and stored a part at a time,
//! and then the message is made. Either there is a message, or nothing of the file stays behind.

use crate::files::{SealedFile, seal_file};
use crate::{Core, Error, Message, Result};
use rusqlite::params;
use std::collections::HashSet;
use std::io::Read;
use std::ops::DerefMut;
use veasna_proto::body::Body;

/// Sends the `size` bytes that `read` gives. `core` gives the engine for a moment at a time, so messages
/// go on while a big file is read. `progress(done, size)` is told after each part.
///
/// `make` makes the message, for example with [`Core::send_sealed_media`]. Just before that, with the
/// engine held, `stopped` is asked once more: a file that was stopped before then is never sent. It must
/// answer at once and not call the engine. When anything goes wrong the stored parts are removed, and
/// the error is the one that stopped the sending.
pub fn send_file_from<C: DerefMut<Target = Core>>(
    core: impl Fn() -> C,
    read: &mut dyn Read,
    size: u64,
    now_ms: i64,
    progress: impl FnMut(u64, u64),
    stopped: impl FnOnce() -> bool,
    make: impl FnOnce(&mut Core, SealedFile) -> Result<Message>,
) -> Result<Message> {
    let mut stored = Vec::new();
    let sealed = seal_file(
        read,
        size,
        |sha, data| {
            core().store_own_blob(sha, data, now_ms)?;
            stored.push(sha.to_string());
            Ok(())
        },
        progress,
    );
    let mut core = core();
    let made = sealed.and_then(|sealed| {
        if stopped() { Err(Error::Invalid("the sending was stopped")) } else { make(&mut core, sealed) }
    });
    if made.is_err() {
        core.clean_up_unsent(&stored);
    }
    made
}

impl Core {
    /// Lets go of blobs stored with [`Core::store_own_blob`] for a file that isn't sent after all. One
    /// that a message names stays, whatever the caller thinks.
    pub fn forget_own_blobs(&self, shas: &[String]) -> Result<()> {
        let mut unsent: HashSet<String> = shas.iter().map(|s| s.to_ascii_lowercase()).collect();
        if unsent.is_empty() {
            return Ok(());
        }
        let mut st = self.store.db.prepare("SELECT body FROM messages WHERE instr(body, '\"blob\"') > 0")?;
        let mut rows = st.query([])?;
        while let Some(r) = rows.next()? {
            let body = Body::parse(&r.get::<_, String>(0)?);
            let Some(b) = &body.blob else { continue };
            unsent.remove(&b.sha256_hex.to_ascii_lowercase());
            for part in b.parts.iter().chain(body.parts.iter()).flatten() {
                unsent.remove(&part.to_ascii_lowercase());
            }
        }
        let tx = self.store.db.unchecked_transaction()?;
        for sha in unsent {
            tx.execute("DELETE FROM blobs WHERE sha256 = ?1", params![sha])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// [`Core::forget_own_blobs`] after a failure, which the person is told about: another one here is
    /// only noted.
    pub(crate) fn clean_up_unsent(&self, shas: &[String]) {
        if let Err(e) = self.forget_own_blobs(shas) {
            tracing::warn!("remove what was stored of an unsent file: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use std::io::Cursor;
    use std::sync::Mutex;
    use veasna_proto::blob::PART_PLAIN;

    const T0: i64 = 1_767_225_600_000;

    fn account() -> Mutex<Core> {
        let store = Store::open(":memory:", &[7; 32]).expect("store");
        Mutex::new(Core::create(store, "Alice", T0).expect("account"))
    }

    fn blobs(c: &Core) -> i64 {
        c.store.db.query_row("SELECT count(*) FROM blobs", [], |r| r.get(0)).expect("count")
    }

    /// Sends a file of two parts, `given` bytes of which can be read.
    fn send(
        c: &Mutex<Core>,
        given: usize,
        stopped: bool,
        make: impl FnOnce(&mut Core, SealedFile) -> Result<Message>,
    ) -> Result<Message> {
        let plain = vec![7u8; given];
        let size = PART_PLAIN as u64 + 9;
        send_file_from(
            || c.lock().expect("lock"),
            &mut Cursor::new(plain),
            size,
            T0,
            |_, _| {},
            || stopped,
            make,
        )
    }

    #[test]
    fn a_file_stopped_at_the_very_end_is_never_sent() {
        let c = account();
        let made = send(&c, PART_PLAIN + 9, true, |_, _| panic!("no message"));
        assert!(matches!(made, Err(Error::Invalid(w)) if w.contains("stopped")));
        assert_eq!(blobs(&c.lock().expect("lock")), 0);
    }

    #[test]
    fn a_file_that_ends_early_leaves_nothing() {
        let c = account();
        let made = send(&c, PART_PLAIN, false, |_, _| panic!("no message"));
        assert!(matches!(made, Err(Error::Invalid(w)) if w.contains("read")));
        assert_eq!(blobs(&c.lock().expect("lock")), 0);
    }

    #[test]
    fn a_message_that_cant_be_made_leaves_nothing_and_keeps_its_error() {
        let c = account();
        let made = send(&c, PART_PLAIN + 9, false, |c, sealed| {
            assert_eq!((sealed.blobs().len(), blobs(c)), (2, 2));
            Err(Error::NotAContact)
        });
        assert!(matches!(made, Err(Error::NotAContact)));
        assert_eq!(blobs(&c.lock().expect("lock")), 0);
        // Also when the clean-up fails too.
        let made = send(&c, PART_PLAIN + 9, false, |c, _| {
            c.store.db.execute_batch("ALTER TABLE messages RENAME TO away").expect("rename");
            Err(Error::NotAContact)
        });
        assert!(matches!(made, Err(Error::NotAContact)));
    }

    #[test]
    fn a_part_that_a_message_names_stays() {
        let c = account();
        let c = c.lock().expect("lock");
        let mut shas = Vec::new();
        for data in [&b"one"[..], b"two", b"three"] {
            let sha = hex::encode(veasna_proto::blob::address(data));
            c.store_own_blob(&sha, data, T0).expect("store");
            shas.push(sha);
        }
        let body = serde_json::json!({ "random_id": 1, "blob": {
            "sha256_hex": shas[0].to_ascii_uppercase(), "file_key_hex": "", "parts": [shas[1]] } });
        c.store
            .db
            .execute(
                "INSERT INTO messages (conv, sender_root, random_id, env_id, outgoing, hlc_ms, body)
                 VALUES (x'01', x'02', 1, 'env', 1, ?1, ?2)",
                params![T0, body.to_string()],
            )
            .expect("message");
        c.forget_own_blobs(&shas).expect("forget");
        let kept: Vec<bool> = shas.iter().map(|s| c.blob(s).expect("blob").is_some()).collect();
        assert_eq!(kept, [true, true, false]);
    }
}
