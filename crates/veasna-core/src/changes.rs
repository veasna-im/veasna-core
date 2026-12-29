//! Edits, deletes and reactions (PROTOCOL §4.5), in whatever order they arrive.
//!
//! A change that comes before its message waits for it, and an older change never replaces a newer
//! one, so every device ends up showing the same. All of this is local: nothing is sent.

use crate::{Core, Error, Result};
use rusqlite::params;
use veasna_proto::body::Body;
use veasna_proto::envelope::{Envelope, Kind};
use veasna_proto::identity::PublicKey;

/// How long a change waits for its message: as long as a sender keeps trying to deliver one.
const KEEP_MS: i64 = 30 * 86_400_000;
/// How many wait at most, and their bytes, in one chat and in all of them.
const ONE_CHAT: (i64, i64) = (1000, 2 << 20);
const ALL_CHATS: (i64, i64) = (5000, 8 << 20);
/// What a row takes besides its text.
const ROW_BYTES: i64 = 250;

/// One edit, delete or reaction.
struct Change {
    kind: Kind,
    sender: Vec<u8>,
    /// The envelope it came in: decides between two edits signed in the same millisecond.
    env_id: String,
    hlc_ms: i64,
    /// The new text of an edit, or the emoji of a reaction (empty takes it back).
    value: String,
}

impl Core {
    /// Applies a change to the message it names. Returns that message's envelope id when it
    /// changed something here.
    pub(crate) fn take_change(
        &self,
        sender: &PublicKey,
        conv: &[u8; 32],
        env: &Envelope,
        body: &Body,
        now_ms: i64,
    ) -> Result<Option<String>> {
        let kind = env.kind()?;
        let (target, value) = match kind {
            Kind::Edit => (&body.edit_target_id, &body.text),
            Kind::Delete => (&body.delete_target_id, &None),
            _ => (&body.reaction_target_id, &body.reaction_emoji),
        };
        let named = target.clone().ok_or(Error::Invalid("no target"))?;
        let change = Change {
            kind,
            sender: sender.to_vec(),
            env_id: env.id.clone(),
            hlc_ms: env.hlc_ms,
            value: value.clone().unwrap_or_default(),
        };
        if let Some(id) = self.resolve_target(conv, sender, &named)?
            && self.message_by_env(&id)?.is_some()
        {
            return Ok(self.change_message(&id, &change)?.then_some(id));
        }
        self.hold_change(conv, &named, &change, now_ms)?;
        Ok(None)
    }

    /// Only the author may edit or delete. True when something changed.
    fn change_message(&self, id: &str, c: &Change) -> Result<bool> {
        let n = match c.kind {
            Kind::Edit => self.store.db.execute(
                // A poll can't be edited (§4.9).
                "UPDATE messages SET text = ?3, edited = 1, edited_ms = ?4, edited_by = ?5
                 WHERE env_id = ?1 AND sender_root = ?2 AND deleted = 0
                 AND json_extract(body, '$.ballot') IS NULL
                 AND (edited_ms < ?4 OR (edited_ms = ?4 AND edited_by < ?5))",
                params![id, c.sender, c.value, c.hlc_ms, c.env_id],
            )?,
            Kind::Delete => self.store.db.execute(
                "UPDATE messages SET text = '', deleted = 1 WHERE env_id = ?1 AND sender_root = ?2",
                params![id, c.sender],
            )?,
            // One taken back stays as an empty one, so an older reaction can't return.
            _ => self.store.db.execute(
                "INSERT INTO reactions (target_env_id, sender_root, emoji, hlc_ms) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(target_env_id, sender_root) DO UPDATE SET emoji = ?3, hlc_ms = ?4
                 WHERE ?4 > reactions.hlc_ms OR (?4 = reactions.hlc_ms AND ?3 > reactions.emoji)",
                params![id, c.sender, c.value, c.hlc_ms],
            )?,
        };
        Ok(n > 0)
    }

    fn hold_change(&self, conv: &[u8; 32], target: &str, c: &Change, now_ms: i64) -> Result<()> {
        self.store.db.execute(
            "INSERT OR IGNORE INTO early_changes
                 (env_id, conv, target, sender, kind, hlc_ms, value, bytes, stored_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                c.env_id,
                &conv[..],
                target,
                c.sender,
                c.kind as i64,
                c.hlc_ms,
                c.value,
                (c.value.len() + target.len()) as i64 + ROW_BYTES,
                now_ms
            ],
        )?;
        self.tidy_early(now_ms)
    }

    /// Drops what has waited too long, and what is over the limits. The newest stay, and deletes
    /// before the others: a lost edit shows an old text, a lost delete shows what was taken back.
    pub(crate) fn tidy_early(&self, now_ms: i64) -> Result<()> {
        self.store.db.execute("DELETE FROM early_changes WHERE stored_ms < ?1", params![now_ms - KEEP_MS])?;
        for (chats, (count, bytes)) in [("PARTITION BY conv", ONE_CHAT), ("", ALL_CHATS)] {
            self.store.db.execute(
                &format!(
                    "DELETE FROM early_changes WHERE rowid IN (SELECT id FROM (
                         SELECT rowid AS id, row_number() OVER w AS n, sum(bytes) OVER w AS b FROM early_changes
                         WINDOW w AS ({chats} ORDER BY kind = ?1 DESC, rowid DESC)
                     ) WHERE n > ?2 OR b > ?3)"
                ),
                params![Kind::Delete as i64, count, bytes],
            )?;
        }
        Ok(())
    }

    /// Applies what came before this message, which was just stored. True when that deleted it.
    pub(crate) fn apply_early(
        &self,
        sender: &PublicKey,
        conv: &[u8; 32],
        env: &Envelope,
        now_ms: i64,
    ) -> Result<bool> {
        self.tidy_early(now_ms)?;
        // It is named by its random_id, or by its envelope id in earlier Lite builds. Someone
        // else's edit or delete isn't for this message: random ids are only unique per sender.
        const THIS: &str = "conv = ?1 AND (target = ?2 OR target = ?3) AND (kind = ?4 OR sender = ?5)";
        let args = params![&conv[..], env.random_id.to_string(), env.id, Kind::Reaction as i64, &sender[..]];
        let early: Vec<Change> = {
            let mut st = self.store.db.prepare(&format!(
                "SELECT kind, sender, env_id, hlc_ms, value FROM early_changes WHERE {THIS}"
            ))?;
            let rows = st.query_map(args, |r| {
                let kind = match r.get::<_, i64>(0)? {
                    k if k == Kind::Edit as i64 => Kind::Edit,
                    k if k == Kind::Delete as i64 => Kind::Delete,
                    _ => Kind::Reaction,
                };
                Ok(Change { kind, sender: r.get(1)?, env_id: r.get(2)?, hlc_ms: r.get(3)?, value: r.get(4)? })
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        if early.is_empty() {
            return Ok(false);
        }
        let mut deleted = false;
        for c in &early {
            deleted |= self.change_message(&env.id, c)? && c.kind == Kind::Delete;
        }
        self.store.db.execute(&format!("DELETE FROM early_changes WHERE {THIS}"), args)?;
        Ok(deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    const T0: i64 = 1_767_225_600_000;

    fn core() -> Core {
        Core::create(Store::open(":memory:", &[7; 32]).expect("store"), "Alice", T0).expect("account")
    }

    fn keep(c: &Core, n: i64, chat: u8, kind: Kind, value: &str, now: i64) {
        let change = Change {
            kind,
            sender: vec![1; 32],
            env_id: format!("{chat}-{n}"),
            hlc_ms: now,
            value: value.into(),
        };
        c.hold_change(&[chat; 32], &n.to_string(), &change, now).expect("keep");
    }

    fn count(c: &Core, which: &str) -> i64 {
        let q = format!("SELECT count(*) FROM early_changes WHERE {which}");
        c.store.db.query_row(&q, [], |r| r.get(0)).expect("count")
    }

    /// Many rows at once: `hold_change` tidies each time, which is slow for thousands.
    fn fill(c: &Core, chat: u8, n: i64) {
        c.store
            .db
            .execute(
                "WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < ?2)
                 INSERT INTO early_changes SELECT ?1 || 'f' || i, ?1, i, x'01', 2, ?3, 'x', 300, ?3 FROM k",
                params![&[chat; 32][..], n, T0],
            )
            .expect("fill");
    }

    #[test]
    fn a_chat_and_all_chats_have_limits_and_deletes_stay_longest() {
        let c = core();
        keep(&c, 0, 1, Kind::Delete, "", T0);
        fill(&c, 1, ONE_CHAT.0 + 50);
        keep(&c, -1, 1, Kind::Edit, "newest", T0);
        assert_eq!(
            count(&c, "conv = x'0101010101010101010101010101010101010101010101010101010101010101'"),
            ONE_CHAT.0
        );
        assert_eq!(count(&c, "kind = 3"), 1, "the delete is the oldest, and stays");
        assert_eq!(count(&c, "value = 'newest'"), 1);
        for chat in 2..9 {
            fill(&c, chat, ONE_CHAT.0);
        }
        c.tidy_early(T0).expect("tidy");
        assert_eq!(count(&c, "1"), ALL_CHATS.0);
        assert_eq!(count(&c, "kind = 3"), 1);
    }

    #[test]
    fn bytes_count_too() {
        let c = core();
        let big = "x".repeat(300_000);
        for n in 0..10 {
            keep(&c, n, 1, Kind::Edit, &big, T0);
        }
        assert_eq!(count(&c, "1"), 6, "2 MiB in one chat");
        for chat in 2..9 {
            for n in 0..6 {
                keep(&c, n, chat, Kind::Edit, &big, T0);
            }
        }
        assert_eq!(count(&c, "1"), 27, "8 MiB in all");
    }

    #[test]
    fn what_never_gets_its_message_goes_after_30_days() {
        let c = core();
        keep(&c, 1, 1, Kind::Delete, "", T0);
        c.tidy_early(T0 + KEEP_MS).expect("tidy");
        assert_eq!(count(&c, "1"), 1);
        c.tidy_early(T0 + KEEP_MS + 1).expect("tidy");
        assert_eq!(count(&c, "1"), 0);
    }
}
