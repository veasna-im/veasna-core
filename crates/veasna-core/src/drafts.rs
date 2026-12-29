//! Text typed in a chat but not sent. It stays on this device, in the same encrypted database as
//! the messages, and goes when the account is erased from it. It is never part of anything that is
//! sent: no envelope, contact snapshot or history carries it, so it can't come back from elsewhere.

use crate::{Core, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::identity::PublicKey;

impl Core {
    /// What was typed in this chat (a contact's root or a group's id) and not sent; empty if nothing.
    pub fn draft(&self, chat: &PublicKey) -> Result<String> {
        let text = self
            .store
            .db
            .query_row("SELECT text FROM drafts WHERE chat = ?1", params![&chat[..]], |r| r.get(0))
            .optional()?;
        Ok(text.unwrap_or_default())
    }

    /// Keeps it. Only spaces, or nothing, removes it.
    pub fn set_draft(&self, chat: &PublicKey, text: &str) -> Result<()> {
        if text.trim().is_empty() {
            self.store.db.execute("DELETE FROM drafts WHERE chat = ?1", params![&chat[..]])?;
            return Ok(());
        }
        self.store.db.execute(
            "INSERT INTO drafts (chat, text) VALUES (?1, ?2) ON CONFLICT(chat) DO UPDATE SET text = ?2",
            params![&chat[..], text],
        )?;
        Ok(())
    }
}
