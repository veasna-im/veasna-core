//! A person's own pinned messages (PROTOCOL §7.4), for the phone apps. The engine brings them to the
//! account's other devices by itself.

use crate::views::MessageView;
use crate::{Messenger, Res, now, plain, root_of};

#[uniffi::export(async_runtime = "tokio")]
impl Messenger {
    /// Pins a message in a chat, on every device of this account. Nobody else sees it.
    pub async fn pin_message(&self, root_hex: String, message_id: i64) -> Res<()> {
        let node = self.node().await?;
        node.core().pin_message(&root_of(&root_hex)?, message_id, now()).map_err(plain)
    }

    pub async fn unpin_message(&self, root_hex: String, message_id: i64) -> Res<()> {
        let node = self.node().await?;
        node.core().unpin_message_at(&root_of(&root_hex)?, message_id, now()).map_err(plain)
    }

    /// The pinned messages of a chat that are on this device, the one pinned last first.
    pub async fn pinned_messages(&self, root_hex: String) -> Res<Vec<MessageView>> {
        let node = self.node().await?;
        let pins = node.core().pinned_messages(&root_of(&root_hex)?).map_err(plain)?;
        Ok(pins.into_iter().map(Into::into).collect())
    }
}
