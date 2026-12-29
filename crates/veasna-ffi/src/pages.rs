//! Reading a long chat a part at a time, for the phone apps.

use crate::views::MessageView;
use crate::{Messenger, Res, plain, root_of};
use veasna_core::MessagePage;

/// The most messages asked for on either side of a place.
const MAX_SIDE: u32 = 500;

/// A part of a chat (`messages_at`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct MessagePageView {
    /// Oldest first, without a gap. An album is always whole.
    pub messages: Vec<MessageView>,
    /// The messages these ones answer that aren't among them.
    pub quoted: Vec<MessageView>,
    /// There are older ones on this device.
    pub more_before: bool,
    /// There are newer ones on this device.
    pub more_after: bool,
}

impl From<MessagePage> for MessagePageView {
    fn from(p: MessagePage) -> Self {
        Self {
            messages: p.messages.into_iter().map(Into::into).collect(),
            quoted: p.quoted.into_iter().map(Into::into).collect(),
            more_before: p.more_before,
            more_after: p.more_after,
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Messenger {
    /// The messages of a chat around the message `at`: that one, up to `before` older and `after` newer
    /// ones; without `at` the newest `before`. None when `at` isn't on this device any more. Ask again,
    /// around the message in view, when the person comes near either end and when something changes.
    /// Marks nothing as read.
    pub async fn messages_at(
        &self,
        root_hex: String,
        at: Option<i64>,
        before: u32,
        after: u32,
    ) -> Res<Option<MessagePageView>> {
        let node = self.node().await?;
        let (before, after) = (before.min(MAX_SIDE) as usize, after.min(MAX_SIDE) as usize);
        let page = node.core().messages_at(&root_of(&root_hex)?, at, before, after).map_err(plain)?;
        Ok(page.map(Into::into))
    }
}
