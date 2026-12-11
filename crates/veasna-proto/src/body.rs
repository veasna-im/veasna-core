//! Body fields of an envelope. PROTOCOL §4.5, §3.3 and §4.6.
//!
//! Parsing is lenient: unknown fields are ignored, and a field of the wrong type is treated as
//! absent instead of refusing the whole body. Writing leaves out every empty field.

use serde::{Deserialize, Deserializer, Serialize};

fn lenient<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).ok())
}

/// An attachment pointer. PROTOCOL §5.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub sha256_hex: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub mime_type: String,
    #[serde(default)]
    pub file_name: String,
    pub file_key_hex: String,
}

/// A contact request. PROTOCOL §3.3.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactRequest {
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub certs_hex: Vec<String>,
}

/// A contact accept. PROTOCOL §3.3.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactAccept {
    #[serde(default)]
    pub certs_hex: Vec<String>,
}

/// A profile. PROTOCOL §4.6. `username` is reserved and never sent while empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    #[serde(default)]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub avatar: Option<BlobRef>,
    #[serde(default)]
    pub updated_ms: i64,
}

/// One item of a delivery report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryItem {
    pub env_id: String,
    #[serde(default)]
    pub random_id: i64,
    #[serde(default)]
    pub via: String,
    #[serde(default)]
    pub at_ms: i64,
}

/// "These reached this device". At most 200 items.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryReport {
    pub device: String,
    #[serde(default)]
    pub items: Vec<DeliveryItem>,
}

/// The `rep` note (PROTOCOL §2.7.5): the sender's score stamp, and their name certificate with its
/// witnesses. Lite reads only the stamp.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepNote {
    pub stamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witnesses: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<String>,
}

/// The `endorsement` note (PROTOCOL §2.7.5): an endorsement record with the endorser's evidence.
/// Sent to the subject, who keeps it, and to the endorser's own devices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementNote {
    pub e: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badges: Option<Vec<String>>,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// One person in an own-device contact snapshot. PROTOCOL §7.1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSyncEntry {
    pub root_hex: String,
    /// The name they gave themselves.
    #[serde(default)]
    pub display_name: String,
    /// The name this account gave them (empty: none).
    #[serde(default)]
    pub contact_name: String,
    /// In this account's contacts.
    #[serde(default)]
    pub contact: bool,
    #[serde(default)]
    pub blocked: bool,
    #[serde(default)]
    pub approved: bool,
    #[serde(default)]
    pub certs_hex: Vec<String>,
    #[serde(default)]
    pub updated_ms: i64,
    /// When a request from them was declined on one of the devices (0: never).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub declined_ms: i64,
}

/// The own-device contact snapshot. PROTOCOL §7.1. Chat archive marks (`archived`) are not read
/// by Lite.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSync {
    #[serde(default)]
    pub entries: Vec<P2pSyncEntry>,
}

/// The body fields Lite v0.1 sends or reads. Everything else is ignored.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Body {
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub reply_to_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub sender_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub p2p_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub blob: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub edit_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub delete_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub reaction_target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub reaction_emoji: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub read_up_to_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub profile: Option<Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub contact_request: Option<ContactRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub contact_accept: Option<ContactAccept>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub honour_certs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub delivery_report: Option<DeliveryReport>,
    /// Blob hashes of a file sent in several parts by another app (§5). Lite only reads it, to
    /// show such a file as unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub parts: Option<Vec<String>>,
    /// Where the sender's offline mail waits, and the pass to leave it (§9.3).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub mailbox_helper: Option<crate::mailbox::MailboxHelper>,
    /// The sender's score stamp (§2.7.5).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub rep: Option<RepNote>,
    /// An endorsement given (§2.7.5).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub endorsement: Option<EndorsementNote>,
    /// Contacts on all own devices (§7.1).
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub p2p_sync: Option<P2pSync>,
}

impl Body {
    /// Reads a body leniently. Not a JSON object reads as empty.
    pub fn parse(json: &str) -> Self {
        serde_json::from_str(json).unwrap_or_default()
    }

    /// The compact JSON form.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }

    /// A text message.
    pub fn text(text: &str, sender_name: Option<&str>) -> Self {
        Self {
            text: Some(text.into()),
            sender_name: sender_name.filter(|n| !n.is_empty()).map(Into::into),
            p2p_only: Some(true),
            ..Self::default()
        }
    }

    /// A note carrying one control field (the one-field rule, §4.5).
    pub fn note(set: impl FnOnce(&mut Body)) -> Self {
        let mut b = Self { p2p_only: Some(true), ..Self::default() };
        set(&mut b);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient_and_compact() {
        let b = Body::parse(r#"{"text":"hi","reply_to_id":"oops","future":{"x":1},"p2p_only":true}"#);
        assert_eq!(b.text.as_deref(), Some("hi"));
        assert_eq!(b.reply_to_id, None, "wrong type reads as absent");
        assert_eq!(Body::text("hi", None).to_json(), r#"{"text":"hi","p2p_only":true}"#);
        let n = Body::note(|b| b.read_up_to_ms = Some(5));
        assert_eq!(n.to_json(), r#"{"p2p_only":true,"read_up_to_ms":5}"#);
        assert_eq!(Body::parse("[1]"), Body::default());
    }
}
