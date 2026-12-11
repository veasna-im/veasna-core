//! The signed relay list. PROTOCOL §10.

use crate::identity::{DAY_MS, PublicKey};
use crate::util::{hex_n, verify_strict};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// Domain label of the relay list signature.
pub const LABEL: &[u8] = b"imcloud-relay-list-v1\0";

/// The signed document as it travels and is fetched from `/relays.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRelayList {
    pub v: u32,
    /// Ed25519 public key, hex.
    pub key: String,
    /// The list as a JSON string, exactly as signed.
    pub list: String,
    /// Signature, hex.
    pub sig: String,
}

/// The list inside the signed document. Unknown fields are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayList {
    pub seq: u64,
    pub issued_at_ms: i64,
    /// 0 = never.
    pub expires_at_ms: i64,
    pub relays: Vec<Relay>,
}

/// One relay in the list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relay {
    pub url: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// iroh endpoint id (hex) of the relay's mailbox / rendezvous service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// pkarr lookup URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
    /// Pairing slots this relay serves (§3.2). Kept as JSON until its form is specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdv_slots: Option<serde_json::Value>,
}

impl Relay {
    /// True when the relay advertises a feature, such as `relay_mailbox`.
    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// The pairing slots this relay hands out (`"450-899"`), when it serves pairing (§3.2).
    pub fn slots(&self) -> Option<core::ops::RangeInclusive<u16>> {
        let s = self.rdv_slots.as_ref()?.as_str()?;
        let (a, b) = s.split_once('-')?;
        let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        (a <= b && b < 1000).then_some(a..=b)
    }
}

impl SignedRelayList {
    /// Signs a list. Only the owner's tooling does this.
    pub fn sign(signing_seed: &[u8; 32], list_json: String) -> Self {
        use ed25519_dalek::{Signer, SigningKey};
        let k = SigningKey::from_bytes(signing_seed);
        let mut msg = LABEL.to_vec();
        msg.extend_from_slice(list_json.as_bytes());
        Self {
            v: 1,
            key: hex::encode(k.verifying_key().to_bytes()),
            sig: hex::encode(k.sign(&msg).to_bytes()),
            list: list_json,
        }
    }

    /// Accepts the list only if every rule of PROTOCOL §10 holds: the key is built in
    /// (`trusted`), the signature verifies, `seq` beats `current_seq`, it has not expired and it
    /// is not dated more than a day ahead.
    pub fn verify(&self, trusted: &[PublicKey], current_seq: Option<u64>, now_ms: i64) -> Result<RelayList> {
        if self.v != 1 {
            return Err(Error::Unsupported("relay list version"));
        }
        let key: PublicKey = hex_n(&self.key, "relay list key")?;
        if !trusted.contains(&key) {
            return Err(Error::UntrustedSigner);
        }
        let sig: [u8; 64] = hex_n(&self.sig, "relay list signature")?;
        let mut msg = LABEL.to_vec();
        msg.extend_from_slice(self.list.as_bytes());
        verify_strict(&key, &msg, &sig)?;
        let list: RelayList =
            serde_json::from_str(&self.list).map_err(|_| Error::Malformed("relay list JSON"))?;
        if current_seq.is_some_and(|cur| list.seq <= cur) {
            return Err(Error::NotNewer);
        }
        if list.expires_at_ms != 0 && now_ms > list.expires_at_ms {
            return Err(Error::Expired);
        }
        if list.issued_at_ms > now_ms.saturating_add(DAY_MS) {
            return Err(Error::FromTheFuture);
        }
        Ok(list)
    }
}

#[cfg(test)]
mod slot_tests {
    use super::*;

    #[test]
    fn slot_ranges_are_read_from_the_list() {
        let mut r = Relay {
            url: "https://r.example.org/".into(),
            name: "r".into(),
            features: vec!["rendezvous".into()],
            endpoint: None,
            dns: None,
            rdv_slots: Some(serde_json::json!("450-899")),
        };
        assert_eq!(r.slots(), Some(450..=899));
        r.rdv_slots = Some(serde_json::json!("9-1"));
        assert_eq!(r.slots(), None);
        r.rdv_slots = None;
        assert_eq!(r.slots(), None);
    }
}
