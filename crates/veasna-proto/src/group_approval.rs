//! Which devices of an account may get its groups: the approvals one own device gives another.
//! PROTOCOL §7.2.3.
//!
//! An approval is signed with the key of the device that gives it, so another own device can pass it
//! on. The account's root key signs none.

use crate::identity::{DeviceKeys, PublicKey};
use crate::util::hex_n;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};

/// The most approvals in one note.
pub const MAX_IN_NOTE: usize = 32;
/// The most approvals in one message of a sync.
pub const MAX_IN_SYNC: usize = 100;

fn is_false(b: &bool) -> bool {
    !*b
}

/// One own device may have the groups, says another.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupApproval {
    /// The signing key of the device that is approved.
    pub device_hex: String,
    /// The signing key of the device that approves it.
    pub by_hex: String,
    pub at_ms: i64,
    /// Marks an entry that the list of `by_hex` began with. Only a device linked by the sender takes
    /// these.
    #[serde(default, skip_serializing_if = "is_false")]
    pub start: bool,
    pub sig_hex: String,
}

/// What an approval signs.
pub fn approval_input(
    root: &PublicKey,
    device: &PublicKey,
    by: &PublicKey,
    at_ms: i64,
    start: bool,
) -> Vec<u8> {
    let mut m = b"veasna-group-approval-v1\0".to_vec();
    m.extend_from_slice(root);
    m.extend_from_slice(device);
    m.extend_from_slice(by);
    m.extend_from_slice(&at_ms.to_be_bytes());
    m.push(u8::from(start));
    m
}

impl GroupApproval {
    /// Approves `device` of the account `root` with this device's key.
    pub fn sign(keys: &DeviceKeys, root: &PublicKey, device: &PublicKey, at_ms: i64, start: bool) -> Self {
        use ed25519_dalek::Signer;
        let by = keys.sign_public();
        let sig = keys.signing_key().sign(&approval_input(root, device, &by, at_ms, start));
        Self {
            device_hex: hex::encode(device),
            by_hex: hex::encode(by),
            at_ms,
            start,
            sig_hex: hex::encode(sig.to_bytes()),
        }
    }

    /// The approved and the approving device, when the approving one signed this for the account
    /// `root`. No device approves itself.
    pub fn check(&self, root: &PublicKey) -> Result<(PublicKey, PublicKey)> {
        let device: PublicKey = hex_n(&self.device_hex, "device_hex")?;
        let by: PublicKey = hex_n(&self.by_hex, "by_hex")?;
        let sig: [u8; 64] = hex_n(&self.sig_hex, "sig_hex")?;
        if device == by {
            return Err(Error::Malformed("approval"));
        }
        crate::util::verify_strict(&by, &approval_input(root, &device, &by, self.at_ms, self.start), &sig)?;
        Ok((device, by))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_approval_is_good_as_it_was_signed_and_no_other_way() {
        let (phone, laptop) = (DeviceKeys::generate(), DeviceKeys::generate());
        let (root, device) = ([7; 32], laptop.sign_public());
        let a = GroupApproval::sign(&phone, &root, &device, 5, false);
        assert_eq!(a.check(&root).expect("good"), (device, phone.sign_public()));
        assert!(a.check(&[8; 32]).is_err(), "another account");
        let other = hex::encode([9; 32]);
        for odd in [
            GroupApproval { device_hex: other.clone(), ..a.clone() },
            GroupApproval { by_hex: other, ..a.clone() },
            GroupApproval { at_ms: 6, ..a.clone() },
            GroupApproval { start: true, ..a.clone() },
            GroupApproval { sig_hex: "00".into(), ..a.clone() },
        ] {
            assert!(odd.check(&root).is_err(), "{odd:?}");
        }
        // Its own approval.
        let own = GroupApproval::sign(&laptop, &root, &device, 5, false);
        assert!(own.check(&root).is_err());
    }
}
