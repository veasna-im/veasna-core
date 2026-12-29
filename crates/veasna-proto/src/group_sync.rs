//! Groups in the sync between own devices: the optional `groups` field of `sync_offer`,
//! `sync_reply` and `sync_wanted`. PROTOCOL §7.2.1.
//!
//! The field's presence says "I can take groups". What it says about groups goes only to a device that
//! has sent the field itself and is approved for them (§7.2.3).

use crate::group::{MAX_MEMBERS, MAX_TITLE, MemberDevices};
use crate::group_admin::{State, Succession};
use crate::group_approval::GroupApproval;
use crate::identity::PublicKey;
use crate::util::hex_n;
use crate::{Error, Result};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// The most groups in one list, and states in one answer.
pub const MAX_GROUPS: usize = 500;
/// The most one group's state takes, as JSON.
pub const MAX_STATE_JSON: usize = 64 * 1024;
/// Keys are handed over for this many of a group's newest epochs.
pub const MAX_KEYS: usize = 1000;
/// The most ranges of epochs in a list entry, the newest ones.
pub const MAX_RANGES: usize = 200;
/// The most message ids listed for one group, the newest ones.
pub const MAX_IDS: usize = 4000;
/// The most groups in one `group_reads` note (§7.2.2).
pub const MAX_READS: usize = 200;
/// The most message ids in one list.
pub const MAX_IDS_ALL: usize = 16_000;

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// The `groups` field of a sync message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPart {
    pub v: u32,
    /// In `sync_offer`: the groups the dialer holds. Absent: it only says that it can take groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<Vec<GroupList>>,
    /// In `sync_reply` and `sync_wanted`: what the other device lacks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub states: Vec<GroupState>,
    /// In `sync_reply`: groups whose state or keys the answering device lacks, with what it holds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ask: Vec<GroupList>,
    /// In `sync_reply` and `sync_wanted`: read marks later than those the other device listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<GroupRead>,
    /// With a list: more groups are held than it names. Else: more is held back for the next round.
    #[serde(default, skip_serializing_if = "is_false")]
    pub more: bool,
    /// The other device isn't approved on this one: its groups wait for that (§7.2.3).
    #[serde(default, skip_serializing_if = "is_false")]
    pub wait: bool,
    /// Beside a list or the answer to one: the approvals that count on this device (§7.2.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approvals: Vec<GroupApproval>,
    /// What this device calls itself, for the list of devices on the other one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

impl GroupPart {
    /// Only "I can take groups".
    pub fn marker() -> Self {
        Self { v: 1, ..Self::default() }
    }
}

/// What a device holds of one group.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupList {
    pub group_uid_hex: String,
    /// The epoch of the state held; 0 when the group isn't known.
    pub epoch: u64,
    /// The account left this group here: nothing older than a newer epoch is wanted.
    #[serde(default, skip_serializing_if = "is_false")]
    pub left: bool,
    /// The epochs whose key is held, as `[first, last]`, the newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<(u64, u64)>,
    /// The newest messages held.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<String>,
    /// `hlc_ms` of each of `ids`, in the same order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hlcs: Vec<i64>,
    /// Messages not to send: refused before, or waiting for a key. Not held, so not to be asked for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skip: Vec<String>,
    /// `ids` is complete for messages later than this; 0: it is complete.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub from_ms: i64,
    /// The group was read up to here.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub read_ms: i64,
    /// In a `list`: [`key_proof`] for `epoch`, from the device that sends the list to the one it goes to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_proof: Option<String>,
}

/// What a device sends to show that it holds the key of a group's epoch, without the key (§7.2.1).
/// `from` and `to` are the signing keys of the two devices: it says nothing from or to another one.
pub fn key_proof(
    group_key: &[u8; 32],
    root: &PublicKey,
    group_uid: &[u8; 32],
    epoch: u64,
    from: &PublicKey,
    to: &PublicKey,
) -> [u8; 32] {
    let mut info = Vec::with_capacity(4 * 32 + 8);
    info.extend_from_slice(root);
    info.extend_from_slice(group_uid);
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(from);
    info.extend_from_slice(to);
    let mut out = [0u8; 32];
    let _ = Hkdf::<Sha256>::new(Some(b"veasna-group-key-proof-v1"), group_key).expand(&info, &mut out);
    out
}

/// Compares secrets in constant time.
pub fn same_secret(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

impl GroupList {
    /// Whether this entry proves that `from`, which sent it to `to`, holds `group_key` for its epoch.
    pub fn proves(&self, group_key: &[u8; 32], root: &PublicKey, from: &PublicKey, to: &PublicKey) -> bool {
        let (Ok(uid), Some(proof)) = (self.uid(), &self.key_proof) else { return false };
        hex_n(proof, "key_proof")
            .is_ok_and(|p| same_secret(&p, &key_proof(group_key, root, &uid, self.epoch, from, to)))
    }

    /// The group's id.
    pub fn uid(&self) -> Result<[u8; 32]> {
        hex_n(&self.group_uid_hex, "group_uid_hex")
    }

    /// Whether the key of `epoch` is held.
    pub fn has_key(&self, epoch: u64) -> bool {
        self.keys.iter().take(MAX_RANGES).any(|(a, b)| (*a..=*b).contains(&epoch))
    }

    /// Whether `keys` may leave out older epochs, and `epoch` is one of those it can't speak for.
    pub fn too_old(&self, epoch: u64) -> bool {
        self.keys.len() >= MAX_RANGES && self.keys.iter().map(|(a, _)| *a).min().is_some_and(|m| epoch < m)
    }

    /// The newest epochs whose key is held, at most [`MAX_KEYS`].
    pub fn newest_epochs(&self) -> Vec<u64> {
        let mut ranges: Vec<(u64, u64)> = self.keys.iter().take(MAX_RANGES).copied().collect();
        ranges.sort_by_key(|r| std::cmp::Reverse(r.1));
        ranges.iter().filter(|(a, b)| a <= b).flat_map(|(a, b)| (*a..=*b).rev()).take(MAX_KEYS).collect()
    }
}

/// Epochs, newest first, as ranges, at most [`MAX_RANGES`].
pub fn ranges(epochs: &[u64]) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for e in epochs {
        if let Some(r) = out.last_mut()
            && e.checked_add(1) == Some(r.0)
        {
            r.0 = *e;
            continue;
        }
        if out.len() >= MAX_RANGES {
            break;
        }
        out.push((*e, *e));
    }
    out
}

/// A group was read up to a time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRead {
    pub group_uid_hex: String,
    /// `hlc_ms` of the newest message read.
    pub read_ms: i64,
}

impl GroupRead {
    /// The group's id.
    pub fn uid(&self) -> Result<[u8; 32]> {
        hex_n(&self.group_uid_hex, "group_uid_hex")
    }
}

/// One group as the giving device holds it, or only keys the other device lacks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupState {
    pub group_uid_hex: String,
    /// The epoch of the state the giving device holds.
    pub epoch: u64,
    /// Absent when only keys are missing on the other device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<StateFields>,
    /// Who made this epoch, and the state before it, to settle two changes for it (§4.8.7.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<StateFields>,
    /// `[epoch, key hex]`, the newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<(u64, String)>,
    /// The members' devices and relays, as in `group_devices` (§4.8.6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<MemberDevices>,
    /// `[root hex, name]`: the names members last sent in groups.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<(String, String)>,
}

impl GroupState {
    /// The group's id.
    pub fn uid(&self) -> Result<[u8; 32]> {
        hex_n(&self.group_uid_hex, "group_uid_hex")
    }

    /// The keys for epochs from 1 to the state's own, at most [`MAX_KEYS`]. Malformed ones are
    /// left out.
    pub fn epoch_keys(&self) -> Vec<(u64, [u8; 32])> {
        self.keys
            .iter()
            .take(MAX_KEYS)
            .filter(|(e, _)| (1..=self.epoch).contains(e))
            .filter_map(|(e, k)| Some((*e, hex_n(k, "group key").ok()?)))
            .collect()
    }
}

/// Name, members and roles of a group in one epoch (§4.8.7), as in `group_event`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFields {
    pub title: String,
    pub members_hex: Vec<String>,
    /// The members from the earliest to join to the latest.
    #[serde(default)]
    pub order_hex: Vec<String>,
    #[serde(default)]
    pub admins_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_owner_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub succeeded_ms: Option<i64>,
}

impl From<&State> for StateFields {
    fn from(st: &State) -> Self {
        let hexes = |l: &[PublicKey]| l.iter().map(hex::encode).collect::<Vec<_>>();
        Self {
            title: st.title.clone(),
            members_hex: hexes(&st.members),
            order_hex: hexes(&st.order),
            admins_hex: hexes(&st.admins),
            owner_hex: st.owner.map(hex::encode),
            prev_owner_hex: st.succession.map(|s| hex::encode(s.prev_owner)),
            succeeded_ms: st.succession.map(|s| s.at_ms),
        }
    }
}

impl StateFields {
    /// The state, when every field is well formed and within the limits of a group.
    pub fn check(&self) -> Result<State> {
        if self.members_hex.len() > MAX_MEMBERS * 4 || self.title.chars().count() > MAX_TITLE {
            return Err(Error::TooLarge);
        }
        let keys = |list: &[String]| -> Result<Vec<PublicKey>> {
            list.iter().take(MAX_MEMBERS * 4).map(|h| hex_n(h, "group state")).collect()
        };
        let one = |h: &Option<String>| -> Result<Option<PublicKey>> {
            h.as_deref().map(|h| hex_n(h, "group state")).transpose()
        };
        let succession = one(&self.prev_owner_hex)?
            .zip(self.succeeded_ms)
            .map(|(prev_owner, at_ms)| Succession { prev_owner, at_ms });
        Ok(State {
            members: keys(&self.members_hex)?,
            order: keys(&self.order_hex)?,
            admins: keys(&self.admins_hex)?,
            owner: one(&self.owner_hex)?,
            title: self.title.clone(),
            succession,
        }
        .tidy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs_as_ranges_and_back() {
        let r = ranges(&[9, 8, 7, 4, 2, 1]);
        assert_eq!(r, vec![(7, 9), (4, 4), (1, 2)]);
        let l = GroupList { keys: r, ..GroupList::default() };
        assert_eq!(l.newest_epochs(), vec![9, 8, 7, 4, 2, 1]);
        assert!(l.has_key(8) && !l.has_key(5) && !l.too_old(3));
        // Every other epoch: only the newest ranges fit, and older epochs are left open.
        let odd: Vec<u64> = (0..300u64).rev().map(|i| i * 2 + 1).collect();
        let l = GroupList { keys: ranges(&odd), ..GroupList::default() };
        assert_eq!(l.keys.len(), MAX_RANGES);
        assert!(l.too_old(1) && !l.too_old(599));
        // A range without an end in sight stays bounded.
        let l = GroupList { keys: vec![(1, u64::MAX)], ..GroupList::default() };
        assert_eq!(l.newest_epochs().len(), MAX_KEYS);
    }

    #[test]
    fn a_state_survives_the_wire_and_bad_ones_are_refused() {
        let st = State {
            members: vec![[1; 32], [2; 32]],
            order: vec![[2; 32], [1; 32]],
            admins: vec![[2; 32]],
            owner: Some([2; 32]),
            title: "Trip".into(),
            succession: None,
        }
        .tidy();
        let f = StateFields::from(&st);
        let back: StateFields =
            serde_json::from_str(&serde_json::to_string(&f).expect("json")).expect("fields");
        assert_eq!(back.check().expect("state"), st);
        let long = StateFields { title: "x".repeat(MAX_TITLE + 1), ..f.clone() };
        assert_eq!(long.check().err(), Some(Error::TooLarge));
        let many = StateFields { members_hex: vec![hex::encode([3; 32]); 201], ..f.clone() };
        assert_eq!(many.check().err(), Some(Error::TooLarge));
        let odd = StateFields { admins_hex: vec!["zz".into()], ..f };
        assert!(odd.check().is_err());
    }
}
