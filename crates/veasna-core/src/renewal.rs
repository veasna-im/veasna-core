//! Renewing this device's certificate before it ends, and who hears of it (PROTOCOL §2.2.1).
//!
//! Every device holds the root key, so each one signs its own next certificate, and only its own:
//! no two devices ever write certificates for the same one. What goes out goes by the calendar,
//! never as an answer to something that came in, so it can't echo.

use crate::{Core, Error, Result};
use rusqlite::{OptionalExtension, params};
use std::collections::BTreeMap;
use veasna_proto::body::Body;
use veasna_proto::envelope::DEFAULT_TTL_MS;
use veasna_proto::identity::{CERT_LIFE_MS, DAY_MS, DeviceCert, PublicKey};

/// A device renews from this long before its certificate ends. Longer than mail waits anywhere
/// (30 days), so nothing sealed with the old one arrives after it ended.
const RENEW_BEFORE_MS: i64 = 90 * DAY_MS;
/// A renewed certificate is announced again after this long, for people who were away.
const TELL_AGAIN_MS: i64 = 30 * DAY_MS;
/// An announcement that repeats waits this long for a device that can't be reached, so a contact
/// who is gone for good isn't dialled all month.
const REPEAT_TTL_MS: i64 = 3 * DAY_MS;
const META_TOLD_GROUPS: &str = "cert_told_groups";

/// The last certificate of this device that someone was told about, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Told {
    seq: u64,
    ms: i64,
}

/// Who was told, by the hex of a root key or a group id.
pub(crate) type ToldMap = BTreeMap<String, Told>;

impl Core {
    /// Signs this device's next certificate when the current one ends within 90 days, or ended
    /// already: the same keys, the next `seq`, a year from now. A removed device never renews.
    /// Returns true when it did. [`crate::net::Node`] calls this at its start and every round.
    pub fn renew_cert(&mut self, now_ms: i64) -> Result<bool> {
        let old = &self.cert;
        let due = old.expires_at_ms != 0 && now_ms >= old.expires_at_ms.saturating_sub(RENEW_BEFORE_MS);
        if !due || self.removed()? {
            return Ok(false);
        }
        // Others may know a newer one than this database, if it came back from a backup.
        let held = self.held_cert(&old.device_sign_pub)?.map_or(0, |c| c.seq);
        let new = DeviceCert::issue(
            &self.root,
            old.device_sign_pub,
            old.device_enc_pub,
            old.seq.max(held).saturating_add(1),
            now_ms,
            now_ms.saturating_add(CERT_LIFE_MS),
        );
        let tx = self.store.db.unchecked_transaction()?;
        self.store.set_meta("cert", &new.to_bytes())?;
        self.store_cert(&new)?;
        // The own relay mailbox gets it on the next round, not up to 6 hours later.
        self.store.set_meta(crate::own::META_ANNOUNCED, &0i64.to_be_bytes())?;
        tx.commit()?;
        self.cert = new;
        Ok(true)
    }

    /// Keeps the certificate a device just showed on a connection, if we know the device and it is
    /// newer than the one we have. A device we don't know is still learned as §4.7 says.
    pub(crate) fn refresh_cert(&self, shown: &DeviceCert) -> Result<bool> {
        match self.held_cert(&shown.device_sign_pub)? {
            Some(held) if held.user_root_pub == shown.user_root_pub => self.store_cert(shown),
            _ => Ok(false),
        }
    }

    /// The devices of an account to tell about our certificate, without this one: the valid ones,
    /// or, when they have all expired, those. Only the certificate goes to an expired device, never
    /// a message: two people who were both away for long find each other again this way.
    pub(crate) fn devices_to_tell(&self, root: &PublicKey, now_ms: i64) -> Result<Vec<DeviceCert>> {
        let me = self.cert.device_sign_pub;
        let others = |at: i64| -> Result<Vec<DeviceCert>> {
            Ok(self.devices_of(root, at)?.into_iter().filter(|c| c.device_sign_pub != me).collect())
        };
        let valid = others(now_ms)?;
        // At time 0 nothing has expired; removed devices stay out.
        if valid.is_empty() { others(0) } else { Ok(valid) }
    }

    /// How long an announcement for `who` may wait in the outbox, or `None` when they don't need
    /// one now. They need one when they never heard of this certificate, and once a month after
    /// that if it is a renewed one.
    pub(crate) fn tell_ttl(&self, told: &ToldMap, who: &str, now_ms: i64) -> Option<i64> {
        match told.get(who) {
            Some(t) if t.seq == self.cert.seq => {
                (t.seq > 1 && now_ms - t.ms >= TELL_AGAIN_MS).then_some(REPEAT_TTL_MS)
            }
            _ => Some(crate::OUTBOX_TTL_MS),
        }
    }

    /// Notes that `who` is told about the certificate we have now.
    pub(crate) fn note_told(&self, told: &mut ToldMap, who: String, now_ms: i64) {
        told.insert(who, Told { seq: self.cert.seq, ms: now_ms });
    }

    pub(crate) fn told_map(&self, key: &str) -> Result<ToldMap> {
        let Some(raw) = self.store.meta(key)? else { return Ok(ToldMap::new()) };
        if let Ok(map) = serde_json::from_slice(&raw) {
            return Ok(map);
        }
        // Up to 2026-12-27 this was a plain list, and no certificate had been renewed.
        let roots: Vec<String> = serde_json::from_slice(&raw).unwrap_or_default();
        Ok(roots.into_iter().map(|r| (r, Told { seq: 1, ms: 0 })).collect())
    }

    pub(crate) fn save_told(&self, key: &str, told: &ToldMap) -> Result<()> {
        let json = serde_json::to_vec(told).map_err(|_| Error::Invalid("who was told"))?;
        self.store.set_meta(key, &json)
    }

    /// Tells group members who aren't contacts about a renewed certificate, in a `group_devices`
    /// note with only our own entry (§4.8.6): announcements are for contacts. Returns how many
    /// members were told.
    pub(crate) fn tell_groups_cert(&mut self, now_ms: i64) -> Result<usize> {
        if self.cert.seq <= 1 {
            return Ok(0);
        }
        let me = self.root();
        let mut told = self.told_map(META_TOLD_GROUPS)?;
        let contacts = self.approved_roots()?;
        let mut sent = 0;
        let groups: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare("SELECT uid FROM groups")?;
            st.query_map([], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        for uid in groups {
            let who = hex::encode(&uid);
            if self.tell_ttl(&told, &who, now_ms).is_none() {
                continue;
            }
            let uid = crate::key32(&uid)?;
            let Some(row) = self.group_row(&uid)?.filter(|g| !g.left) else { continue };
            let note = self.member_devices(&uid, &[me], now_ms)?;
            let json = Body { group_devices: Some(note), ..Body::default() }.to_json();
            for m in row.members.iter().filter(|m| **m != me && !contacts.contains(m)) {
                let devices = self.devices_to_tell(m, now_ms)?;
                if devices.is_empty() || self.is_blocked(m)? {
                    continue;
                }
                self.hand_out_to(&uid, m, &json, DEFAULT_TTL_MS, devices, now_ms)?;
                sent += 1;
            }
            self.note_told(&mut told, who, now_ms);
            self.save_told(META_TOLD_GROUPS, &told)?;
        }
        Ok(sent)
    }

    /// The certificate we hold for a device, valid or not.
    pub(crate) fn held_cert(&self, device: &PublicKey) -> Result<Option<DeviceCert>> {
        let raw: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT cert FROM devices WHERE device_sign = ?1", params![&device[..]], |r| r.get(0))
            .optional()?;
        Ok(raw.and_then(|raw| DeviceCert::parse(&raw).ok()))
    }
}
