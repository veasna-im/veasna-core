//! Removing one of our own devices (PROTOCOL §2.3, §4.7.1), and what a removed device does.
//!
//! The device that removes another signs the notice once and sends it once: to our other devices,
//! to the removed one and to each approved contact. Nobody passes a notice on, so it can't echo.

use crate::{Core, Error, Result};
use rusqlite::{Transaction, params};
use veasna_proto::envelope::{Envelope, Kind};
use veasna_proto::identity::{PublicKey, Revocation, mailbox_tag};

/// How often a device leaves the notices it holds in the own relay mailbox again, for a device
/// linked after the relay dropped them.
const REMIND_EVERY_MS: i64 = 14 * 86_400_000;
const META_REMINDED: &str = "own_removals_ms";
/// The newest notices are the ones a new contact or device hears about.
const MAX_NOTICES: usize = 32;

/// What removing a device did.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Removal {
    /// Groups that got a new key, which the removed device never sees.
    pub groups_changed: u32,
    /// Titles of groups whose key this account may not change: one of their admins has to.
    pub groups_open: Vec<String>,
}

impl Core {
    /// Removes another device of this account: nothing is sent to it or taken from it any more,
    /// our other devices and contacts are told, and groups we may change get a new key. Doing it
    /// again changes nothing.
    ///
    /// The removed device still holds the account's 24 words (§8), so this stops the app on it,
    /// not someone who takes the keys out of it (SECURITY.md).
    pub fn remove_own_device(&mut self, device: &PublicKey, now_ms: i64) -> Result<Removal> {
        let me = self.root();
        if *device == self.cert().device_sign_pub {
            return Err(Error::Invalid("this device can't remove itself: sign out instead"));
        }
        let known = self.revocations(&me)?;
        if known.iter().any(|r| r.revoked_device_sign_pub == *device) {
            return Ok(Removal::default());
        }
        let ours = self.known_device(device, now_ms)?.is_some_and(|c| c.user_root_pub == me);
        if !ours {
            return Err(Error::Invalid("not a device of this account"));
        }
        let seq = known.iter().map(|r| r.rev_seq).max().unwrap_or(0) + 1;
        let rev = Revocation::issue(&self.root, *device, seq, now_ms);
        // Asked for before the notice counts, so the removed device is told too.
        let mine = self.devices_of(&me, now_ms)?;
        let contacts = self.approved_roots()?;
        let hlc = self.next_hlc(now_ms)?;
        let tx = self.store.db.unchecked_transaction()?;
        store_notice(&tx, &rev)?;
        let env = Envelope::announce(Kind::Revocation, &rev.to_bytes(), &me, &mailbox_tag(&me), hlc)?;
        put_envelope(&tx, &env, &me)?;
        tx.execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
        for d in mine.iter().filter(|d| d.device_sign_pub != self.cert().device_sign_pub) {
            queue(&tx, &env, &d.device_sign_pub, &me, now_ms)?;
        }
        for root in &contacts {
            self.queue_notice(&tx, &rev, root, hlc, now_ms)?;
        }
        tx.commit()?;
        self.rekey_groups(now_ms)
    }

    /// True once another device of the account removed this one. It then sends and takes nothing.
    pub fn removed(&self) -> Result<bool> {
        let cert = self.cert();
        Ok(self.revocations(&cert.user_root_pub)?.iter().any(|r| r.revokes(cert)))
    }

    /// May this device connect to us? Not when its account is blocked or the account removed it.
    pub(crate) fn admits(&self, cert: &veasna_proto::identity::DeviceCert) -> Result<bool> {
        let root = &cert.user_root_pub;
        Ok(!self.is_blocked(root)? && !self.revocations(root)?.iter().any(|r| r.revokes(cert)))
    }

    /// Keeps a notice that checked out (§2.3). True when it is new.
    pub(crate) fn take_notice(&mut self, rev: &Revocation) -> Result<bool> {
        let tx = self.store.db.unchecked_transaction()?;
        let new = store_notice(&tx, rev)?;
        tx.commit()?;
        Ok(new)
    }

    /// The account's own notices, newest first.
    fn own_notices(&self) -> Result<Vec<Revocation>> {
        let mut all = self.revocations(&self.root())?;
        all.sort_by_key(|r| std::cmp::Reverse((r.revoked_at_ms, r.rev_seq)));
        all.truncate(MAX_NOTICES);
        Ok(all)
    }

    /// Queues what a contact who hears of this device for the first time needs: the removed ones.
    pub(crate) fn queue_own_notices(
        &self,
        tx: &Transaction<'_>,
        root: &PublicKey,
        hlc: i64,
        now_ms: i64,
    ) -> Result<()> {
        for rev in self.own_notices()? {
            self.queue_notice(tx, &rev, root, hlc, now_ms)?;
        }
        Ok(())
    }

    /// Leaves the notices in the own relay mailbox again, every 14 days: relays drop mail by age.
    pub(crate) fn remind_own_notices(&mut self, now_ms: i64) -> Result<bool> {
        let last = self
            .store
            .meta(META_REMINDED)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, i64::from_be_bytes);
        if now_ms - last < REMIND_EVERY_MS {
            return Ok(false);
        }
        let me = self.root();
        // A notice newer than the wait was just sent by the device that made it.
        let due: Vec<Revocation> =
            self.own_notices()?.into_iter().filter(|r| now_ms - r.revoked_at_ms >= REMIND_EVERY_MS).collect();
        if due.is_empty() {
            return Ok(false);
        }
        let hlc = self.next_hlc(now_ms)?;
        let tx = self.store.db.unchecked_transaction()?;
        for rev in &due {
            let env = Envelope::announce(Kind::Revocation, &rev.to_bytes(), &me, &mailbox_tag(&me), hlc)?;
            put_envelope(&tx, &env, &me)?;
            tx.execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
            params![META_REMINDED, &now_ms.to_be_bytes()[..]],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn queue_notice(
        &self,
        tx: &Transaction<'_>,
        rev: &Revocation,
        root: &PublicKey,
        hlc: i64,
        now_ms: i64,
    ) -> Result<()> {
        let me = self.root();
        let env = Envelope::announce(Kind::Revocation, &rev.to_bytes(), &me, &mailbox_tag(root), hlc)?;
        put_envelope(tx, &env, &me)?;
        for d in self.devices_of(root, now_ms)? {
            queue(tx, &env, &d.device_sign_pub, root, now_ms)?;
        }
        Ok(())
    }

    /// A new key for every group we may change; it is sealed to the devices that are left.
    fn rekey_groups(&mut self, now_ms: i64) -> Result<Removal> {
        let mut done = Removal::default();
        for g in self.groups()?.into_iter().filter(|g| !g.left) {
            let mut uid = [0u8; 32];
            hex::decode_to_slice(&g.uid_hex, &mut uid).map_err(|_| Error::Invalid("group id"))?;
            match self.update_group(&uid, None, None, now_ms) {
                Ok(_) => done.groups_changed += 1,
                Err(Error::Invalid(_)) => done.groups_open.push(g.title),
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
}

/// Stores a notice and drops what waited for that device. True when it is new.
fn store_notice(tx: &Transaction<'_>, rev: &Revocation) -> Result<bool> {
    let n = tx.execute(
        "INSERT OR IGNORE INTO revocations (root, device_sign, raw) VALUES (?1, ?2, ?3)",
        params![&rev.user_root_pub[..], &rev.revoked_device_sign_pub[..], &rev.to_bytes()[..]],
    )?;
    // Only mail for a device of the account that signed: its notice says nothing about anyone else's.
    tx.execute(
        "DELETE FROM outbox WHERE device_sign = ?1 AND root = ?2",
        params![&rev.revoked_device_sign_pub[..], &rev.user_root_pub[..]],
    )?;
    Ok(n > 0)
}

fn put_envelope(tx: &Transaction<'_>, env: &Envelope, me: &PublicKey) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
        params![env.id, &me[..], env.hlc_ms, env.to_json()],
    )?;
    Ok(())
}

fn queue(
    tx: &Transaction<'_>,
    env: &Envelope,
    device: &PublicKey,
    root: &PublicKey,
    now_ms: i64,
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
        params![env.id, &device[..], &root[..], now_ms + crate::OUTBOX_TTL_MS],
    )?;
    Ok(())
}
