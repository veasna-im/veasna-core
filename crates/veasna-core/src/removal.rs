//! Removing one of our own devices (PROTOCOL §2.3, §4.7.1), and what a removed device does.
//!
//! The device that removes another signs the notice once and sends it: to our other devices, to
//! the removed one and to each approved contact. A device linked later hears of it too: each
//! device tells every other own device the notices it holds, and every device of a contact or
//! group member the account's own ones. Each device is told of each notice once
//! (`revocation_told`), and notices of others go to nobody but the own devices, so nothing echoes.

use crate::groups::Row;
use crate::{Core, Error, Event, Result, key32};
use rusqlite::{Transaction, params};
use veasna_proto::body::Body;
use veasna_proto::envelope::{DEFAULT_TTL_MS, Envelope, Kind};
use veasna_proto::identity::{PublicKey, Revocation, mailbox_tag};

/// How often a device leaves the notices it holds in the own relay mailbox again, for a device
/// linked after the relay dropped them.
const REMIND_EVERY_MS: i64 = 14 * 86_400_000;
const META_REMINDED: &str = "own_removals_ms";
/// The newest notices are the ones a new contact or device hears about.
pub(crate) const MAX_NOTICES: usize = 32;
/// Notices in one note to our own devices: about 32 KiB, inside the 64 KiB envelope.
const MAX_IN_NOTE: usize = 100;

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
        let listed = self.is_group_device(device)?;
        let tx = self.store.db.unchecked_transaction()?;
        store_notice(&tx, &rev)?;
        self.refuse_offers(device, listed)?;
        let env = Envelope::announce(Kind::Revocation, &rev.to_bytes(), &me, &mailbox_tag(&me), hlc)?;
        put_envelope(&tx, &env, &me)?;
        tx.execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
        for d in mine.iter().filter(|d| d.device_sign_pub != self.cert().device_sign_pub) {
            queue(&tx, &env, &d.device_sign_pub, &me, now_ms)?;
            note_told(&tx, &d.device_sign_pub, &rev, &env.id)?;
        }
        for root in &contacts {
            for d in self.devices_of(root, now_ms)? {
                self.queue_notice(&tx, &rev, root, &d.device_sign_pub, now_ms)?;
            }
        }
        // Polls closed with it are closed once more from here (§4.9). Noted in the same step, so a
        // restart in between doesn't lose them. The removal matters more than they do.
        if let Err(e) = self.note_closes_again() {
            tracing::warn!("noting polls to close again after a removal: {e}");
        }
        tx.commit()?;
        let done = self.rekey_groups(now_ms)?;
        if let Err(e) = self.send_closes_again(now_ms) {
            tracing::debug!("closing polls again after a removal: {e}");
        }
        // A device that gets the history later doesn't take these from the removed one (§7.2).
        // Once per removal: doing it again returns above.
        for root in &contacts {
            if let Err(e) = self.tell_about_me(root, now_ms) {
                tracing::debug!("mailboxes and profile after a removal: {e}");
            }
        }
        Ok(done)
    }

    /// Keeps the removals that came with the grant that made this device one of the account (§8).
    pub(crate) fn keep_granted_removals(&self, list: &[Revocation]) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        for rev in list {
            store_notice(&tx, rev)?;
        }
        tx.commit()?;
        Ok(())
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

    /// The newest notices of an account, at most `max`, newest first.
    pub(crate) fn newest_notices(&self, root: &PublicKey, max: usize) -> Result<Vec<Revocation>> {
        let mut all = self.revocations(root)?;
        all.sort_by_key(|r| std::cmp::Reverse((r.revoked_at_ms, r.rev_seq)));
        all.truncate(max);
        Ok(all)
    }

    /// The account's own notices, newest first.
    pub(crate) fn own_notices(&self) -> Result<Vec<Revocation>> {
        self.newest_notices(&self.root(), MAX_NOTICES)
    }

    /// Tells every device that hasn't heard from us yet: our own ones all notices we hold,
    /// contacts' and group members' devices the account's own ones. Each is told once, again
    /// only when it never got it (§4.7.1). Returns true when something was queued.
    pub(crate) fn tell_removals(&mut self, now_ms: i64) -> Result<bool> {
        if self.removed()? {
            return Ok(false);
        }
        let own = self.tell_own_devices(now_ms)?;
        let notices = self.own_notices()?;
        if notices.is_empty() {
            return Ok(own);
        }
        let contacts = self.tell_contacts(&notices, now_ms)?;
        let groups = self.tell_group_members(&notices, now_ms)?;
        Ok(own || contacts || groups)
    }

    /// Everything we hold, sealed: whose devices were removed is nobody else's business.
    fn tell_own_devices(&mut self, now_ms: i64) -> Result<bool> {
        let me = self.cert().device_sign_pub;
        let others: Vec<PublicKey> = self
            .devices_of(&self.root(), now_ms)?
            .iter()
            .map(|c| c.device_sign_pub)
            .filter(|d| *d != me)
            .collect();
        let mut untold: Vec<Revocation> = Vec::new();
        for d in &others {
            for rev in self.untold(d)? {
                if !untold.contains(&rev) {
                    untold.push(rev);
                }
            }
        }
        for part in untold.chunks(MAX_IN_NOTE) {
            let list = part.iter().map(|r| hex::encode(r.to_bytes())).collect();
            let env = self.send_own(&Body::note(|b| b.revocations_hex = Some(list)), now_ms)?;
            let tx = self.store.db.unchecked_transaction()?;
            for d in &others {
                for rev in part {
                    note_told(&tx, d, rev, &env.id)?;
                }
            }
            tx.commit()?;
        }
        Ok(!untold.is_empty())
    }

    /// The newest notices of each account that `device` hasn't heard from us.
    fn untold(&self, device: &PublicKey) -> Result<Vec<Revocation>> {
        // Bytes 88..96 of a notice are its date, big-endian (§2.3).
        let mut st = self.store.db.prepare(
            "SELECT raw FROM (SELECT raw, root, device_sign, row_number() OVER
                 (PARTITION BY root ORDER BY substr(raw, 89, 8) DESC, device_sign) AS n FROM revocations) r
             WHERE n <= ?2 AND NOT EXISTS (SELECT 1 FROM revocation_told t
                 WHERE t.device = ?1 AND t.root = r.root AND t.revoked = r.device_sign)",
        )?;
        let rows = st.query_map(params![&device[..], MAX_NOTICES as i64], |r| r.get::<_, Vec<u8>>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|raw| Revocation::verify(&raw).ok()).collect())
    }

    fn was_told(&self, device: &PublicKey, rev: &Revocation) -> Result<bool> {
        Ok(self.store.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM revocation_told WHERE device = ?1 AND root = ?2 AND revoked = ?3)",
            params![&device[..], &rev.user_root_pub[..], &rev.revoked_device_sign_pub[..]],
            |r| r.get(0),
        )?)
    }

    fn tell_contacts(&mut self, notices: &[Revocation], now_ms: i64) -> Result<bool> {
        let mut sent = false;
        for rev in notices {
            let untold: Vec<(Vec<u8>, Vec<u8>)> = {
                let mut st = self.store.db.prepare(
                    "SELECT d.device_sign, d.root FROM devices d JOIN contacts c ON c.root = d.root
                     WHERE c.state = ?3 AND NOT EXISTS (SELECT 1 FROM revocation_told t
                         WHERE t.device = d.device_sign AND t.root = ?1 AND t.revoked = ?2)",
                )?;
                let approved = crate::ContactState::Approved.as_str();
                let args = params![&rev.user_root_pub[..], &rev.revoked_device_sign_pub[..], approved];
                st.query_map(args, |r| Ok((r.get(0)?, r.get(1)?)))?.filter_map(|r| r.ok()).collect()
            };
            let tx = self.store.db.unchecked_transaction()?;
            for (device, root) in untold {
                let (device, root) = (key32(&device)?, key32(&root)?);
                // Not to a device that was removed itself or whose certificate ended.
                if self.known_device(&device, now_ms)?.is_some() {
                    self.queue_notice(&tx, rev, &root, &device, now_ms)?;
                    sent = true;
                }
            }
            tx.commit()?;
        }
        Ok(sent)
    }

    /// Group members who aren't contacts take no announcements, so they get a `group_devices`
    /// note with only our entry (§4.8.6).
    fn tell_group_members(&mut self, notices: &[Revocation], now_ms: i64) -> Result<bool> {
        let me = self.root();
        let contacts = self.approved_roots()?;
        let groups: Vec<Vec<u8>> = {
            let mut st = self.store.db.prepare("SELECT uid FROM groups")?;
            st.query_map([], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        let mut sent = false;
        for uid in groups {
            let uid = key32(&uid)?;
            let Some(row) = self.group_row(&uid)?.filter(Row::acts) else { continue };
            for m in row.members.iter().filter(|m| **m != me && !contacts.contains(m)) {
                let mut devices = Vec::new();
                for d in self.devices_of(m, now_ms)? {
                    for rev in notices {
                        if !self.was_told(&d.device_sign_pub, rev)? {
                            devices.push(d);
                            break;
                        }
                    }
                }
                if devices.is_empty() || self.is_blocked(m)? {
                    continue;
                }
                let mut note = self.member_devices(&uid, &[me], now_ms)?;
                for entry in &mut note.members {
                    entry.revocations_hex = notices.iter().map(|r| hex::encode(r.to_bytes())).collect();
                }
                let json = Body { group_devices: Some(note), ..Body::default() }.to_json();
                let keys: Vec<PublicKey> = devices.iter().map(|d| d.device_sign_pub).collect();
                let env_id = self.hand_out_to(&uid, m, &json, DEFAULT_TTL_MS, devices, now_ms)?;
                let tx = self.store.db.unchecked_transaction()?;
                for d in &keys {
                    for rev in notices {
                        note_told(&tx, d, rev, &env_id)?;
                    }
                }
                tx.commit()?;
                sent = true;
            }
        }
        Ok(sent)
    }

    /// Notices another own device holds. Each is checked by its own signature: who passed it on
    /// proves nothing. They may be about someone whose contact entry comes right after.
    pub(crate) fn take_own_removals(&mut self, list: &[String], from: &PublicKey) -> Result<Event> {
        let mut event = Event::Ignored;
        for rev in list.iter().take(MAX_IN_NOTE).filter_map(|h| parse_notice(h)) {
            let tx = self.store.db.unchecked_transaction()?;
            let new = store_notice(&tx, &rev)?;
            note_told(&tx, from, &rev, "")?; // It has this one: nothing goes back.
            tx.commit()?;
            if !new || event == Event::DeviceRemoved {
                continue;
            }
            event = if rev.revokes(self.cert()) {
                Event::DeviceRemoved
            } else {
                Event::DevicesChanged { root_hex: hex::encode(rev.user_root_pub) }
            };
        }
        Ok(event)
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

    /// Queues an own notice for one device of a contact. Always the same envelope for the same
    /// notice and mailbox, so a contact who hears it from several of our devices stores one.
    fn queue_notice(
        &self,
        tx: &Transaction<'_>,
        rev: &Revocation,
        root: &PublicKey,
        device: &PublicKey,
        now_ms: i64,
    ) -> Result<()> {
        let at = rev.revoked_at_ms.max(1);
        let env =
            Envelope::announce(Kind::Revocation, &rev.to_bytes(), &self.root(), &mailbox_tag(root), at)?;
        put_envelope(tx, &env, &self.root())?;
        queue(tx, &env, device, root, now_ms)?;
        note_told(tx, device, rev, &env.id)
    }

    /// A new key for every group we may change; it is sealed to the devices that are left. A group that
    /// isn't proved (§7.2.4) gets it once it is. A proved one gets it now, whatever waits for an answer.
    fn rekey_groups(&mut self, now_ms: i64) -> Result<Removal> {
        let mut done = Removal::default();
        for g in self.groups()?.into_iter().filter(|g| !g.left) {
            let mut uid = [0u8; 32];
            hex::decode_to_slice(&g.uid_hex, &mut uid).map_err(|_| Error::Invalid("group id"))?;
            let Some(row) = self.group_row(&uid)? else { continue };
            if !row.acts() {
                self.store.db.execute("UPDATE groups SET rekey = 1 WHERE uid = ?1", params![&uid[..]])?;
                continue;
            }
            self.keep_later_offers(&uid, &row)?;
            match self.rotate_held(&uid, row, None, None, None, now_ms) {
                Ok(_) => done.groups_changed += 1,
                Err(Error::Invalid(_)) => done.groups_open.push(g.title),
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }
}

/// A notice in hex, when its signature is good.
pub(crate) fn parse_notice(h: &str) -> Option<Revocation> {
    Revocation::verify(&hex::decode(h).ok()?).ok()
}

/// Remembers that `device` was told, in that envelope.
fn note_told(tx: &Transaction<'_>, device: &PublicKey, rev: &Revocation, env_id: &str) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO revocation_told (device, root, revoked, env_id) VALUES (?1, ?2, ?3, ?4)",
        params![&device[..], &rev.user_root_pub[..], &rev.revoked_device_sign_pub[..], env_id],
    )?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use veasna_proto::identity::{DAY_MS, DeviceCert, RootKey};

    const T0: i64 = 1_767_225_600_000;

    fn store() -> Store {
        Store::open(":memory:", &[7; 32]).expect("store")
    }

    /// Two own devices that know each other, and a contact's notice only the first one holds,
    /// as an app before `revocation_told` left it.
    fn before_the_update() -> (Core, Core, Revocation) {
        let mut phone = Core::create(store(), "Alice", T0).expect("phone");
        let laptop = Core::restore(store(), &phone.phrase(), "Alice", T0 + 1).expect("laptop");
        let certs: (DeviceCert, DeviceCert) = (phone.cert().clone(), laptop.cert().clone());
        phone.store_cert(&certs.1).expect("cert");
        laptop.store_cert(&certs.0).expect("cert");
        let rev = Revocation::issue(&RootKey::from_seed(&[9; 32]), [5; 32], 1, T0);
        assert!(phone.take_notice(&rev).expect("take"));
        (phone, laptop, rev)
    }

    fn notes(from: &Core, to: &Core, now: i64) -> Vec<Envelope> {
        let due = from.due(now).expect("due").into_iter();
        due.filter(|o| o.device_sign_pub == to.cert().device_sign_pub).flat_map(|o| o.envelopes).collect()
    }

    #[test]
    fn a_device_linked_before_the_update_catches_up_once() {
        let (mut phone, mut laptop, rev) = before_the_update();
        assert!(phone.tell_removals(T0 + 10).expect("tell"));
        let mail = notes(&phone, &laptop, T0 + 11);
        assert_eq!(mail.len(), 1);
        let ev = laptop.receive(&mail[0], T0 + 12).expect("receive");
        assert_eq!(ev, Event::DevicesChanged { root_hex: hex::encode(rev.user_root_pub) });
        assert_eq!(laptop.revocations(&rev.user_root_pub).expect("revs"), vec![rev]);
        // It has nothing to say back, and the phone nothing more.
        assert!(!laptop.tell_removals(T0 + 13).expect("tell"));
        assert!(!phone.tell_removals(T0 + 14).expect("tell"));
    }

    #[test]
    fn a_device_that_never_got_it_is_told_again() {
        let (mut phone, laptop, _) = before_the_update();
        assert!(phone.tell_removals(T0 + 10).expect("tell"));
        let late = T0 + 10 + crate::OUTBOX_TTL_MS + DAY_MS;
        phone.expire_outbox(T0 + DAY_MS).expect("expire");
        assert!(!phone.tell_removals(T0 + DAY_MS).expect("tell"), "still waiting");
        phone.expire_outbox(late).expect("expire");
        assert!(phone.tell_removals(late).expect("tell"));
        // Delivered: never again.
        let ids: Vec<String> = notes(&phone, &laptop, late + 1).into_iter().map(|e| e.id).collect();
        phone.delivered(&laptop.cert().device_sign_pub, &ids).expect("delivered");
        phone.expire_outbox(late + 100 * DAY_MS).expect("expire");
        assert!(!phone.tell_removals(late + 100 * DAY_MS).expect("tell"));
    }

    #[test]
    fn a_notice_from_an_own_device_must_prove_itself() {
        let (mut phone, laptop, rev) = before_the_update();
        let from = laptop.cert().device_sign_pub;
        let mut forged = Revocation::issue(&RootKey::from_seed(&[9; 32]), [6; 32], 2, T0).to_bytes();
        forged[60] ^= 1;
        let list = vec![hex::encode(forged), "zz".into(), hex::encode(rev.to_bytes())];
        assert_eq!(phone.take_own_removals(&list, &from).expect("take"), Event::Ignored);
        assert_eq!(phone.revocations(&rev.user_root_pub).expect("revs").len(), 1);
    }
}
