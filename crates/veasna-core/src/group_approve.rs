//! Which of the account's devices may have groups from this one (PROTOCOL §7.2.3).
//!
//! Every device keeps its own list, and is on it itself. Another one is on it when a device on the
//! list approved it. So the list is worked out from the approvals each time: a removed device drops
//! out together with everything it approved.
//!
//! Only an approval given here makes a note, once. Taking one never sends anything.

use crate::{Core, Error, Event, Result, key32};
use rusqlite::params;
use std::collections::HashSet;
use veasna_proto::body::Body;
use veasna_proto::group_approval::{GroupApproval, MAX_IN_NOTE, MAX_IN_SYNC};
use veasna_proto::identity::{DeviceCert, PublicKey};

/// When this device was set up from the 24 words or by a link; 0 for any other device. No value: it
/// has no list yet.
pub(crate) const META_SINCE: &str = "group_list_since";
/// The device that linked this one.
const META_LINKER: &str = "group_linked_by";
/// Approvals dated further ahead than this don't count (§12).
const MAX_AHEAD_MS: i64 = 10 * 60_000;

/// An approval that checked out: the device, who approved it, and the approval as it was signed.
type Checked<'a> = (PublicKey, PublicKey, &'a GroupApproval);

impl Core {
    /// Approves other devices of this account for groups: this one hands them over in the sync, and
    /// the account's other devices hear of it once. Returns false when all of them were approved
    /// already. [`crate::net::Node::approve_for_groups`] also starts the sync.
    pub fn approve_for_groups(&mut self, devices: &[PublicKey], now_ms: i64) -> Result<bool> {
        if self.removed()? {
            return Err(Error::NotAllowed);
        }
        let mut on = self.group_devices()?;
        let mut new = Vec::new();
        for d in devices {
            if on.contains(d) {
                continue;
            }
            // Also one whose certificate has ended: it renews it when it comes back (§2.2.1).
            let ours = self.held_cert(d)?.is_some_and(|c| c.user_root_pub == self.root());
            if !ours || self.former_devices()?.contains(d) {
                return Err(Error::Invalid("not a device of this account"));
            }
            new.push(GroupApproval::sign(&self.dev, &self.root(), d, now_ms, false));
            on.insert(*d);
        }
        if new.is_empty() {
            return Ok(false);
        }
        let others = self.own_others(now_ms)?;
        self.give_approvals(&new, &others, None, now_ms)?;
        // What they said about groups before counts from now on (§7.2.4).
        self.settle_offers(now_ms)?;
        Ok(true)
    }

    /// The device a link was approved for (§8): kept as one of ours, put on the list, and told to
    /// the others, in one step.
    pub(crate) fn approve_link(&mut self, cert: &DeviceCert, now_ms: i64) -> Result<()> {
        let device = cert.device_sign_pub;
        let approval = GroupApproval::sign(&self.dev, &self.root(), &device, now_ms, false);
        let mut others = self.own_others(now_ms)?;
        others.retain(|c| c.device_sign_pub != device);
        self.give_approvals(&[approval], &others, Some(cert), now_ms)
    }

    fn give_approvals(
        &self,
        list: &[GroupApproval],
        others: &[DeviceCert],
        linked: Option<&DeviceCert>,
        now_ms: i64,
    ) -> Result<()> {
        let mut notes = Vec::new();
        if !others.is_empty() {
            for part in list.chunks(MAX_IN_NOTE) {
                let body = Body::note(|b| b.group_approvals = Some(part.to_vec()));
                notes.push(self.seal_own(&body, others, false, now_ms)?);
            }
        }
        let tx = self.store.db.unchecked_transaction()?;
        if let Some(cert) = linked {
            self.store_cert(cert)?;
        }
        for a in list {
            let (device, by) = a.check(&self.root())?;
            self.keep_approval(&(device, by, a))?;
            self.approved_here(&device)?;
        }
        // With all of them on the list.
        for a in list {
            self.told_before(&a.check(&self.root())?.0, now_ms)?;
        }
        self.end_no(&self.group_devices()?)?;
        for env in &notes {
            self.queue_own(env, others, now_ms)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Starts the list of a device that was just set up: with the device that linked it, or with
    /// nobody.
    pub(crate) fn start_group_list(&self, linker: Option<PublicKey>) -> Result<()> {
        let me = self.cert().device_sign_pub;
        let at_ms = self.cert().issued_at_ms.max(1);
        let tx = self.store.db.unchecked_transaction()?;
        self.set_store_meta_i64(META_SINCE, at_ms)?;
        if let Some(by) = linker.filter(|d| *d != me) {
            self.store.set_meta(META_LINKER, &by)?;
            let a = GroupApproval::sign(&self.dev, &self.root(), &by, at_ms, true);
            self.keep_approval(&(by, me, &a))?;
            self.note_group_wait(&by, false, at_ms)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Starts the list of a device that has none yet. Removed devices stay out.
    pub(crate) fn first_group_list(&self) -> Result<()> {
        if self.store.meta(META_SINCE)?.is_some() {
            return Ok(());
        }
        let at_ms = self.cert().issued_at_ms.max(1);
        let me = self.cert().device_sign_pub;
        let tx = self.store.db.unchecked_transaction()?;
        // At time 0 nothing has expired.
        for c in self.devices_of(&self.root(), 0)?.iter().filter(|c| c.device_sign_pub != me) {
            let a = GroupApproval::sign(&self.dev, &self.root(), &c.device_sign_pub, at_ms, true);
            self.keep_approval(&(c.device_sign_pub, me, &a))?;
        }
        self.set_store_meta_i64(META_SINCE, 0)?;
        tx.commit()?;
        Ok(())
    }

    /// The devices of the account that were removed.
    pub(crate) fn former_devices(&self) -> Result<HashSet<PublicKey>> {
        Ok(self.revocations(&self.root())?.iter().map(|r| r.revoked_device_sign_pub).collect())
    }

    /// The approvals held here, the newest first, without those that a removed device gave or got.
    fn held_approvals(&self) -> Result<Vec<GroupApproval>> {
        let gone = self.former_devices()?;
        let mut st = self.store.db.prepare(
            "SELECT device, by_device, at_ms, start, sig FROM group_ok WHERE sig IS NOT NULL
             ORDER BY at_ms DESC, device, by_device",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for r in rows {
            let (device, by, at_ms, start, sig) = r?;
            if gone.contains(&key32(&device)?) || gone.contains(&key32(&by)?) {
                continue;
            }
            out.push(GroupApproval {
                device_hex: hex::encode(device),
                by_hex: hex::encode(by),
                at_ms,
                start,
                sig_hex: hex::encode(sig),
            });
        }
        Ok(out)
    }

    /// The list: this device, and every device approved by one that is on it.
    pub(crate) fn group_devices(&self) -> Result<HashSet<PublicKey>> {
        let mut links = Vec::new();
        for a in self.held_approvals()? {
            links.push((a.device_hex, a.by_hex));
        }
        let me = self.cert().device_sign_pub;
        let mut on = HashSet::from([hex::encode(me)]);
        loop {
            let before = on.len();
            for (device, by) in &links {
                if on.contains(by) {
                    on.insert(device.clone());
                }
            }
            if on.len() == before {
                break;
            }
        }
        on.iter().map(|h| key32(&hex::decode(h).map_err(|_| Error::Invalid("approval"))?)).collect()
    }

    /// Whether a device may have groups from this one.
    pub(crate) fn is_group_device(&self, device: &PublicKey) -> Result<bool> {
        Ok(self.group_devices()?.contains(device))
    }

    /// Whether this device takes groups, and read marks of groups, from another own device: from one on
    /// its list. One set up from the 24 words loads its groups from the account's other devices until
    /// it has a list of its own.
    pub(crate) fn takes_groups_from(&self, device: &PublicKey) -> Result<bool> {
        let on = self.group_devices()?;
        if on.contains(device) {
            return Ok(true);
        }
        Ok(on.len() == 1 && self.is_from_words()?)
    }

    /// Whether this device was set up from the 24 words, and no other one is known to have linked it.
    pub(crate) fn is_from_words(&self) -> Result<bool> {
        Ok(self.store_meta_i64(META_SINCE)? != 0 && self.store.meta(META_LINKER)?.is_none())
    }

    /// The approvals that count here, for a device that has this one on its list too.
    pub(crate) fn approvals_to_pass(&self) -> Result<Vec<GroupApproval>> {
        let on: HashSet<String> = self.group_devices()?.iter().map(hex::encode).collect();
        let mut out = self.held_approvals()?;
        out.retain(|a| on.contains(&a.by_hex));
        out.truncate(MAX_IN_SYNC);
        Ok(out)
    }

    /// A note with approvals from another own device: only its own ones.
    pub(crate) fn take_approval_note(
        &self,
        list: &[GroupApproval],
        from: &PublicKey,
        now_ms: i64,
    ) -> Result<Event> {
        let from = hex::encode(from);
        let own = list.iter().take(MAX_IN_NOTE).filter(|a| a.by_hex.eq_ignore_ascii_case(&from) && !a.start);
        self.take_approvals(own, now_ms)?;
        Ok(Event::Ignored)
    }

    /// The approvals in a sync with a device on our list. The entries its list began with count only on
    /// a device it linked.
    pub(crate) fn take_passed_approvals(
        &self,
        list: &[GroupApproval],
        from: &PublicKey,
        now_ms: i64,
    ) -> Result<()> {
        let linker = self.store.meta(META_LINKER)?.is_some_and(|k| k[..] == from[..]);
        self.take_approvals(list.iter().take(MAX_IN_SYNC).filter(|a| linker || !a.start), now_ms)?;
        // It always names this device, so a list from it is never empty.
        if linker && !list.is_empty() {
            self.ask_from_now()?;
        }
        Ok(())
    }

    /// Keeps the approvals given by devices on the list, and what is said about this device itself.
    /// One can put the giver of another one on the list, whatever their order.
    fn take_approvals<'a>(&self, list: impl Iterator<Item = &'a GroupApproval>, now_ms: i64) -> Result<()> {
        let (root, me, gone) = (self.root(), self.cert().device_sign_pub, self.former_devices()?);
        let mut rest: Vec<Checked<'a>> = list
            .filter(|a| a.at_ms > 0 && a.at_ms <= now_ms + MAX_AHEAD_MS)
            .filter_map(|a| a.check(&root).ok().map(|(device, by)| (device, by, a)))
            .filter(|(device, by, _)| !gone.contains(device) && !gone.contains(by))
            .collect();
        let mut on = self.group_devices()?;
        let tx = self.store.db.unchecked_transaction()?;
        loop {
            let (count, later): (Vec<_>, Vec<_>) =
                rest.into_iter().partition(|(device, by, _)| *device == me || on.contains(by));
            for a in &count {
                self.keep_approval(a)?;
                on.insert(a.0);
            }
            if count.is_empty() || later.is_empty() {
                break;
            }
            rest = later;
        }
        self.end_no(&on)?;
        tx.commit()?;
        Ok(())
    }

    /// Stores an approval that checked out. One given by a person replaces one that a
    /// list began with.
    fn keep_approval(&self, (device, by, a): &Checked<'_>) -> Result<()> {
        let sig = hex::decode(&a.sig_hex).map_err(|_| Error::Invalid("approval"))?;
        self.store.db.execute(
            "INSERT INTO group_ok (device, by_device, at_ms, start, sig) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(device, by_device) DO UPDATE SET at_ms = ?3, start = ?4, sig = ?5
                 WHERE sig IS NULL OR start > ?4",
            params![&device[..], &by[..], a.at_ms, a.start, sig],
        )?;
        Ok(())
    }

    /// Another own device said in a sync whether our groups wait there. True when it has just put this
    /// device on its list: then it takes what it left aside before.
    pub(crate) fn note_group_wait(&self, device: &PublicKey, waits: bool, now_ms: i64) -> Result<bool> {
        let me = self.cert().device_sign_pub;
        if waits {
            self.store.db.execute(
                "DELETE FROM group_ok WHERE device = ?1 AND by_device = ?2 AND sig IS NULL",
                params![&me[..], &device[..]],
            )?;
            return Ok(false);
        }
        let n = self.store.db.execute(
            "INSERT OR IGNORE INTO group_ok (device, by_device, at_ms, start, sig) VALUES (?1, ?2, ?3, 0, NULL)",
            params![&me[..], &device[..], now_ms],
        )?;
        if n > 0 {
            self.store
                .db
                .execute("UPDATE group_sync SET stamp = -1 WHERE device = ?1", params![&device[..]])?;
        }
        Ok(n > 0)
    }

    /// The devices that have this one on their list, as far as it heard, without removed ones.
    pub(crate) fn approved_by(&self) -> Result<HashSet<PublicKey>> {
        let gone = self.former_devices()?;
        let me = self.cert().device_sign_pub;
        let mut st = self.store.db.prepare("SELECT by_device FROM group_ok WHERE device = ?1")?;
        let rows = st.query_map(params![&me[..]], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = HashSet::new();
        for r in rows {
            out.insert(key32(&r?)?);
        }
        out.retain(|d| !gone.contains(d));
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use veasna_proto::identity::{CERT_LIFE_MS, DeviceKeys};

    const T0: i64 = 1_767_225_600_000;
    const HOUR: i64 = 3_600_000;

    fn open(path: &str) -> Store {
        Store::open(path, &[7; 32]).expect("store")
    }

    /// Another device of the account, known to `c`.
    fn another(c: &Core, at: i64) -> DeviceKeys {
        let dev = DeviceKeys::generate();
        let cert = DeviceCert::issue(&c.root, dev.sign_public(), dev.enc_public(), 1, at, at + CERT_LIFE_MS);
        assert!(c.store_cert(&cert).expect("store"));
        dev
    }

    /// What waits for a device that came onto the list, or was removed, isn't kept (§7.2.2).
    #[test]
    fn marks_wait_only_for_devices_that_are_not_on_the_list() {
        let mut phone = Core::create(open(":memory:"), "Alice", T0).expect("phone");
        let (root, me) = (phone.root(), phone.cert().device_sign_pub);
        let [listed, removed, other] = [1, 2, 3].map(|n| another(&phone, T0 + n));
        for d in [&listed, &removed, &other] {
            let a = GroupApproval::sign(d, &root, &me, T0 + 5, false);
            phone.keep_approval(&(me, d.sign_public(), &a)).expect("approval");
        }
        phone.remove_own_device(&removed.sign_public(), T0 + 6).expect("remove");
        let uid = [5; 32];
        phone
            .store
            .db
            .execute(
                "INSERT INTO groups (uid, epoch, members, created_ms, updated_ms, read_here_ms, read_at_ms)
                 VALUES (?1, 1, ?2, ?3, ?3, ?3, ?3)",
                params![&uid[..], crate::groups::members_json(&[root]), T0 + 7],
            )
            .expect("group");
        for d in [&listed, &removed, &other] {
            phone.note_shared(&uid, &d.sign_public()).expect("shared");
        }
        phone.approve_for_groups(&[listed.sign_public()], T0 + 8).expect("approve");
        assert!(phone.send_group_reads(T0 + HOUR).expect("send"));
        let left: Vec<(Vec<u8>, i64)> = {
            let mut st = phone.store.db.prepare("SELECT device, sent_ms FROM group_shared").expect("sql");
            let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).expect("rows");
            rows.map(|r| r.expect("row")).collect()
        };
        assert_eq!(left, [(other.sign_public().to_vec(), T0 + 7)]);
        assert!(!phone.send_group_reads(T0 + 2 * HOUR).expect("again"));
    }

    #[test]
    fn an_app_without_a_list_starts_one_once() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("phone.db");
        let path = path.to_str().expect("path");
        let phone = Core::create(open(path), "Alice", T0).expect("phone");
        let known = [another(&phone, T0 + 1), another(&phone, T0 + 2)].map(|d| d.sign_public());
        phone.store.db.execute("DELETE FROM meta WHERE k = ?1", params![META_SINCE]).expect("no list");
        drop(phone);
        for r in 0..3 {
            let mut phone = Core::load(open(path)).expect("load");
            assert!(known.iter().all(|d| phone.is_group_device(d).expect("list")));
            for m in 0..3 {
                let events = phone.check_group_devices(T0 + (r * 3 + m) * HOUR).expect("check");
                assert!(events.is_empty(), "{events:?}");
            }
            assert!(phone.own_mail_due().expect("mail").is_empty(), "no note");
        }
        // One that comes later is asked about, also after a restart.
        let mut phone = Core::load(open(path)).expect("load");
        let later = another(&phone, T0 + 10 * HOUR).sign_public();
        drop(phone);
        phone = Core::load(open(path)).expect("load");
        assert!(!phone.is_group_device(&later).expect("list"));
        assert!(phone.check_group_devices(T0 + 10 * HOUR).expect("check").is_empty());
        let events = phone.check_group_devices(T0 + 11 * HOUR).expect("check");
        assert_eq!(events, [Event::GroupsAsk { devices_hex: vec![hex::encode(later)] }]);
    }

    /// What a list began with goes on to a device that is linked, and to no other.
    #[test]
    fn what_a_list_began_with_goes_to_a_linked_device_only() {
        let mut phone = Core::create(open(":memory:"), "Alice", T0).expect("phone");
        let old = another(&phone, T0 + 1).sign_public();
        phone.store.db.execute("DELETE FROM meta WHERE k = ?1", params![META_SINCE]).expect("no list");
        phone.first_group_list().expect("list");
        let dev = DeviceKeys::generate();
        let req =
            veasna_proto::link::LinkRequest::new(&dev.sign_public(), &dev.enc_public(), "Laptop", "test");
        let grant = phone.grant_link(&req, T0 + HOUR).expect("grant");
        let laptop = Core::from_link(open(":memory:"), &grant, dev, T0 + HOUR).expect("laptop");
        let list = phone.approvals_to_pass().expect("approvals");
        let from = phone.cert().device_sign_pub;
        laptop.take_passed_approvals(&list, &from, T0 + HOUR).expect("take");
        assert!(laptop.is_group_device(&old).expect("list"));

        let mut other = Core::restore(open(":memory:"), &phone.phrase(), "Alice", T0 + HOUR).expect("other");
        other.store_cert(phone.cert()).expect("store");
        other.approve_for_groups(&[from], T0 + HOUR).expect("approve");
        other.take_passed_approvals(&list, &from, T0 + HOUR).expect("take");
        assert!(!other.is_group_device(&old).expect("list"));
        assert!(other.is_group_device(&laptop.cert().device_sign_pub).expect("list"), "a person approved it");
    }

    #[test]
    fn a_note_counts_for_32_devices_and_a_sync_for_100() {
        let phone = Core::create(open(":memory:"), "Alice", T0).expect("phone");
        let laptop = another(&phone, T0 + 1);
        let by = laptop.sign_public();
        let own = GroupApproval::sign(&phone.dev, &phone.root(), &by, T0 + 2, false);
        phone.keep_approval(&(by, phone.cert().device_sign_pub, &own)).expect("keep");
        let list: Vec<GroupApproval> = (0..120u8)
            .map(|i| GroupApproval::sign(&laptop, &phone.root(), &[i; 32], T0 + 3, false))
            .collect();
        phone.take_approval_note(&list, &by, T0 + 4).expect("note");
        assert_eq!(phone.group_devices().expect("list").len(), 2 + MAX_IN_NOTE);
        phone.take_passed_approvals(&list, &by, T0 + 4).expect("sync");
        assert_eq!(phone.group_devices().expect("list").len(), 2 + MAX_IN_SYNC);
        assert_eq!(phone.approvals_to_pass().expect("pass").len(), MAX_IN_SYNC);
        // Dated ahead of this device's clock, it doesn't count yet.
        let ahead = GroupApproval::sign(&laptop, &phone.root(), &[200; 32], T0 + HOUR, false);
        phone.take_approval_note(&[ahead], &by, T0 + 4).expect("note");
        assert!(!phone.is_group_device(&[200; 32]).expect("list"));
    }

    #[test]
    fn at_most_100_devices_wait() {
        let mut phone = Core::create(open(":memory:"), "Alice", T0).expect("phone");
        for i in 0..105 {
            another(&phone, T0 + 1 + i);
        }
        assert!(phone.check_group_devices(T0 + HOUR).expect("check").is_empty());
        let events = phone.check_group_devices(T0 + 2 * HOUR).expect("check");
        let [Event::GroupsAsk { devices_hex }] = events.as_slice() else { panic!("{events:?}") };
        assert_eq!(devices_hex.len(), 100);
        for h in 3..60 {
            assert!(phone.check_group_devices(T0 + h * HOUR).expect("check").is_empty(), "hour {h}");
        }
        assert_eq!(phone.waiting_for_groups(T0 + 60 * HOUR).expect("list").len(), 100);
    }
}
