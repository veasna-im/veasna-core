//! Own devices: finding each other (PROTOCOL §4.7, §7) and what goes to the own relay mailbox.
//!
//! Every device of an account holds the root seed, so all of them can open what is sealed to the
//! account-sync key. A device makes itself known with a plaintext certificate announcement: in
//! its own relay mailbox every 6 hours, and once to each approved contact (a renewed certificate
//! monthly, see `renewal`). The announcement is dated with the certificate's issue time, so it is
//! the same envelope each time.

use crate::{Core, Error, Event, Result, key32};
use rusqlite::{OptionalExtension, params};
use veasna_proto::envelope::{Envelope, Kind};
use veasna_proto::identity::{DeviceCert, PublicKey, Revocation, mailbox_tag};

/// How often a device leaves its certificate in its own relay mailbox again.
pub(crate) const ANNOUNCE_EVERY_MS: i64 = 6 * 3_600_000;
/// Own-mailbox rows are kept this long after the put, so this device never acknowledges (and
/// so deletes) what it left there for its other devices.
const OWN_MAIL_KEEP_MS: i64 = 30 * 86_400_000;
pub(crate) const META_ANNOUNCED: &str = "own_cert_announced_ms";
const META_TOLD: &str = "cert_told";

/// One device of this account.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct OwnDevice {
    /// Its signing key, hex.
    pub device_hex: String,
    /// The device this is.
    pub this: bool,
    /// When its certificate was made.
    pub issued_ms: i64,
    /// `android`, `ios` or `computer`, from the app it said it runs (§6.2); empty if not known.
    pub kind: String,
    /// When this device last heard from it; 0 if never.
    pub seen_ms: i64,
    /// What it calls itself (§7.2.3); empty if not known.
    pub name: String,
    /// It gets groups from this device (§7.2.3); always true for this one.
    pub groups: bool,
}

/// What this device remembers about another own device. Kept here only.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Seen {
    app: String,
    ms: i64,
    #[serde(default)]
    name: String,
}

/// This device's own name, as the app gave it.
const META_DEVICE_NAME: &str = "device_name";
const MAX_DEVICE_NAME: usize = 64;

/// "Last heard" is saved again only after this long, not for every message.
const SEEN_STEP_MS: i64 = 10 * 60_000;

fn kind_of(app: &str) -> &'static str {
    match app {
        a if a.contains("android") => "android",
        a if a.contains("ios") => "ios",
        a if a.contains("desktop") => "computer",
        _ => "",
    }
}

impl Core {
    /// Takes a plaintext certificate or revocation announcement (§4.7). Only records of this
    /// account and of contacts are kept: a stranger can't fill the store.
    pub(crate) fn take_announcement(&mut self, env: &Envelope, now_ms: i64) -> Result<Event> {
        let (kind, record) = env.announced()?;
        let root = key32(&hex::decode(&env.conv_uid).map_err(|_| Error::Invalid("announcement root"))?)?;
        if root != self.root() && self.contact_state(&root)?.is_none() {
            return Ok(Event::Ignored);
        }
        let changed = match kind {
            Kind::Cert => {
                let cert = DeviceCert::verify(&record, now_ms, &self.revocations(&root)?)?;
                if cert.user_root_pub != root {
                    return Err(Error::Invalid("announcement root"));
                }
                self.store_cert(&cert)?
            }
            Kind::Revocation => {
                let rev = Revocation::verify(&record)?;
                if rev.user_root_pub != root {
                    return Ok(Event::Ignored);
                }
                let new = self.take_notice(&rev)?;
                if rev.revokes(self.cert()) {
                    return Ok(if new { Event::DeviceRemoved } else { Event::Duplicate });
                }
                new
            }
            _ => return Ok(Event::Ignored),
        };
        Ok(if changed { Event::DevicesChanged { root_hex: hex::encode(root) } } else { Event::Duplicate })
    }

    /// This account's devices, this one first.
    pub fn own_devices(&self, now_ms: i64) -> Result<Vec<OwnDevice>> {
        let me = self.cert().device_sign_pub;
        let on = self.group_devices()?;
        let mut out: Vec<OwnDevice> = self
            .devices_of(&self.root(), now_ms)?
            .into_iter()
            .map(|c| {
                let seen = self.seen(&c.device_sign_pub);
                OwnDevice {
                    device_hex: hex::encode(c.device_sign_pub),
                    this: c.device_sign_pub == me,
                    issued_ms: c.issued_at_ms,
                    kind: kind_of(&seen.app).to_string(),
                    seen_ms: seen.ms,
                    name: if c.device_sign_pub == me { self.device_name() } else { seen.name },
                    groups: on.contains(&c.device_sign_pub),
                }
            })
            .collect();
        out.sort_by_key(|d| (!d.this, d.issued_ms));
        Ok(out)
    }

    /// What another own device calls itself and what it is, also after it was removed.
    pub(crate) fn own_label(&self, device: &PublicKey) -> (String, String) {
        let seen = self.seen(device);
        (seen.name, kind_of(&seen.app).to_string())
    }

    fn seen(&self, device: &PublicKey) -> Seen {
        let raw = self.store.meta(&format!("own_seen:{}", hex::encode(device))).ok().flatten();
        raw.and_then(|j| serde_json::from_slice(&j).ok()).unwrap_or_default()
    }

    /// Another own device was heard at `ms`, running `app` if it said so. For the device list only.
    pub(crate) fn note_own_device(&self, cert: &DeviceCert, app: Option<&str>, ms: i64) -> Result<()> {
        let device = &cert.device_sign_pub;
        if cert.user_root_pub != self.root() || *device == self.cert().device_sign_pub {
            return Ok(());
        }
        let old = self.seen(device);
        let app: String = app.map_or_else(|| old.app.clone(), |a| a.chars().take(64).collect());
        if app == old.app && ms - old.ms < SEEN_STEP_MS {
            return Ok(());
        }
        self.save_seen(device, &Seen { app, ms: ms.max(old.ms), name: old.name })
    }

    fn save_seen(&self, device: &PublicKey, seen: &Seen) -> Result<()> {
        let json = serde_json::to_vec(seen).map_err(|_| Error::Invalid("device note"))?;
        self.store.set_meta(&format!("own_seen:{}", hex::encode(device)), &json)
    }

    /// Keeps what another own device calls itself, for the list of devices only.
    pub(crate) fn note_device_name(&self, cert: &DeviceCert, name: &str) -> Result<()> {
        let device = &cert.device_sign_pub;
        let name: String = name.trim().chars().take(MAX_DEVICE_NAME).collect();
        let old = self.seen(device);
        if cert.user_root_pub != self.root() || name.is_empty() || name == old.name {
            return Ok(());
        }
        self.save_seen(device, &Seen { name, ..old })
    }

    /// What this device calls itself towards the account's other devices.
    /// [`crate::net::Node::start`] sets it.
    pub fn set_device_name(&self, name: &str) -> Result<()> {
        let name: String = name.trim().chars().take(MAX_DEVICE_NAME).collect();
        if name != self.device_name() {
            self.store.set_meta(META_DEVICE_NAME, name.as_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn device_name(&self) -> String {
        let raw = self.store.meta(META_DEVICE_NAME).ok().flatten();
        raw.and_then(|n| String::from_utf8(n).ok()).unwrap_or_default()
    }

    /// Queues this device's certificate announcement: to the own relay mailbox when the last one
    /// is 6 hours old, and to every approved contact that hasn't had this certificate. A renewed
    /// one goes to the other own devices directly too, and to everyone again once a month
    /// (§2.2.1). Returns true when something was queued.
    pub fn announce_self(&mut self, now_ms: i64) -> Result<bool> {
        // First: whoever hears of our devices should know the removed ones (§4.7.1).
        let told_removed = self.tell_removals(now_ms)?;
        let reminded = self.remind_own_notices(now_ms)? || told_removed;
        let me = self.root();
        let mut told = self.told_map(META_TOLD)?;
        let mut people = self.approved_roots()?;
        if self.cert().seq > 1 {
            people.push(me);
        }
        let untold: Vec<(PublicKey, i64)> = people
            .into_iter()
            .filter_map(|r| self.tell_ttl(&told, &hex::encode(r), now_ms).map(|ttl| (r, ttl)))
            .collect();
        let last = self
            .store
            .meta(META_ANNOUNCED)?
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, i64::from_be_bytes);
        let own_due = now_ms - last >= ANNOUNCE_EVERY_MS;
        if !own_due && untold.is_empty() {
            return Ok(reminded);
        }
        let cert = self.cert().to_bytes();
        // §4.7: always the same envelope for this certificate, so nobody stores it twice.
        let issued = self.cert().issued_at_ms.max(1);
        let tx = self.store.db.unchecked_transaction()?;
        if own_due {
            let env = Envelope::announce(Kind::Cert, &cert, &me, &mailbox_tag(&me), issued)?;
            tx.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &me[..], issued, env.to_json()],
            )?;
            // Due again: a relay that still holds it answers `duplicate`, one that dropped it by
            // age takes it (§9.5: a week later if it was fetched).
            tx.execute(
                "INSERT INTO own_mail (env_id) VALUES (?1) ON CONFLICT(env_id) DO UPDATE SET put_ms = 0",
                params![env.id],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (k, v) VALUES (?1, ?2)",
                params![META_ANNOUNCED, &now_ms.to_be_bytes()[..]],
            )?;
        }
        for (root, ttl_ms) in &untold {
            let who = hex::encode(root);
            let env = Envelope::announce(Kind::Cert, &cert, &me, &mailbox_tag(root), issued)?;
            tx.execute(
                "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &me[..], issued, env.to_json()],
            )?;
            for d in self.devices_to_tell(root, now_ms)? {
                tx.execute(
                    "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![env.id, &d.device_sign_pub[..], &root[..], now_ms + ttl_ms],
                )?;
            }
            self.note_told(&mut told, who, now_ms);
        }
        self.save_told(META_TOLD, &told)?;
        tx.commit()?;
        Ok(true)
    }

    /// What waits to be left in our own relay mailbox, oldest first.
    pub fn own_mail_due(&self) -> Result<Vec<Envelope>> {
        let mut st = self.store.db.prepare(
            "SELECT e.json FROM own_mail m JOIN envelopes e ON e.env_id = m.env_id
             WHERE m.put_ms = 0 ORDER BY e.hlc_ms LIMIT 64",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.filter_map(|r| r.ok()).filter_map(|j| Envelope::from_json(&j).ok()).collect())
    }

    /// These are in our own relay mailbox now.
    pub fn own_mailed(&mut self, env_ids: &[String], now_ms: i64) -> Result<()> {
        let tx = self.store.db.unchecked_transaction()?;
        for id in env_ids {
            tx.execute("UPDATE own_mail SET put_ms = ?2 WHERE env_id = ?1", params![id, now_ms])?;
        }
        tx.execute(
            "DELETE FROM own_mail WHERE put_ms > 0 AND put_ms < ?1",
            params![now_ms - OWN_MAIL_KEEP_MS],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// True when this device left that envelope in the own mailbox (or plans to): fetching it
    /// back must not acknowledge it, or the other devices would never see it.
    pub fn is_own_mail(&self, env_id: &str) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM own_mail WHERE env_id = ?1", params![env_id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// The pass seed for our own mailbox: every device of the account derives the same one.
    pub(crate) fn own_pass_seed(&self) -> zeroize::Zeroizing<[u8; 32]> {
        veasna_proto::mailbox::pass_seed(&self.root, &self.root())
    }
}

/// A snapshot entry dated further ahead than this is ignored (§7.1).
const MAX_AHEAD_MS: i64 = 10 * 60_000;
/// A snapshot is kept under this, well inside the 64 KiB envelope limit.
const MAX_SNAPSHOT_JSON: usize = 48 * 1024;
const META_SYNC_FP: &str = "own_sync_fp";
/// The newest own mute change the last snapshot carried (§7.1.2).
const META_SYNC_MUTE: &str = "own_sync_mute";
/// How long an unblock is passed on to the other own devices.
const UNBLOCK_KEEP_MS: i64 = 30 * 86_400_000;

impl Core {
    /// Seals an own-device note (§7): to every device of this account and to the account-sync
    /// key, in the account's own conversation. It goes to the other devices directly and to the
    /// own relay mailbox.
    pub(crate) fn send_own(&mut self, body: &veasna_proto::body::Body, now_ms: i64) -> Result<Envelope> {
        let mine = self.own_others(now_ms)?;
        let env = self.seal_own(body, &mine, true, now_ms)?;
        let tx = self.store.db.unchecked_transaction()?;
        self.queue_own(&env, &mine, now_ms)?;
        tx.commit()?;
        Ok(env)
    }

    /// Seals an own-device note to these devices and this one, and with `sync_key` to the
    /// account-sync key too.
    pub(crate) fn seal_own(
        &self,
        body: &veasna_proto::body::Body,
        others: &[DeviceCert],
        sync_key: bool,
        now_ms: i64,
    ) -> Result<Envelope> {
        use veasna_proto::envelope::{DEFAULT_TTL_MS, Seal, seal};
        use veasna_proto::identity::dm_conv_uid;
        let me = self.root();
        let mut enc: Vec<PublicKey> = others.iter().map(|c| c.device_enc_pub).collect();
        enc.push(self.cert().device_enc_pub);
        if sync_key {
            enc.push(self.sync_keys().enc_public());
        }
        let pq = self.pq_keys_with_sync(&[], others, sync_key)?;
        let pq: Vec<(PublicKey, &[u8])> = pq.iter().map(|(k, ek)| (*k, ek.as_slice())).collect();
        let hlc = self.next_hlc(now_ms)?;
        Ok(seal(&Seal {
            kind: Kind::Edit,
            conv_uid: dm_conv_uid(&me, &me),
            mailbox_tag: mailbox_tag(&me),
            hlc_ms: hlc,
            random_id: crate::random_i64(),
            expires_at_ms: hlc + DEFAULT_TTL_MS,
            body_json: &body.to_json(),
            sender: &self.dev,
            sender_cert: self.cert(),
            recipients: &enc,
            pq_keys: &pq,
            pq_signer: Some(self.pq_signer()),
        })?)
    }

    /// Stores an own-device note, and queues it for these devices and the own relay mailbox. The
    /// caller holds the transaction.
    pub(crate) fn queue_own(&self, env: &Envelope, others: &[DeviceCert], now_ms: i64) -> Result<()> {
        let me = self.root();
        let conv = veasna_proto::identity::dm_conv_uid(&me, &me);
        let db = &self.store.db;
        db.execute(
            "INSERT OR IGNORE INTO envelopes (env_id, conv, hlc_ms, json) VALUES (?1, ?2, ?3, ?4)",
            params![env.id, &conv[..], env.hlc_ms, env.to_json()],
        )?;
        for c in others {
            db.execute(
                "INSERT OR IGNORE INTO outbox (env_id, device_sign, root, expires_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &c.device_sign_pub[..], &me[..], now_ms + crate::OUTBOX_TTL_MS],
            )?;
        }
        db.execute("INSERT OR IGNORE INTO own_mail (env_id) VALUES (?1)", params![env.id])?;
        Ok(())
    }

    /// The contact snapshot (§7.1): approved and blocked people, and our open requests.
    pub fn contact_snapshot(&self, now_ms: i64) -> Result<veasna_proto::body::P2pSync> {
        use veasna_proto::body::{P2pSync, P2pSyncEntry};
        let rows: Vec<(Vec<u8>, String, String, i64)> = {
            let mut st = self.store.db.prepare(
                "SELECT root, name, state, sync_ms FROM contacts
                 WHERE state IN ('approved', 'blocked', 'requested_out') ORDER BY sync_ms DESC",
            )?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };
        let mut entries = Vec::new();
        for (root, name, state, sync_ms) in rows {
            let root = key32(&root)?;
            let state = crate::ContactState::parse(&state);
            let certs_hex: Vec<String> =
                self.devices_of(&root, now_ms)?.iter().take(8).map(|c| hex::encode(c.to_bytes())).collect();
            entries.push(P2pSyncEntry {
                root_hex: hex::encode(root),
                display_name: name,
                contact_name: String::new(),
                contact: state != crate::ContactState::Blocked,
                blocked: state == crate::ContactState::Blocked,
                approved: state == crate::ContactState::Approved,
                certs_hex,
                updated_ms: sync_ms,
                declined_ms: 0,
            });
        }
        // People unblocked here in the last 30 days: an entry with nothing set unblocks them on
        // the other devices.
        let unblocked: Vec<(Vec<u8>, i64)> = {
            let mut st = self.store.db.prepare("SELECT root, at_ms FROM unblocked WHERE at_ms > ?1")?;
            st.query_map(params![now_ms - UNBLOCK_KEEP_MS], |r| Ok((r.get(0)?, r.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };
        for (root, at_ms) in unblocked {
            entries.push(P2pSyncEntry {
                root_hex: hex::encode(key32(&root)?),
                display_name: String::new(),
                contact_name: String::new(),
                contact: false,
                blocked: false,
                approved: false,
                certs_hex: Vec::new(),
                updated_ms: at_ms,
                declined_ms: 0,
            });
        }
        let mut snap = P2pSync { entries, muted: self.mute_entries(now_ms)? };
        let size = |s: &P2pSync| serde_json::to_string(s).map_or(usize::MAX, |j| j.len());
        if size(&snap) > MAX_SNAPSHOT_JSON {
            for e in &mut snap.entries {
                e.certs_hex.truncate(1);
            }
        }
        while size(&snap) > MAX_SNAPSHOT_JSON && !snap.entries.is_empty() {
            snap.entries.pop();
        }
        Ok(snap)
    }

    /// What the last snapshot covered: the people on it, when each was changed, and the own devices. Not
    /// only the newest change: an entry from a device whose clock is ahead would hide a later one here.
    fn sync_fingerprint(&self, now_ms: i64) -> Result<String> {
        let people: String = self.store.db.query_row(
            "SELECT (SELECT count(*) || '+' || coalesce(sum(sync_ms), 0) FROM contacts
                     WHERE state IN ('approved', 'blocked', 'requested_out'))
                 || '+' || (SELECT count(*) || '+' || coalesce(sum(at_ms), 0) FROM unblocked)",
            [],
            |r| r.get(0),
        )?;
        let mut devs: Vec<String> = self
            .devices_of(&self.root(), now_ms)?
            .iter()
            .map(|c| hex::encode(&c.device_sign_pub[..8]))
            .collect();
        devs.sort();
        Ok(format!("{people}:{}", devs.join(",")))
    }

    /// Whether [`Core::sync_contacts`] still has a change of ours to send, or a new device to send it
    /// to. A device with nothing on its snapshot owes none.
    fn owes_snapshot(&self, now_ms: i64) -> Result<bool> {
        if !has_news(self.store.meta(META_SYNC_FP)?.as_deref(), &self.sync_fingerprint(now_ms)?) {
            return Ok(false);
        }
        let snap = self.contact_snapshot(now_ms)?;
        Ok(!snap.entries.is_empty() || !snap.muted.is_empty())
    }

    /// Sends the contact snapshot to our own devices when a contact changed or a device joined
    /// since the last one. Returns true when one was sent.
    pub fn sync_contacts(&mut self, now_ms: i64) -> Result<bool> {
        self.take_from_accepted(now_ms)?;
        self.tidy_waiting(now_ms)?;
        self.tidy_early(now_ms)?;
        let fp = self.sync_fingerprint(now_ms)?;
        // Mutes count only when changed here (§7.1.2): one taken from another device sends nothing
        // back. Kept apart from the fingerprint, which taking a snapshot resets.
        // A newer change taken from another device can replace ours, so only "newer than sent" counts.
        let mute = self.newest_own_mute()?;
        let mute_sent: i64 = self
            .store
            .meta(META_SYNC_MUTE)?
            .and_then(|v| String::from_utf8(v).ok()?.parse().ok())
            .unwrap_or(0);
        let covered = self.store.meta(META_SYNC_FP)?;
        if !has_news(covered.as_deref(), &fp) && mute <= mute_sent {
            // A device that is gone is noted without sending, so it counts as new if it comes back.
            if covered.as_deref() != Some(fp.as_bytes()) {
                self.store.set_meta(META_SYNC_FP, fp.as_bytes())?;
            }
            return Ok(false);
        }
        let snap = self.contact_snapshot(now_ms)?;
        let alone = self.devices_of(&self.root(), now_ms)?.len() <= 1;
        // Nothing to tell and nobody to tell it to: wait for the first contact or device.
        if snap.entries.is_empty() && snap.muted.is_empty() && alone {
            return Ok(false);
        }
        self.send_own(&veasna_proto::body::Body::note(|b| b.p2p_sync = Some(snap)), now_ms)?;
        self.store.set_meta(META_SYNC_FP, fp.as_bytes())?;
        self.store.set_meta(META_SYNC_MUTE, mute.max(mute_sent).to_string().as_bytes())?;
        Ok(true)
    }

    /// Merges a contact snapshot from one of our own devices (§7.1): per person, the newest
    /// change wins. Returns true when a contact changed here.
    pub(crate) fn take_contact_snapshot(
        &mut self,
        snap: &veasna_proto::body::P2pSync,
        now_ms: i64,
    ) -> Result<bool> {
        use crate::ContactState as S;
        let me = self.root();
        let owed = self.owes_snapshot(now_ms)?;
        let mut changed = false;
        for e in &snap.entries {
            if e.updated_ms > now_ms + MAX_AHEAD_MS {
                continue;
            }
            let Ok(root) = hex::decode(&e.root_hex).map_err(|_| ()).and_then(|b| key32(&b).map_err(|_| ()))
            else {
                continue;
            };
            if root == me {
                continue;
            }
            let local: Option<(String, i64)> = self
                .store
                .db
                .query_row("SELECT state, sync_ms FROM contacts WHERE root = ?1", params![&root[..]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            let local_state = local.as_ref().map(|(s, _)| S::parse(s));
            if local.as_ref().is_some_and(|(_, ms)| *ms >= e.updated_ms) {
                continue;
            }
            // Unblocked here after this entry was made: ours is newer.
            let unblocked_ms: Option<i64> = self
                .store
                .db
                .query_row("SELECT at_ms FROM unblocked WHERE root = ?1", params![&root[..]], |r| r.get(0))
                .optional()?;
            if local.is_none() && unblocked_ms.is_some_and(|ms| ms >= e.updated_ms) {
                continue;
            }
            self.import_certs(&root, &e.certs_hex, now_ms)?;
            let name =
                if e.contact_name.trim().is_empty() { e.display_name.trim() } else { e.contact_name.trim() };
            let name: String = name.chars().take(64).collect();
            let next = if e.blocked {
                Some(S::Blocked)
            } else if e.approved {
                Some(S::Approved)
            } else if e.contact && local_state.is_none() {
                Some(S::RequestedOut)
            } else {
                None
            };
            match next {
                Some(state) if local_state != Some(state) || local.is_none() => {
                    self.upsert_contact(&root, Some(&name), state, "", now_ms)?;
                    changed = true;
                }
                Some(_) => {}
                None => {
                    // Unblocked, or their request declined, on another device.
                    let declined = e.declined_ms > 0 && local_state == Some(S::RequestedIn);
                    let unblocked = !e.contact && local_state == Some(S::Blocked);
                    if declined || unblocked {
                        self.store.db.execute("DELETE FROM contacts WHERE root = ?1", params![&root[..]])?;
                        changed = true;
                    }
                }
            }
            self.store.db.execute(
                "UPDATE contacts SET sync_ms = ?2 WHERE root = ?1",
                params![&root[..], e.updated_ms],
            )?;
        }
        // What we just took needs no snapshot of ours. One we owed before still goes, once: the sender may
        // be a new device that has nothing yet.
        if !owed {
            let fp = self.sync_fingerprint(now_ms)?;
            self.store.set_meta(META_SYNC_FP, fp.as_bytes())?;
        }
        Ok(changed)
    }

    /// A note in the account's own conversation (§7), from one of our devices.
    pub(crate) fn take_own_note(
        &mut self,
        body: &veasna_proto::body::Body,
        from: &PublicKey,
        new_device: bool,
        now_ms: i64,
    ) -> Result<Event> {
        if let Some(c) = &body.device_caps {
            if let Some(cert) = self.known_device(from, now_ms)? {
                self.take_caps(&cert, c, now_ms)?;
            }
            return Ok(Event::Ignored);
        }
        if let Some(wall) = &body.wallpaper {
            return Ok(if self.merge_wallpaper(wall, now_ms)? {
                Event::ContactsChanged
            } else {
                Event::Ignored
            });
        }
        if let Some(list) = &body.revocations_hex {
            return self.take_own_removals(list, from);
        }
        if let Some(pins) = &body.own_pins {
            return self.take_own_pins(pins, from, now_ms);
        }
        if let Some(reads) = &body.group_reads {
            return self.take_group_reads(reads, from, now_ms);
        }
        if let Some(list) = &body.group_approvals {
            let event = self.take_approval_note(list, from, now_ms)?;
            self.settle_offers(now_ms)?;
            return Ok(event);
        }
        if (body.relay_admin_share.is_some() || body.relay_admin_done.is_some())
            && self.take_relay_admin_note(body, from, now_ms)?
        {
            return Ok(Event::RelayAdminInvited);
        }
        if let Some(snap) = &body.p2p_sync {
            // The contacts first: mutes taken from this snapshot are none that we owe.
            let changed = self.take_contact_snapshot(snap, now_ms)?;
            let muted = self.take_mutes(&snap.muted, now_ms)?;
            let on_it = snap.entries.iter().filter(|e| e.approved && !e.blocked);
            let on_it = on_it.filter_map(|e| key32(&hex::decode(&e.root_hex).ok()?).ok()).collect();
            self.contacts_came(&on_it, !snap.entries.is_empty(), now_ms)?;
            if changed || muted {
                return Ok(Event::ContactsChanged);
            }
        }
        if let Some(n) = &body.endorsement {
            let me = self.root();
            return self.take_endorsement(&me, n, now_ms);
        }
        Ok(if new_device {
            Event::DevicesChanged { root_hex: hex::encode(self.root()) }
        } else {
            Event::Ignored
        })
    }
}

/// Whether the fingerprint `now` has something that `covered`, the one of the last snapshot, hasn't: a
/// person who changed, or a device. A device that is gone is no news: nobody needs a snapshot for that.
/// One kept by an older version has another form for the people, so it counts as news once.
fn has_news(covered: Option<&[u8]>, now: &str) -> bool {
    let covered = covered.and_then(|c| std::str::from_utf8(c).ok()).and_then(|c| c.split_once(':'));
    let (Some((old_people, old_devs)), Some((people, devs))) = (covered, now.split_once(':')) else {
        return true;
    };
    people != old_people || devs.split(',').any(|d| !d.is_empty() && old_devs.split(',').all(|old| old != d))
}

#[cfg(test)]
mod tests {
    use super::META_SYNC_FP;
    use crate::{ContactState, Core, Store};
    use veasna_proto::body::{P2pSync, P2pSyncEntry};

    #[test]
    fn only_a_changed_person_or_a_new_device_makes_a_snapshot_owed() {
        let t0 = 1_767_225_600_000;
        let store = || Store::open(":memory:", &[1; 32]).expect("store");
        let mut a = Core::create(store(), "Alice", t0).expect("a");
        let bob = Core::create(store(), "Bob", t0).expect("bob");
        a.block(&bob.root(), t0 + 10).expect("block");
        assert!(a.sync_contacts(t0 + 20).expect("contacts"));
        let fp = a.sync_fingerprint(t0 + 20).expect("fingerprint");
        let (people, devs) = fp.split_once(':').expect("two parts");
        let covered = |a: &Core| a.store.meta(META_SYNC_FP).expect("meta");
        assert_eq!(covered(&a).as_deref(), Some(fp.as_bytes()));

        // One device fewer than the last snapshot covered: noted, and nothing sent.
        let with_another = format!("{people}:{devs},ffffffffffffffff");
        a.store.set_meta(META_SYNC_FP, with_another.as_bytes()).expect("meta");
        assert!(!a.owes_snapshot(t0 + 30).expect("owes"));
        assert!(!a.sync_contacts(t0 + 30).expect("contacts"));
        assert_eq!(covered(&a).as_deref(), Some(fp.as_bytes()));

        // This device wasn't covered, the person wasn't, or an older version wrote the note: once each,
        // also when a snapshot is taken first.
        let older = format!("{}:{devs}", t0 + 10);
        for note in [format!("{people}:ffffffffffffffff"), format!("0+0+0+0:{devs}"), older] {
            a.store.set_meta(META_SYNC_FP, note.as_bytes()).expect("meta");
            a.take_contact_snapshot(&P2pSync::default(), t0 + 40).expect("take");
            assert!(a.sync_contacts(t0 + 50).expect("contacts"), "{note}");
            assert!(!a.sync_contacts(t0 + 60).expect("contacts"), "{note}");
        }
    }

    #[test]
    fn an_older_block_does_not_undo_an_unblock() {
        let t0 = 1_767_225_600_000;
        let store = || Store::open(":memory:", &[1; 32]).expect("store");
        let mut a = Core::create(store(), "Alice", t0).expect("a");
        let bob = Core::create(store(), "Bob", t0).expect("bob");
        a.block(&bob.root(), t0 + 10).expect("block");
        a.unblock(&bob.root(), t0 + 20).expect("unblock");
        let entry = |blocked: bool, at: i64| P2pSync {
            muted: Vec::new(),
            entries: vec![P2pSyncEntry {
                root_hex: hex::encode(bob.root()),
                blocked,
                updated_ms: at,
                ..Default::default()
            }],
        };
        assert!(!a.take_contact_snapshot(&entry(true, t0 + 15), t0 + 30).expect("take"));
        assert!(a.contacts().expect("c").is_empty());
        // A newer block from another device wins.
        assert!(a.take_contact_snapshot(&entry(true, t0 + 40), t0 + 50).expect("take"));
        assert_eq!(a.contacts().expect("c")[0].state, ContactState::Blocked);
    }
}
