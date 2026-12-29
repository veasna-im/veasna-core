//! ML-DSA-65 signatures next to Ed25519 (PROTOCOL §2.4.1): this device's attestation and those
//! of our other devices, the pins we keep for every account, `sender_pq_sig` checks, and
//! envelopes held until their device's attestation arrives.

use crate::group_wait::Route;
use crate::{Core, Error, Result};
use rusqlite::{OptionalExtension, params};
use veasna_proto::body::Body;
use veasna_proto::envelope::{Envelope, Kind, Opened};
use veasna_proto::identity::{DeviceCert, PublicKey};
use veasna_proto::mldsa::{DeviceClaim, MlDsaKey, PqCert};

const META_SENT: &str = "pqsig_announced:";
/// Envelopes older than a device's pin may come unsigned (history re-sent to a new device was
/// sealed before the device signed). Allow this much clock difference.
const PIN_SKEW_MS: i64 = 10 * 60 * 1000;
/// Held envelopes are dropped after this long.
const HOLD_MS: i64 = 30 * 24 * 60 * 60 * 1000;
/// The most envelopes held at once.
const MAX_HELD: i64 = 2000;

/// Whether an attestation takes the place of `held`, for the same device: a newer certificate
/// first, then a record that names the device's key (v2), then the later `issued_at_ms`. Clocks
/// decide last, so two own devices end with the same record even when their clocks differ.
fn outranks(rec: &PqCert, held: &PqCert) -> bool {
    if rec.cert != held.cert {
        return rec.cert.replaces(&held.cert);
    }
    (rec.device_mldsa_pub.is_some(), rec.issued_at_ms) > (held.device_mldsa_pub.is_some(), held.issued_at_ms)
}

impl Core {
    /// Pins our own root ML-DSA key, once. Our devices known by then work as before.
    pub(crate) fn pin_own_pq_root(&self) -> Result<()> {
        let key = MlDsaKey::root(&self.root);
        self.pin_root(&self.root(), key.public())?;
        Ok(())
    }

    /// Pins `root`'s ML-DSA key if it has none. False when another key is pinned.
    fn pin_root(&self, root: &PublicKey, mldsa: &[u8]) -> Result<bool> {
        let pinned: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT mldsa FROM pq_roots WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        match pinned {
            Some(k) => Ok(k == mldsa),
            None => {
                let upto: i64 =
                    self.store
                        .db
                        .query_row("SELECT coalesce(max(rowid), 0) FROM devices", [], |r| r.get(0))?;
                self.store.db.execute(
                    "INSERT INTO pq_roots (root, mldsa, devices_upto) VALUES (?1, ?2, ?3)",
                    params![&root[..], mldsa, upto],
                )?;
                Ok(true)
            }
        }
    }

    /// Keeps a verified attestation sent by `sender`'s account: the first root key pins, a v2
    /// record pins the device's key (first one wins), and the record is kept if it `outranks` ours.
    /// Envelopes held for that device are let through. True when it was kept. `clock_ms` is the
    /// time its certificate must be valid at: now, or when it was signed for history (§7.2).
    pub(crate) fn take_pq_cert(
        &mut self,
        sender: &DeviceCert,
        hex_record: &str,
        clock_ms: i64,
        now_ms: i64,
    ) -> Result<bool> {
        let raw = hex::decode(hex_record)
            .map_err(|_| Error::Protocol(veasna_proto::Error::Malformed("pq_cert")))?;
        let Ok(rec) = PqCert::verify(&raw, clock_ms) else { return Ok(false) };
        if rec.cert.user_root_pub != sender.user_root_pub
            || !self.pin_root(&sender.user_root_pub, &rec.root_mldsa_pub)?
        {
            return Ok(false);
        }
        let held = self.stored_pq_cert(&rec.cert.device_sign_pub, clock_ms)?;
        if held.is_none_or(|h| outranks(&rec, &h)) {
            self.keep_pq_cert(&rec)?;
        }
        self.pin_device_key(&rec)?;
        self.release_held(&rec.cert.device_sign_pub, now_ms)?;
        Ok(true)
    }

    /// Opens again the envelopes held for a device that now has an attestation.
    fn release_held(&mut self, dev: &PublicKey, now_ms: i64) -> Result<()> {
        for json in self.take_held(dev)? {
            if let Ok(env) = Envelope::from_json(&json) {
                let history = self.held_from_history(&env.id)?;
                let _ = self.take(&env, now_ms, Route { history, from: None });
            }
        }
        Ok(())
    }

    /// The attestation we hold for a device, if it is still valid.
    fn stored_pq_cert(&self, dev: &PublicKey, now_ms: i64) -> Result<Option<PqCert>> {
        let raw: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT record FROM pq_certs WHERE device_sign = ?1", params![&dev[..]], |r| r.get(0))
            .optional()?;
        Ok(raw.and_then(|r| PqCert::verify(&r, now_ms).ok()))
    }

    fn keep_pq_cert(&self, rec: &PqCert) -> Result<()> {
        self.store.db.execute(
            "INSERT INTO pq_certs (device_sign, root, record, issued_at_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (device_sign) DO UPDATE SET record = ?3, issued_at_ms = ?4",
            params![&rec.cert.device_sign_pub[..], &rec.cert.user_root_pub[..], rec.raw, rec.issued_at_ms],
        )?;
        Ok(())
    }

    /// Pins the device key a v2 record names; the first one stays.
    fn pin_device_key(&self, rec: &PqCert) -> Result<()> {
        if let Some(k) = &rec.device_mldsa_pub {
            self.store.db.execute(
                "INSERT OR IGNORE INTO pq_dev_keys (device_sign, root, mldsa, since_ms) VALUES (?1, ?2, ?3, ?4)",
                params![&rec.cert.device_sign_pub[..], &rec.cert.user_root_pub[..], k, rec.issued_at_ms],
            )?;
        }
        Ok(())
    }

    /// Keeps an own device's claim to its ML-DSA key, if it came from that very device. The
    /// first claim stays. Our attestation of that device turns into a v2 record.
    pub(crate) fn take_pq_claim(&mut self, sender: &DeviceCert, hex_claim: &str) -> Result<()> {
        if sender.user_root_pub != self.root() {
            return Ok(());
        }
        let raw = hex::decode(hex_claim)
            .map_err(|_| Error::Protocol(veasna_proto::Error::Malformed("pq_device_claim")))?;
        let Ok(c) = DeviceClaim::verify(&raw) else { return Ok(()) };
        if c.device_sign_pub != sender.device_sign_pub {
            return Ok(());
        }
        self.store.db.execute(
            "INSERT OR IGNORE INTO pq_claims (device_sign, claim) VALUES (?1, ?2)",
            params![&c.device_sign_pub[..], c.raw],
        )?;
        Ok(())
    }

    /// Checks an opened envelope against the pins (§2.4.1). `Ok(true)`: go on. `Ok(false)`: it
    /// was held until its device's attestation arrives. Refused (an error) when a pinned
    /// device's envelope lacks a valid `sender_pq_sig`.
    pub(crate) fn pq_gate(
        &mut self,
        env: &Envelope,
        opened: &Opened,
        now_ms: i64,
        history: bool,
    ) -> Result<bool> {
        let dev = opened.sender_cert.device_sign_pub;
        if dev == self.dev.sign_public() {
            return Ok(true);
        }
        let pinned: Option<(Vec<u8>, i64)> = self
            .store
            .db
            .query_row(
                "SELECT mldsa, since_ms FROM pq_dev_keys WHERE device_sign = ?1",
                params![&dev[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((key, since)) = pinned {
            if opened.hlc_ms + PIN_SKEW_MS >= since {
                opened.verify_pq(&key)?;
            }
            return Ok(true);
        }
        let root = opened.sender_cert.user_root_pub;
        if root == self.root() {
            // Our own devices: our root signed their certificate and we hold the root seed, so
            // we vouch for them ourselves (a v1 attestation is sent by announce_pq_sig).
            return Ok(true);
        }
        let upto: Option<i64> = self
            .store
            .db
            .query_row("SELECT devices_upto FROM pq_roots WHERE root = ?1", params![&root[..]], |r| r.get(0))
            .optional()?;
        let Some(upto) = upto else { return Ok(true) };
        let row: Option<i64> = self
            .store
            .db
            .query_row("SELECT rowid FROM devices WHERE device_sign = ?1", params![&dev[..]], |r| r.get(0))
            .optional()?;
        if row.is_some_and(|r| r <= upto) || self.has_pq_cert(&dev)? {
            return Ok(true);
        }
        // A device first seen after the account's pin, without an attestation yet.
        let held: i64 = self.store.db.query_row("SELECT count(*) FROM pq_held", [], |r| r.get(0))?;
        // The limit is against strangers' floods; history is what an own device already took.
        if history || held < MAX_HELD {
            self.store.db.execute(
                "INSERT OR IGNORE INTO pq_held (env_id, device_sign, json, stored_ms) VALUES (?1, ?2, ?3, ?4)",
                params![env.id, &dev[..], env.to_json(), now_ms],
            )?;
        }
        Ok(false)
    }

    fn has_pq_cert(&self, dev: &PublicKey) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM pq_certs WHERE device_sign = ?1", params![&dev[..]], |_| Ok(()))
            .optional()?
            .is_some())
    }

    fn take_held(&self, dev: &PublicKey) -> Result<Vec<String>> {
        let jsons: Vec<String> = {
            let mut st = self
                .store
                .db
                .prepare("SELECT json FROM pq_held WHERE device_sign = ?1 ORDER BY stored_ms")?;
            st.query_map(params![&dev[..]], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        self.store.db.execute("DELETE FROM pq_held WHERE device_sign = ?1", params![&dev[..]])?;
        Ok(jsons)
    }

    /// Our attestation of one of our devices: the record we hold if it is a v2 for the device's
    /// newest certificate, else one we make (v2 once its claim came, v1 until then). When the
    /// record we hold names a newer certificate than `known`, another own device heard of it
    /// first: we take that certificate, so we don't answer with a record for the old one.
    fn own_attestation(&self, known: &DeviceCert, now_ms: i64) -> Result<PqCert> {
        let dev = known.device_sign_pub;
        let held = self.stored_pq_cert(&dev, now_ms)?;
        let cert = match &held {
            Some(h) if h.cert.replaces(known) => {
                self.store_cert(&h.cert)?;
                &h.cert
            }
            _ => known,
        };
        let claim: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT claim FROM pq_claims WHERE device_sign = ?1", params![&dev[..]], |r| r.get(0))
            .optional()?;
        let claim_key = claim.and_then(|c| DeviceClaim::verify(&c).ok()).map(|c| c.device_mldsa_pub);
        let mine =
            if dev == self.dev.sign_public() { Some(self.pq_sign.public().to_vec()) } else { claim_key };
        if let Some(h) = &held
            && h.cert == *cert
            && (mine.is_none() || h.device_mldsa_pub == mine)
        {
            return Ok(h.clone());
        }
        // Kept whatever the clocks say: a record made here but not kept would be made again, and
        // sent again, every round.
        let r = PqCert::make(&self.root, cert, mine.as_deref(), now_ms)?;
        self.keep_pq_cert(&r)?;
        self.pin_device_key(&r)?;
        Ok(r)
    }

    /// Sends the attestations of our devices (each alone in a note) to our other devices and to
    /// every approved contact, again whenever their devices or ours change. Every envelope this
    /// device seals already carries `sender_pq_sig`. Returns true when something was sent.
    pub fn announce_pq_sig(&mut self, now_ms: i64) -> Result<bool> {
        let me = self.root();
        let mut own = self.devices_of(&me, now_ms)?;
        own.sort_by_key(|c| c.device_sign_pub);
        let records: Vec<PqCert> =
            own.iter().map(|c| self.own_attestation(c, now_ms)).collect::<Result<_>>()?;
        for r in &records {
            self.release_held(&r.cert.device_sign_pub, now_ms)?;
        }
        let stamp: String = records
            .iter()
            .map(|r| format!("{}:{}", hex::encode(&r.cert.device_sign_pub[..8]), r.issued_at_ms))
            .collect::<Vec<_>>()
            .join(",");
        let mut sent = false;
        let mut targets = self.approved_roots()?;
        targets.push(me);
        for root in targets {
            let theirs = if root == me { String::new() } else { self.device_set_fp(&root, now_ms)? };
            let fp = format!("{stamp}|{theirs}");
            let key = format!("{META_SENT}{}", hex::encode(root));
            if self.store.meta(&key)?.as_deref() == Some(fp.as_bytes()) {
                continue;
            }
            if root != me && self.devices_of(&root, now_ms)?.is_empty() {
                // Every device we know of theirs has expired: wait for a new certificate.
                continue;
            }
            if root == me && own.len() < 2 {
                // Nobody to tell yet: wait for a second device.
                continue;
            }
            for r in &records {
                let body = Body::note(|b| b.pq_cert = Some(hex::encode(&r.raw)));
                if root == me {
                    self.send_own(&body, now_ms)?;
                } else {
                    self.send(&root, Kind::Edit, &body, false, now_ms)?;
                }
            }
            sent = true;
            self.store.set_meta(&key, fp.as_bytes())?;
        }
        self.store.db.execute("DELETE FROM pq_held WHERE stored_ms < ?1", params![now_ms - HOLD_MS])?;
        Ok(sent)
    }

    /// How many of a person's devices have a pinned ML-DSA key (they sign every envelope).
    pub fn pq_signing_devices(&self, root: &PublicKey, now_ms: i64) -> Result<u32> {
        let devs = self.devices_of(root, now_ms)?;
        let mut n = 0;
        for d in devs {
            let k: Option<i64> = self
                .store
                .db
                .query_row(
                    "SELECT 1 FROM pq_dev_keys WHERE device_sign = ?1",
                    params![&d.device_sign_pub[..]],
                    |r| r.get(0),
                )
                .optional()?;
            n += u32::from(k.is_some());
        }
        Ok(n)
    }

    /// This device's ML-DSA key, to sign what it seals.
    pub(crate) fn pq_signer(&self) -> &MlDsaKey {
        &self.pq_sign
    }

    /// Takes the ML-DSA records found in a note. True when the note was one.
    pub(crate) fn take_pq_records(
        &mut self,
        sender: &DeviceCert,
        body: &Body,
        clock_ms: i64,
        now_ms: i64,
    ) -> Result<bool> {
        if let Some(rec) = &body.pq_cert {
            self.take_pq_cert(sender, rec, clock_ms, now_ms)?;
            return Ok(true);
        }
        if let Some(c) = &body.pq_device_claim {
            self.take_pq_claim(sender, c)?;
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use crate::{Core, Store};
    use veasna_proto::identity::{DAY_MS, DeviceCert, DeviceKeys};
    use veasna_proto::link::LinkRequest;
    use veasna_proto::mldsa::PqCert;

    const T0: i64 = 1_767_225_600_000;
    /// One delivery round, as the engine runs them.
    const ROUND: i64 = 30_000;
    const MINUTE: i64 = 60_000;

    fn store() -> Store {
        Store::open(":memory:", &[7; 32]).expect("store")
    }

    /// Hands `to` what `from` queued for it and what `from` left in the account's own mailbox.
    fn carry(from: &mut Core, to: &mut Core, from_now: i64, to_now: i64) {
        for o in from.due(from_now).expect("due") {
            if o.device_sign_pub != to.cert().device_sign_pub {
                continue;
            }
            let ids: Vec<String> = o.envelopes.iter().map(|e| e.id.clone()).collect();
            for e in &o.envelopes {
                to.receive(e, to_now).expect("receive");
            }
            from.delivered(&o.device_sign_pub, &ids).expect("delivered");
        }
        if from.root() == to.root() {
            for e in from.own_mail_due().expect("own mail") {
                to.receive(&e, to_now).expect("receive");
            }
        }
    }

    /// Alice's first device, a second one linked to it, and her contact Bob.
    fn alice_twice_and_bob() -> (Core, Core, Core) {
        let mut one = Core::create(store(), "Alice", T0).expect("one");
        let mut bob = Core::create(store(), "Bob", T0).expect("bob");
        let link = bob.card_link("", &[], T0).expect("link");
        one.add_contact(&link, "", T0).expect("add");
        carry(&mut one, &mut bob, T0 + 1, T0 + 1);
        bob.accept_contact(&one.root(), T0 + 2).expect("accept");
        carry(&mut bob, &mut one, T0 + 3, T0 + 3);
        let keys = DeviceKeys::generate();
        let req = LinkRequest::new(&keys.sign_public(), &keys.enc_public(), "Laptop", "test");
        let grant = one.grant_link(&req, T0 + 4).expect("grant");
        let two = Core::from_link(store(), &grant, keys, T0 + 5).expect("two");
        (one, two, bob)
    }

    /// Signs `dev` a new certificate, as an app that renews them does.
    fn renewed(dev: &Core, seq: u64, issued_ms: i64) -> DeviceCert {
        let c = dev.cert();
        let until = issued_ms + 365 * DAY_MS;
        DeviceCert::issue(&dev.root, c.device_sign_pub, c.device_enc_pub, seq, issued_ms, until)
    }

    /// Every envelope a device has made or taken.
    fn envelopes(c: &Core) -> i64 {
        c.store.db.query_row("SELECT count(*) FROM envelopes", [], |r| r.get(0)).expect("count")
    }

    /// Runs `rounds` delivery rounds on two devices of one account, `ahead` ms apart by their
    /// clocks, and says in which rounds one of them made something to send.
    fn sending_rounds(one: &mut Core, two: &mut Core, ahead: i64, start: i64, rounds: i64) -> Vec<i64> {
        let mut sent = Vec::new();
        for r in 0..rounds {
            let (t1, t2) = (start + ahead + r * ROUND, start + r * ROUND);
            let before = envelopes(one) + envelopes(two);
            for (dev, t) in [(&mut *one, t1), (&mut *two, t2)] {
                dev.announce_self(t).expect("announce");
                dev.sync_contacts(t).expect("contacts");
                dev.announce_pq(t).expect("keys");
                dev.announce_pq_sig(t).expect("attestations");
            }
            if envelopes(one) + envelopes(two) > before {
                sent.push(r);
            }
            carry(one, two, t1 + 1, t2 + 1);
            carry(two, one, t2 + 2, t1 + 2);
        }
        sent
    }

    #[test]
    fn a_renewed_certificate_replaces_the_old_one() {
        let (one, two, bob) = alice_twice_and_bob();
        let old = two.cert().clone();
        let new = renewed(&two, 2, T0 + 1000);
        for c in [&old, &new, &old] {
            one.store_cert(c).expect("own device");
            bob.store_cert(c).expect("contact's device");
        }
        let now = T0 + 2000;
        assert_eq!(one.own_devices(now).expect("own").len(), 2, "each device once");
        for who in [&one, &bob] {
            let kept = who.devices_of(&two.root(), now).expect("devices");
            let same: Vec<_> = kept.iter().filter(|c| c.device_sign_pub == old.device_sign_pub).collect();
            assert_eq!(same, [&new], "one certificate, the newest");
        }
    }

    #[test]
    fn devices_whose_clocks_differ_stop_sending() {
        let (mut one, mut two, _) = alice_twice_and_bob();
        let sent = sending_rounds(&mut one, &mut two, 10 * MINUTE, T0 + MINUTE, 40);
        assert!(sent.iter().all(|r| *r < 4), "still sending in rounds {sent:?}");
    }

    #[test]
    fn a_record_saved_with_a_later_time_is_replaced_once() {
        // As an earlier version left it: another own device's v1 record for this one, dated by a
        // clock that is a day ahead.
        let (_, mut two, _) = alice_twice_and_bob();
        let v1 = PqCert::make(&two.root, two.cert(), None, T0 + DAY_MS).expect("v1");
        two.keep_pq_cert(&v1).expect("saved");
        let me = two.cert().device_sign_pub;
        two.announce_pq_sig(T0 + MINUTE).expect("first");
        let kept = two.stored_pq_cert(&me, T0 + MINUTE).expect("read").expect("held");
        assert!(kept.device_mldsa_pub.is_some(), "its own v2 is kept");
        let made = envelopes(&two);
        for r in 1..10 {
            assert!(!two.announce_pq_sig(T0 + MINUTE + r * ROUND).expect("again"), "round {r}");
        }
        assert_eq!(envelopes(&two), made);
    }

    #[test]
    fn a_device_that_keeps_attesting_an_old_certificate_gets_no_answer() {
        // The other device runs an app that makes a fresh record for the old certificate again
        // and again.
        let (mut one, two, _) = alice_twice_and_bob();
        let third = Core::restore(store(), &one.phrase(), "Alice", T0 + 10).expect("third");
        let new = renewed(&third, 2, T0 + 20);
        one.store_cert(&new).expect("new");
        one.announce_pq_sig(T0 + MINUTE).expect("first");
        let made = envelopes(&one);
        for r in 1..10 {
            let now = T0 + MINUTE + r * ROUND;
            let old = PqCert::make(&two.root, third.cert(), None, now).expect("old");
            one.take_pq_cert(two.cert(), &hex::encode(&old.raw), now, now).expect("take");
            assert!(!one.announce_pq_sig(now).expect("quiet"), "round {r}");
        }
        assert_eq!(envelopes(&one), made);
        let kept = one.known_device(&new.device_sign_pub, T0 + DAY_MS).expect("read");
        assert_eq!(kept.as_ref(), Some(&new));
    }

    #[test]
    fn devices_that_know_different_certificates_agree_and_stop_sending() {
        // A third device renewed its certificate; only device two heard, and it is off now.
        for (seq, ahead) in [(2, 3_000), (2, -3_000), (1, 3_000), (1, -3_000)] {
            let (mut one, mut two, _) = alice_twice_and_bob();
            let third = Core::restore(store(), &one.phrase(), "Alice", T0 + 10).expect("third");
            one.store_cert(third.cert()).expect("old");
            two.store_cert(&renewed(&third, seq, T0 + MINUTE)).expect("new");
            let sent = sending_rounds(&mut one, &mut two, ahead, T0 + 2 * MINUTE, 20);
            assert!(sent.iter().all(|r| *r < 5), "seq {seq}, {ahead} ms: still sending in {sent:?}");
            let id = third.cert().device_sign_pub;
            let now = T0 + 20 * MINUTE;
            let known = |c: &Core| c.known_device(&id, now).expect("read").expect("known").issued_at_ms;
            assert_eq!((known(&one), known(&two)), (T0 + MINUTE, T0 + MINUTE), "both hold the newest");
        }
    }
}
