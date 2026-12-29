//! History between own devices (PROTOCOL §7.2): each side offers the envelope ids it holds per
//! chat, and gets what it lacks, rewrapped for it.

use crate::group_wait::Route;
use crate::{Core, Error, Event, Result, key32};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;
use veasna_proto::body::Body;
use veasna_proto::envelope::{Envelope, Kind, Opened};
use veasna_proto::frames::{BlobWant, MAX_FETCH_BLOBS, SyncChat};
use veasna_proto::identity::{DeviceCert, PublicKey, dm_conv_uid, local_dm_chat_id};

/// What one answer carries at most, in serialized envelope bytes. The rest comes next round.
pub(crate) const MAX_REPLY_BYTES: usize = 12 * 1024 * 1024;

/// From a device whose certificate has ended or that was removed since, take what tells about the
/// past. What speaks for the device today (it invites, answers, or names its keys and
/// abilities) is left out.
///
/// From a removed device also where the person's mail waits and their profile: the device that
/// removes another sends both again (§4.7.1). Nobody does when a certificate has only ended, so
/// then they stay.
pub(crate) fn keep_past_only(body: &mut Body, why: Lapsed) {
    if why == Lapsed::Removed {
        body.mailbox_helper = None;
        body.profile = None;
    }
    body.group_invite = None;
    body.group_invite_reply = None;
    body.device_caps = None;
    body.pq_key = None;
}

/// Why the sender of an old message could no longer write today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lapsed {
    /// Its certificate has ended.
    Ended,
    /// Its account removed it.
    Removed,
}

/// Whether an envelope refused with `e` would be refused every time it came.
fn for_good(e: &Error) -> bool {
    use veasna_proto::Error as P;
    matches!(e, Error::Protocol(P::Expired | P::Revoked | P::BadSignature | P::Malformed(_)))
}

impl Core {
    /// The conversations history sync covers: every approved contact's, by local chat id.
    pub(crate) fn sync_chats(&self) -> Result<Vec<(i64, [u8; 32])>> {
        let me = self.root();
        Ok(self
            .approved_roots()?
            .iter()
            .map(|r| {
                let conv = dm_conv_uid(&me, r);
                (local_dm_chat_id(&conv) as i64, conv)
            })
            .collect())
    }

    /// Envelope ids and times held for one conversation, from `since_ms` on.
    fn held(&self, conv: &[u8; 32], since_ms: i64) -> Result<Vec<(String, i64, usize)>> {
        let mut st = self.store.db.prepare(
            "SELECT env_id, hlc_ms, length(json) FROM envelopes WHERE conv = ?1 AND hlc_ms >= ?2 ORDER BY hlc_ms",
        )?;
        let rows = st.query_map(params![&conv[..], since_ms], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)? as usize))
        })?;
        Ok(rows.filter_map(|r| r.ok()).collect())
    }

    /// Checks an opened envelope's sender against removals. Live, a removed device is refused
    /// whatever the date. In history (§7.2) it is refused from its removal on. Says why the
    /// sender could no longer write today, if so.
    pub(crate) fn lapsed(&self, opened: &Opened, now_ms: i64, history: bool) -> Result<Option<Lapsed>> {
        let cert = &opened.sender_cert;
        let removed_ms = self
            .revocations(&cert.user_root_pub)?
            .iter()
            .filter(|r| r.revokes(cert))
            .map(|r| r.revoked_at_ms)
            .min();
        if removed_ms.is_some_and(|at| !history || opened.hlc_ms >= at) {
            return Err(veasna_proto::Error::Revoked.into());
        }
        let ended = cert.expires_at_ms != 0 && now_ms > cert.expires_at_ms;
        // Only chats with contacts are history. Notes between own devices and group keys never are.
        let me = self.root();
        let chat = opened.kind != Kind::GroupEvent && opened.conv_uid != dm_conv_uid(&me, &me);
        if removed_ms.is_some() && !chat {
            return Err(veasna_proto::Error::Revoked.into());
        }
        if ended && !chat {
            return Err(veasna_proto::Error::Expired.into());
        }
        Ok(match removed_ms {
            Some(_) => Some(Lapsed::Removed),
            None => ended.then_some(Lapsed::Ended),
        })
    }

    /// The offer for `device`: what we hold, and what it gave us that we don't take, so it
    /// doesn't send that again.
    pub fn sync_offer_to(&self, device: &PublicKey, since_ms: i64) -> Result<Vec<SyncChat>> {
        let mut out = self.sync_offer(since_ms)?;
        for (c, (_, conv)) in out.iter_mut().zip(self.sync_chats()?) {
            let mut st = self.store.db.prepare(
                "SELECT env_id, hlc_ms FROM history_skip s WHERE device = ?1 AND conv = ?2 AND hlc_ms >= ?3
                 AND (held = 0 OR EXISTS (SELECT 1 FROM pq_held h WHERE h.env_id = s.env_id))
                 AND NOT EXISTS (SELECT 1 FROM envelopes e WHERE e.env_id = s.env_id)",
            )?;
            let rows = st.query_map(params![&device[..], &conv[..], since_ms], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })?;
            for r in rows {
                let (id, hlc) = r?;
                c.ids.push(id);
                c.hlcs.push(hlc);
            }
        }
        Ok(out)
    }

    /// Whether we were given this envelope before and don't take it (now, or ever).
    pub(crate) fn skipped(&self, env_id: &str) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row(
                "SELECT 1 FROM history_skip s WHERE env_id = ?1
                 AND (held = 0 OR EXISTS (SELECT 1 FROM pq_held h WHERE h.env_id = s.env_id))",
                params![env_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Whether an envelope held for its sender's attestation came as history.
    pub(crate) fn held_from_history(&self, env_id: &str) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM history_skip WHERE env_id = ?1", params![env_id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Remembers that `from` gave us an envelope we don't take: ever, or (`held`) until its
    /// sender's attestation is here.
    pub(crate) fn skip(&self, env: &Envelope, from: &[u8], held: bool) -> Result<()> {
        let conv = hex::decode(&env.conv_uid).unwrap_or_default();
        self.store.db.execute(
            "INSERT INTO history_skip (env_id, device, conv, hlc_ms, held) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(env_id, device) DO UPDATE SET held = ?5",
            params![env.id, from, conv, env.hlc_ms, held],
        )?;
        Ok(())
    }

    pub(crate) fn is_held(&self, env_id: &str) -> Result<bool> {
        Ok(self
            .store
            .db
            .query_row("SELECT 1 FROM pq_held WHERE env_id = ?1", params![env_id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// The offer this device opens a history sync with.
    pub fn sync_offer(&self, since_ms: i64) -> Result<Vec<SyncChat>> {
        let mut out = Vec::new();
        for (chat_id, conv) in self.sync_chats()? {
            let held = self.held(&conv, since_ms)?;
            out.push(SyncChat {
                chat_id,
                ids: held.iter().map(|h| h.0.clone()).collect(),
                hlcs: held.iter().map(|h| h.1).collect(),
            });
        }
        Ok(out)
    }

    /// One stored envelope, rewrapped so `to` (another device of ours) can open it.
    fn envelope_for(&self, env_id: &str, to: &DeviceCert) -> Result<Option<Envelope>> {
        let json: Option<String> = self
            .store
            .db
            .query_row("SELECT json FROM envelopes WHERE env_id = ?1", params![env_id], |r| r.get(0))
            .optional()?;
        let Some(json) = json else { return Ok(None) };
        let mut env = Envelope::from_json(&json)?;
        if env.recipients.is_empty() {
            return Ok(Some(env));
        }
        let ek = self.pq_ek_of_device(&to.device_sign_pub, &to.device_enc_pub)?;
        if env.rewrap(&self.dev, &to.device_enc_pub, ek.as_deref()).is_err() {
            env.rewrap(&self.sync_keys(), &to.device_enc_pub, ek.as_deref())?;
        }
        Ok(Some(env))
    }

    /// Answers another own device's offer: what it lacks (rewrapped for it, oldest first, up to
    /// about 12 MiB) and the ids it holds that this device lacks.
    pub fn sync_answer(
        &self,
        offer: &[SyncChat],
        since_ms: i64,
        to: &DeviceCert,
    ) -> Result<(Vec<Envelope>, Vec<String>)> {
        let (give, want, _) = self.answer_chats(offer, since_ms, to)?;
        Ok((give, want))
    }

    /// [`Core::sync_answer`], and the bytes it takes.
    pub(crate) fn answer_chats(
        &self,
        offer: &[SyncChat],
        since_ms: i64,
        to: &DeviceCert,
    ) -> Result<(Vec<Envelope>, Vec<String>, usize)> {
        if to.user_root_pub != self.root() {
            return Err(crate::Error::NotAllowed);
        }
        let mut give = Vec::new();
        let mut want = Vec::new();
        let mut bytes = 0usize;
        for (chat_id, conv) in self.sync_chats()? {
            let theirs: HashSet<&str> = offer
                .iter()
                .filter(|c| c.chat_id == chat_id)
                .flat_map(|c| c.ids.iter().map(String::as_str))
                .collect();
            let held = self.held(&conv, since_ms)?;
            let mine: HashSet<&str> = held.iter().map(|h| h.0.as_str()).collect();
            for (id, _, len) in &held {
                if !theirs.contains(id.as_str()) && bytes + len <= MAX_REPLY_BYTES {
                    if let Some(env) = self.envelope_for(id, to)? {
                        bytes += len + 200;
                        give.push(env);
                    }
                }
            }
            for id in theirs.iter().filter(|id| !mine.contains(**id)) {
                if !self.skipped(id)? {
                    want.push(id.to_string());
                }
            }
        }
        Ok((give, want, bytes))
    }

    /// The envelopes of the chats with contacts that another own device asked for, rewrapped for it.
    pub fn sync_give(&self, want: &[String], to: &DeviceCert) -> Result<Vec<Envelope>> {
        if to.user_root_pub != self.root() {
            return Err(crate::Error::NotAllowed);
        }
        let mut room = MAX_REPLY_BYTES;
        Ok(self.give_chats(want, to, &mut room)?.0)
    }

    /// Those of `want` that belong to the chats of this section, as far as `room` (bytes) allows,
    /// and whether some were left out for it. Nothing else that is stored here is given: no group
    /// message (§7.2.1), no group event, no note between own devices.
    pub(crate) fn give_chats(
        &self,
        want: &[String],
        to: &DeviceCert,
        room: &mut usize,
    ) -> Result<(Vec<Envelope>, bool)> {
        let chats: HashSet<[u8; 32]> = self.sync_chats()?.into_iter().map(|(_, conv)| conv).collect();
        let mut out = Vec::new();
        for id in want {
            if !self.conv_of_envelope(id)?.is_some_and(|c| chats.contains(&c)) {
                continue;
            }
            let Some(env) = self.envelope_for(id, to)? else { continue };
            let size = env.to_json().len();
            if size > *room {
                return Ok((out, true));
            }
            *room -= size;
            out.push(env);
        }
        Ok((out, false))
    }

    /// The conversation a stored envelope belongs to.
    fn conv_of_envelope(&self, env_id: &str) -> Result<Option<[u8; 32]>> {
        let conv: Option<Vec<u8>> = self
            .store
            .db
            .query_row("SELECT conv FROM envelopes WHERE env_id = ?1", params![env_id], |r| r.get(0))
            .optional()?;
        conv.map(|c| key32(&c)).transpose()
    }

    /// Takes history from another own device (§7.2). Returns how many were new, and their events.
    ///
    /// That device took each of them when it was new, with the checks for live mail. So a message
    /// stays good after its sender's certificate ends or its device is removed, if it was signed
    /// before that. Anything that comes another way goes through [`Core::receive`].
    pub fn take_history(
        &mut self,
        envelopes: &[Envelope],
        from: &DeviceCert,
        now_ms: i64,
    ) -> (u32, Vec<Event>) {
        if from.user_root_pub != self.root()
            || !self.admits(from).unwrap_or(false)
            || self.removed().unwrap_or(true)
        {
            return (0, Vec::new());
        }
        // Group events are never history: the state of a group comes as it is (§7.2.1).
        let mut sorted: Vec<&Envelope> =
            envelopes.iter().filter(|e| e.kind != Kind::GroupEvent.as_str()).collect();
        // Messages before the edits, deletes and reactions that point at them.
        sorted.sort_by_key(|e| e.hlc_ms);
        let mut n = 0;
        let mut events = Vec::new();
        for e in sorted {
            match self.take(e, now_ms, Route { history: true, from: Some(from) }) {
                Ok(Event::Duplicate) => {}
                Ok(Event::Ignored) if self.is_held(&e.id).unwrap_or(false) => {
                    let _ = self.skip(e, &from.device_sign_pub, true);
                }
                // Its key isn't here yet: it isn't a message yet (§4.8.3).
                Ok(Event::Ignored) if self.is_waiting(&e.id).unwrap_or(false) => {}
                Ok(ev) => {
                    n += 1;
                    events.push(ev);
                }
                Err(err) => {
                    tracing::debug!("history {}: {err}", e.id);
                    // A group message is judged only by what doesn't change: its key is here.
                    let group = e.group_epoch.is_some() && !matches!(err, Error::Store(_));
                    if group || for_good(&err) {
                        let _ = self.skip(e, &from.device_sign_pub, false);
                    }
                }
            }
        }
        (n, events)
    }

    /// Files of stored messages this device doesn't hold yet, to ask an own device for.
    pub fn missing_blobs(&self) -> Result<Vec<BlobWant>> {
        self.missing_blobs_of(true)
    }

    /// [`Core::missing_blobs`], without the files of groups unless `groups` (§7.2.1).
    pub(crate) fn missing_blobs_of(&self, groups: bool) -> Result<Vec<BlobWant>> {
        let rows: Vec<String> = {
            let mut st = self.store.db.prepare(
                "SELECT body FROM messages WHERE deleted = 0
                 AND (?1 OR conv NOT IN (SELECT uid FROM groups)) ORDER BY hlc_ms DESC",
            )?;
            st.query_map(params![groups], |r| r.get(0))?.filter_map(|r| r.ok()).collect()
        };
        let mut out: Vec<BlobWant> = Vec::new();
        for body in rows {
            let body = Body::parse(&body);
            // Own devices hand over one-blob files only; a file in parts comes from its sender.
            if crate::file_parts(&body).is_none_or(|p| p.len() != 1) {
                continue;
            }
            let Some(b) = body.blob else { continue };
            if self.has_blob(&b.sha256_hex) || out.iter().any(|w| w.sha256_hex == b.sha256_hex) {
                continue;
            }
            out.push(BlobWant {
                sha256_hex: b.sha256_hex,
                file_key_hex: b.file_key_hex,
                file_name: b.file_name,
            });
            if out.len() >= MAX_FETCH_BLOBS {
                break;
            }
        }
        Ok(out)
    }

    /// True when `device` is another device of this account that we know.
    pub fn is_own_device(&self, device: &[u8; 32], now_ms: i64) -> Result<bool> {
        Ok(self.known_device(&key32(device)?, now_ms)?.is_some_and(|c| {
            c.user_root_pub == self.root() && c.device_sign_pub != self.cert().device_sign_pub
        }))
    }
}
