//! The encrypted SQLite (SQLCipher) store. Internal: no PROTOCOL section.
//!
//! Migrations only move forward. Every table is keyed so that the same envelope arriving by two
//! routes is stored once (ARCHITECTURE.md §4).

use crate::Result;
use rusqlite::{Connection, OptionalExtension, params};

pub(crate) const MIGRATIONS: &[&str] = &[
    // 1: account, devices, contacts, envelopes, messages, outbox
    r#"
    CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
    CREATE TABLE devices (
        device_sign BLOB PRIMARY KEY,
        root BLOB NOT NULL,
        cert BLOB NOT NULL,
        seq INTEGER NOT NULL
    );
    CREATE INDEX devices_root ON devices(root);
    CREATE TABLE revocations (
        root BLOB NOT NULL, device_sign BLOB NOT NULL, raw BLOB NOT NULL,
        PRIMARY KEY (root, device_sign)
    );
    CREATE TABLE contacts (
        root BLOB PRIMARY KEY,
        conv BLOB NOT NULL UNIQUE,
        name TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        hints TEXT NOT NULL DEFAULT '[]',
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE envelopes (
        env_id TEXT PRIMARY KEY,
        conv BLOB NOT NULL,
        hlc_ms INTEGER NOT NULL,
        json TEXT NOT NULL
    );
    CREATE TABLE messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        conv BLOB NOT NULL,
        sender_root BLOB NOT NULL,
        random_id INTEGER NOT NULL,
        env_id TEXT NOT NULL UNIQUE,
        outgoing INTEGER NOT NULL,
        hlc_ms INTEGER NOT NULL,
        text TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        edited INTEGER NOT NULL DEFAULT 0,
        deleted INTEGER NOT NULL DEFAULT 0,
        delivered INTEGER NOT NULL DEFAULT 0,
        UNIQUE (sender_root, conv, random_id)
    );
    CREATE INDEX messages_conv ON messages(conv, hlc_ms);
    CREATE TABLE reactions (
        target_env_id TEXT NOT NULL, sender_root BLOB NOT NULL, emoji TEXT NOT NULL, hlc_ms INTEGER NOT NULL,
        PRIMARY KEY (target_env_id, sender_root)
    );
    CREATE TABLE outbox (
        env_id TEXT NOT NULL,
        device_sign BLOB NOT NULL,
        root BLOB NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        next_at_ms INTEGER NOT NULL DEFAULT 0,
        expires_at_ms INTEGER NOT NULL,
        PRIMARY KEY (env_id, device_sign)
    );
    "#,
    // 2: encrypted file blobs (PROTOCOL §5), addressed by sha256 of the blob
    r#"
    CREATE TABLE blobs (
        sha256 TEXT PRIMARY KEY,
        data BLOB NOT NULL,
        stored_ms INTEGER NOT NULL
    );
    "#,
    // 3: contacts' relay mailboxes and the passes they gave us (PROTOCOL §9.3)
    r#"
    CREATE TABLE contact_mailboxes (
        root BLOB PRIMARY KEY,
        mailboxes TEXT NOT NULL,
        pass_seed BLOB NOT NULL,
        updated_ms INTEGER NOT NULL
    );
    "#,
    // 4: read marks (PROTOCOL §4.5), profiles (§4.6), honour badges (§2.6), score stamps (§2.7)
    r#"
    ALTER TABLE messages ADD COLUMN read INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN their_read_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN my_read_ms INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE profiles (
        root BLOB PRIMARY KEY,
        display_name TEXT NOT NULL,
        avatar TEXT,
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE avatar_envs (env_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL);
    CREATE TABLE honour (raw BLOB PRIMARY KEY, subject BLOB NOT NULL, issued_ms INTEGER NOT NULL);
    CREATE INDEX honour_subject ON honour(subject);
    CREATE TABLE stamps (subject BLOB PRIMARY KEY, raw BLOB NOT NULL, issued_ms INTEGER NOT NULL);
    "#,
    // 5: own devices (PROTOCOL §7): what this device left in its own relay mailbox, and when a
    // contact entry last changed for own-device sync
    r#"
    CREATE TABLE own_mail (env_id TEXT PRIMARY KEY, put_ms INTEGER NOT NULL DEFAULT 0);
    ALTER TABLE contacts ADD COLUMN sync_ms INTEGER NOT NULL DEFAULT 0;
    "#,
    // 6: endorsements (PROTOCOL §2.7): given and received, and since when a contact is approved
    r#"
    ALTER TABLE contacts ADD COLUMN approved_ms INTEGER NOT NULL DEFAULT 0;
    UPDATE contacts SET approved_ms = updated_ms WHERE state = 'approved';
    CREATE TABLE endorsements (
        endorser BLOB NOT NULL,
        subject BLOB NOT NULL,
        raw BLOB NOT NULL,
        issued_ms INTEGER NOT NULL,
        PRIMARY KEY (endorser, subject)
    );
    "#,
    // 7: people unblocked here, so the other own devices unblock them too (PROTOCOL §7.1)
    r#"
    CREATE TABLE unblocked (root BLOB PRIMARY KEY, at_ms INTEGER NOT NULL);
    "#,
    // 8: name certificates with witnesses, names we witnessed, records for the relays (§2.7.3)
    r#"
    CREATE TABLE name_certs (
        holder BLOB PRIMARY KEY,
        cert BLOB NOT NULL,
        witnesses TEXT NOT NULL DEFAULT '[]',
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE witnessed (
        holder BLOB NOT NULL,
        cert_sha BLOB NOT NULL,
        at_ms INTEGER NOT NULL,
        PRIMARY KEY (holder, cert_sha)
    );
    CREATE TABLE rep_pending (rec BLOB PRIMARY KEY, extra BLOB NOT NULL, added_ms INTEGER NOT NULL);
    "#,
    // 9: voice messages someone played (§5.1)
    r#"
    ALTER TABLE messages ADD COLUMN listened INTEGER NOT NULL DEFAULT 0;
    "#,
    // 10: devices' ML-KEM key records (§2.4). Rows are never dropped: a device that once had one
    // keeps getting hybrid wraps (pinning).
    r#"
    CREATE TABLE pq_keys (
        device_sign BLOB PRIMARY KEY,
        root BLOB NOT NULL,
        enc_pub BLOB NOT NULL,
        record BLOB NOT NULL,
        issued_at_ms INTEGER NOT NULL
    );
    CREATE INDEX pq_keys_enc ON pq_keys (enc_pub);
    "#,
    // 11: P2P groups (§4.8): the group, every epoch's key, envelopes waiting for their key, and
    // the names members put on their group messages.
    r#"
    CREATE TABLE groups (
        uid BLOB PRIMARY KEY,
        title TEXT NOT NULL DEFAULT '',
        epoch INTEGER NOT NULL,
        members TEXT NOT NULL,
        left INTEGER NOT NULL DEFAULT 0,
        my_read_ms INTEGER NOT NULL DEFAULT 0,
        created_ms INTEGER NOT NULL,
        updated_ms INTEGER NOT NULL
    );
    CREATE TABLE group_keys (uid BLOB NOT NULL, epoch INTEGER NOT NULL, key BLOB NOT NULL, PRIMARY KEY (uid, epoch));
    CREATE TABLE group_waiting (
        env_id TEXT PRIMARY KEY, uid BLOB NOT NULL, epoch INTEGER NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL
    );
    CREATE TABLE group_names (root BLOB PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE group_relays (device_sign BLOB PRIMARY KEY, relays TEXT NOT NULL);
    "#,
    // 12: ML-DSA signatures (§2.4.1): pinned root keys (with the last device row known at the
    // pin), device attestations, pinned device keys, own devices' claims, and envelopes held
    // until their device's attestation arrives.
    r#"
    CREATE TABLE pq_roots (root BLOB PRIMARY KEY, mldsa BLOB NOT NULL, devices_upto INTEGER NOT NULL);
    CREATE TABLE pq_certs (
        device_sign BLOB PRIMARY KEY, root BLOB NOT NULL, record BLOB NOT NULL, issued_at_ms INTEGER NOT NULL
    );
    CREATE TABLE pq_dev_keys (
        device_sign BLOB PRIMARY KEY, root BLOB NOT NULL, mldsa BLOB NOT NULL, since_ms INTEGER NOT NULL
    );
    CREATE TABLE pq_claims (device_sign BLOB PRIMARY KEY, claim BLOB NOT NULL);
    CREATE TABLE pq_held (
        env_id TEXT PRIMARY KEY, device_sign BLOB NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL
    );
    "#,
    // 13: relays this device is an admin of (§9.7). No secret is kept: the device's endpoint key
    // is the credential.
    r#"
    CREATE TABLE relay_admin (
        relay_url TEXT PRIMARY KEY,
        relay_id BLOB NOT NULL,
        label TEXT NOT NULL,
        added_ms INTEGER NOT NULL,
        version TEXT NOT NULL DEFAULT ''
    );
    "#,
    // 14: relay admin access on every own device (§9.7.1): which own device was invited to
    // which relay, and invites waiting for this device to redeem them.
    r#"
    CREATE TABLE relay_admin_share (
        relay_url TEXT NOT NULL,
        device BLOB NOT NULL,
        invited_ms INTEGER NOT NULL DEFAULT 0,
        done INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (relay_url, device)
    );
    CREATE TABLE relay_admin_inbox (
        link TEXT PRIMARY KEY,
        relay_url TEXT NOT NULL,
        received_ms INTEGER NOT NULL
    );
    "#,
    // 15: back-off for own-device relay admin invites (§9.7.1): invites sent so far.
    r#"
    ALTER TABLE relay_admin_share ADD COLUMN tries INTEGER NOT NULL DEFAULT 0;
    "#,
    // 16: a message with a file that went to a relay mailbox stays queued for direct pushes (§9.4).
    r#"
    ALTER TABLE outbox ADD COLUMN mailed INTEGER NOT NULL DEFAULT 0;
    "#,
    // 17: local pinned messages per chat (not on the wire).
    r#"
    CREATE TABLE IF NOT EXISTS pinned_messages (
        conv BLOB NOT NULL,
        message_id INTEGER NOT NULL,
        pinned_ms INTEGER NOT NULL,
        PRIMARY KEY (conv, message_id)
    );
    CREATE INDEX IF NOT EXISTS pinned_conv ON pinned_messages(conv, pinned_ms);
    "#,
    // 18: pins that follow the account's devices (§7.4): keyed by conversation, author root and
    // the message's random_id, with the (clock, dev) that set them; an unpin stays as a tombstone.
    // The local pins of 17 are converted once (dev = this device's signing key, read from its
    // certificate: bytes 48..80, §2.2) and marked to send; rows whose message is gone or deleted
    // are dropped and counted. The old table is kept, empty.
    r#"
    CREATE TABLE IF NOT EXISTS own_pins (
        conv BLOB NOT NULL,
        author BLOB NOT NULL,
        random_id INTEGER NOT NULL,
        pinned INTEGER NOT NULL,
        clock INTEGER NOT NULL,
        dev BLOB NOT NULL,
        to_send INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (conv, author, random_id)
    );
    CREATE INDEX IF NOT EXISTS own_pins_shown ON own_pins(conv, pinned, clock);
    CREATE TABLE IF NOT EXISTS own_pins_answered (device BLOB PRIMARY KEY, at_ms INTEGER NOT NULL);
    INSERT INTO meta (k, v) SELECT 'own_pins_dropped', CAST(CAST(count(*) AS TEXT) AS BLOB) FROM pinned_messages p
        WHERE NOT EXISTS (SELECT 1 FROM messages m WHERE m.id = p.message_id AND m.conv = p.conv AND m.deleted = 0)
        ON CONFLICT(k) DO UPDATE
        SET v = CAST(CAST(CAST(v AS TEXT) + CAST(excluded.v AS TEXT) AS TEXT) AS BLOB);
    INSERT OR IGNORE INTO own_pins (conv, author, random_id, pinned, clock, dev, to_send)
        SELECT p.conv, m.sender_root, m.random_id, 1, p.pinned_ms,
               coalesce((SELECT substr(v, 49, 32) FROM meta WHERE k = 'cert'), zeroblob(32)), 1
        FROM pinned_messages p JOIN messages m ON m.id = p.message_id AND m.conv = p.conv
        WHERE m.deleted = 0;
    DELETE FROM pinned_messages;
    "#,
    // 19: group admins (§4.8.7), invites (§4.8.8), removal (§4.8.9) and device capabilities
    // (§4.8.10): the admins of the newest epoch and who claimed it, invites sent and received,
    // healing rekeys waiting to go, and what each device's app supports.
    r#"
    ALTER TABLE groups ADD COLUMN admins TEXT NOT NULL DEFAULT '[]';
    ALTER TABLE groups ADD COLUMN claim_by BLOB;
    ALTER TABLE groups ADD COLUMN removed INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN notice TEXT NOT NULL DEFAULT '';
    CREATE TABLE group_invites_out (
        invite_id BLOB PRIMARY KEY, uid BLOB NOT NULL, root BLOB NOT NULL, dev BLOB NOT NULL,
        sent_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 1,
        next_ms INTEGER NOT NULL, answered INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE group_invites_in (
        uid BLOB PRIMARY KEY, invite_id BLOB NOT NULL, from_root BLOB NOT NULL, title TEXT NOT NULL,
        members TEXT NOT NULL, admins TEXT NOT NULL, received_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL
    );
    CREATE TABLE group_invites_closed (invite_id BLOB PRIMARY KEY, closed_ms INTEGER NOT NULL);
    CREATE TABLE group_heals (
        uid BLOB NOT NULL, epoch INTEGER NOT NULL, due_ms INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (uid, epoch)
    );
    CREATE TABLE device_caps (device_sign BLOB PRIMARY KEY, root BLOB NOT NULL, caps TEXT NOT NULL, hlc_ms INTEGER NOT NULL);
    CREATE TABLE caps_sent_group (uid BLOB PRIMARY KEY, epoch INTEGER NOT NULL, at_ms INTEGER NOT NULL);
    CREATE TABLE caps_sent_contact (root BLOB PRIMARY KEY, devices INTEGER NOT NULL, caps TEXT NOT NULL);
    "#,
    // 20: admins v2 (§4.8.7, §4.8.7.1, §4.8.7.2): who set the state held for the newest epoch and the
    // state before it, the admins a takeover put aside, when each healing rekey went (3 per group a
    // day), and when each root was last heard from (signed time), for the takeover wait.
    r#"
    ALTER TABLE groups ADD COLUMN by_root BLOB;
    ALTER TABLE groups ADD COLUMN before TEXT NOT NULL DEFAULT '';
    ALTER TABLE groups ADD COLUMN displaced TEXT NOT NULL DEFAULT '[]';
    UPDATE groups SET by_root = claim_by;
    ALTER TABLE group_heals ADD COLUMN sent_ms INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE heard (root BLOB PRIMARY KEY, hlc_ms INTEGER NOT NULL);
    "#,
    // 21: the owner (§4.8.7, §4.8.7.1) replaces takeovers: the owner, the order of joining, an owner
    // the members replaced and when, this device's asks as successor (one per group a day), and the
    // signed votes for an ask. `displaced` is no longer read.
    r#"
    ALTER TABLE groups ADD COLUMN owner BLOB;
    ALTER TABLE groups ADD COLUMN ord TEXT NOT NULL DEFAULT '[]';
    ALTER TABLE groups ADD COLUMN prev_owner BLOB;
    ALTER TABLE groups ADD COLUMN succeeded_ms INTEGER NOT NULL DEFAULT 0;
    UPDATE groups SET displaced = '[]';
    CREATE TABLE group_asks (uid BLOB PRIMARY KEY, owner BLOB NOT NULL, at_ms INTEGER NOT NULL);
    CREATE TABLE group_votes (
        uid BLOB NOT NULL, at_ms INTEGER NOT NULL, root BLOB NOT NULL, owner BLOB NOT NULL,
        successor BLOB NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL,
        PRIMARY KEY (uid, at_ms, root)
    );
    "#,
    // 22: chat notification mutes (§7.1.2), per chat id of §7.1.1; `here`: changed on this device
    // (not taken from another one).
    r#"
    CREATE TABLE mutes (
        chat_id INTEGER PRIMARY KEY, until_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL,
        here INTEGER NOT NULL DEFAULT 1
    );
    "#,
    // 23: history an own device gave us that we didn't take (§7.2), so it isn't sent every round:
    // refused for good, or (`held`) waiting in pq_held for its sender's attestation.
    r#"
    CREATE TABLE history_skip (
        env_id TEXT NOT NULL, device BLOB NOT NULL, conv BLOB NOT NULL, hlc_ms INTEGER NOT NULL,
        held INTEGER NOT NULL, PRIMARY KEY (env_id, device)
    );
    "#,
    // 24: which device was told of which revocation (§4.7.1), and in which envelope. Empty at
    // first, so everyone is told once more: devices linked before this catch up.
    r#"
    CREATE TABLE revocation_told (
        device BLOB NOT NULL, root BLOB NOT NULL, revoked BLOB NOT NULL, env_id TEXT NOT NULL,
        PRIMARY KEY (device, root, revoked)
    );
    "#,
    // 25: edits, deletes and reactions that came before their message (§4.5), and when the shown
    // edit was signed (`edited_by`: its envelope), so an older one can't replace it.
    r#"
    CREATE TABLE early_changes (
        env_id TEXT PRIMARY KEY, conv BLOB NOT NULL, target TEXT NOT NULL, sender BLOB NOT NULL,
        kind INTEGER NOT NULL, hlc_ms INTEGER NOT NULL, value TEXT NOT NULL,
        bytes INTEGER NOT NULL, stored_ms INTEGER NOT NULL
    );
    CREATE INDEX early_changes_target ON early_changes(conv, target);
    ALTER TABLE messages ADD COLUMN edited_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE messages ADD COLUMN edited_by TEXT NOT NULL DEFAULT '';
    "#,
    // 26: mail that came before its contact did (§7.1), by the conversation it waits for.
    r#"
    CREATE TABLE contact_waiting (
        env_id TEXT PRIMARY KEY, conv BLOB NOT NULL, sender BLOB NOT NULL, hlc_ms INTEGER NOT NULL,
        json TEXT NOT NULL, bytes INTEGER NOT NULL, stored_ms INTEGER NOT NULL
    );
    CREATE INDEX contact_waiting_conv ON contact_waiting(conv);
    "#,
    // 27: text typed but not sent, by chat (a contact's root or a group's id). Never sent anywhere.
    r#"
    CREATE TABLE drafts (chat BLOB PRIMARY KEY, text TEXT NOT NULL);
    "#,
    // 28: groups for the account's other devices (§7.2.1). The epoch of a stored group message, so
    // they can be listed without opening them; what waits for a key by size and by the device that
    // brought it; per own device, whether it takes groups and the last complete round with it;
    // a count that moves with every change of a group; groups taken from an own device
    // (`handed`), and the members' devices that heard of this device because of them (§4.8.6).
    r#"
    ALTER TABLE envelopes ADD COLUMN group_epoch INTEGER;
    UPDATE envelopes SET group_epoch = json_extract(json, '$.group_epoch')
        WHERE json_valid(json) AND conv IN (SELECT uid FROM groups);
    CREATE INDEX envelopes_group ON envelopes(conv, hlc_ms, env_id, group_epoch)
        WHERE group_epoch IS NOT NULL;
    ALTER TABLE group_waiting ADD COLUMN hlc_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE group_waiting ADD COLUMN bytes INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE group_waiting ADD COLUMN device BLOB NOT NULL DEFAULT x'';
    ALTER TABLE group_waiting ADD COLUMN stranger INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE group_waiting ADD COLUMN history INTEGER NOT NULL DEFAULT 0;
    UPDATE group_waiting SET bytes = length(json),
        hlc_ms = coalesce(CASE WHEN json_valid(json) THEN json_extract(json, '$.hlc_ms') END, 0);
    CREATE INDEX group_waiting_size ON group_waiting(uid, epoch, stranger, device, bytes);
    CREATE INDEX history_skip_conv ON history_skip(conv, hlc_ms);
    ALTER TABLE groups ADD COLUMN handed INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE group_told (device BLOB PRIMARY KEY, told_ms INTEGER NOT NULL);
    CREATE TABLE group_sync (
        device BLOB PRIMARY KEY, takes INTEGER NOT NULL, stamp INTEGER NOT NULL DEFAULT -1,
        done_ms INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE group_change (id INTEGER PRIMARY KEY, n INTEGER NOT NULL);
    INSERT INTO group_change (id, n) VALUES (1, 0);
    CREATE TRIGGER group_change_key AFTER INSERT ON group_keys BEGIN
        UPDATE group_change SET n = n + 1 WHERE id = 1;
    END;
    CREATE TRIGGER group_change_new AFTER INSERT ON groups BEGIN
        UPDATE group_change SET n = n + 1 WHERE id = 1;
    END;
    CREATE TRIGGER group_change_state AFTER UPDATE ON groups
    WHEN NEW.epoch != OLD.epoch OR NEW.left != OLD.left OR NEW.my_read_ms != OLD.my_read_ms BEGIN
        UPDATE group_change SET n = n + 1 WHERE id = 1;
    END;
    CREATE TRIGGER group_change_message AFTER INSERT ON envelopes
    WHEN json_valid(NEW.json) AND json_extract(NEW.json, '$.group_epoch') IS NOT NULL BEGIN
        UPDATE envelopes SET group_epoch = json_extract(NEW.json, '$.group_epoch') WHERE env_id = NEW.env_id;
        UPDATE group_change SET n = n + 1 WHERE id = 1;
    END;
    "#,
    // 29: read marks of groups for the other own devices (§7.2.2): how far a group was read on this
    // device and when, and how far the notes sent so far say.
    r#"
    ALTER TABLE groups ADD COLUMN read_here_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN read_at_ms INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN read_sent_ms INTEGER NOT NULL DEFAULT 0;
    "#,
    // 30: which own devices may have groups (§7.2.3). Approvals by the device that gave them; without
    // a signature: that device only said that our groups don't wait there. And per own device
    // whether it waits, and when the app was told to ask about it.
    r#"
    CREATE TABLE group_ok (
        device BLOB NOT NULL, by_device BLOB NOT NULL, at_ms INTEGER NOT NULL,
        start INTEGER NOT NULL DEFAULT 0, sig BLOB, PRIMARY KEY (device, by_device)
    );
    CREATE TABLE group_ask (
        device BLOB PRIMARY KEY, state INTEGER NOT NULL, since_ms INTEGER NOT NULL,
        asked_ms INTEGER NOT NULL DEFAULT 0
    );
    CREATE TRIGGER group_change_ok AFTER INSERT ON group_ok WHEN NEW.sig IS NOT NULL BEGIN
        UPDATE group_change SET n = n + 1 WHERE id = 1;
    END;
    CREATE TRIGGER group_change_ok_again AFTER UPDATE ON group_ok WHEN NEW.sig IS NOT NULL BEGIN
        UPDATE group_change SET n = n + 1 WHERE id = 1;
    END;
    "#,
    // 31: own devices that aren't on this one's list (§7.2.2): the groups whose key each of them is known to
    // hold (it gave state and key, or proved it), and how far it was told they were read here. Leaving a
    // group ends it.
    r#"
    CREATE TABLE group_shared (
        uid BLOB NOT NULL, device BLOB NOT NULL, sent_ms INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (uid, device)
    );
    CREATE TRIGGER group_shared_left AFTER UPDATE ON groups WHEN NEW.left != 0 AND OLD.left = 0 BEGIN
        DELETE FROM group_shared WHERE uid = NEW.uid;
    END;
    "#,
    // 32: groups from own devices that aren't on this one's list (§7.2.4). What a group's row rests on
    // (`basis`) and whose word it shows; what each such device said, and its keys; the person's answers
    // about devices (`listed`: it was on the list until it was removed); and a new key that a removal still owes (`rekey` 1; 2: only if a state that waits is
    // taken). `used`: the highest epoch this device handed out. `hidden`: left here after a no. `past`: up
    // to which epoch of ours what a device said stays the later one. `group_dropped`: whose word made room
    // for another's. `group_left_out`: own devices that got no new key of a group while the person was
    // asked about them, or after a no. `group_events_waiting`: what members changed that rests on a state
    // that waits; it is due again (`tried` 0) after an answer, or when a state or a contact changed. A
    // message that no key opened is tried again only after a key or the people changed (`tried`).
    r#"
    ALTER TABLE groups ADD COLUMN basis INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN given_by BLOB;
    ALTER TABLE groups ADD COLUMN rekey INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN used INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE groups ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE group_offers (
        uid BLOB NOT NULL, giver BLOB NOT NULL, epoch INTEGER NOT NULL, state TEXT NOT NULL,
        by_root BLOB, before TEXT NOT NULL DEFAULT '', names TEXT NOT NULL DEFAULT '[]',
        relays TEXT NOT NULL DEFAULT '[]', left INTEGER NOT NULL DEFAULT 0, first_ms INTEGER NOT NULL,
        past INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (uid, giver)
    );
    CREATE TABLE group_offer_keys (
        uid BLOB NOT NULL, giver BLOB NOT NULL, epoch INTEGER NOT NULL, key BLOB NOT NULL,
        PRIMARY KEY (uid, giver, epoch)
    );
    CREATE INDEX group_offer_keys_epoch ON group_offer_keys(uid, epoch);
    CREATE TABLE group_said (
        device BLOB PRIMARY KEY, answer INTEGER NOT NULL, listed INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE group_dropped (uid BLOB NOT NULL, giver BLOB NOT NULL, PRIMARY KEY (uid, giver));
    CREATE TABLE group_left_out (uid BLOB NOT NULL, device BLOB NOT NULL, PRIMARY KEY (uid, device));
    CREATE TABLE group_events_waiting (
        env_id TEXT PRIMARY KEY, uid BLOB NOT NULL, epoch INTEGER NOT NULL, sender BLOB NOT NULL,
        hlc_ms INTEGER NOT NULL, body TEXT NOT NULL, json TEXT NOT NULL, stored_ms INTEGER NOT NULL,
        tried INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX group_events_waiting_uid ON group_events_waiting(uid, epoch);
    CREATE TRIGGER group_event_try_state AFTER UPDATE ON groups
    WHEN NEW.epoch != OLD.epoch OR NEW.members != OLD.members OR NEW.basis != OLD.basis
        OR NEW.left != OLD.left BEGIN
        UPDATE group_events_waiting SET tried = 0 WHERE uid = NEW.uid;
    END;
    CREATE TRIGGER group_event_try_offer AFTER UPDATE ON group_offers WHEN NEW.state != OLD.state BEGIN
        UPDATE group_events_waiting SET tried = 0 WHERE uid = NEW.uid;
    END;
    CREATE TRIGGER group_event_try_settled AFTER DELETE ON group_offers BEGIN
        UPDATE group_events_waiting SET tried = 0 WHERE uid = OLD.uid;
    END;
    CREATE TRIGGER group_event_try_answer AFTER INSERT ON group_said BEGIN
        UPDATE group_events_waiting SET tried = 0;
    END;
    CREATE TRIGGER group_event_try_other_answer AFTER UPDATE ON group_said BEGIN
        UPDATE group_events_waiting SET tried = 0;
    END;
    CREATE TRIGGER group_event_try_new_contact AFTER INSERT ON contacts BEGIN
        UPDATE group_events_waiting SET tried = 0 WHERE sender = NEW.root;
    END;
    CREATE TRIGGER group_event_try_contact AFTER UPDATE ON contacts WHEN NEW.state != OLD.state BEGIN
        UPDATE group_events_waiting SET tried = 0 WHERE sender = NEW.root;
    END;
    ALTER TABLE group_waiting ADD COLUMN tried INTEGER NOT NULL DEFAULT 0;
    CREATE TRIGGER group_try_key AFTER INSERT ON group_keys BEGIN
        UPDATE group_waiting SET tried = 0 WHERE uid = NEW.uid AND epoch = NEW.epoch;
    END;
    CREATE TRIGGER group_try_offer_key AFTER INSERT ON group_offer_keys BEGIN
        UPDATE group_waiting SET tried = 0 WHERE uid = NEW.uid AND epoch = NEW.epoch;
    END;
    CREATE TRIGGER group_try_people AFTER UPDATE ON groups
    WHEN NEW.members != OLD.members OR NEW.basis != OLD.basis BEGIN
        UPDATE group_waiting SET tried = 0 WHERE uid = NEW.uid;
    END;
    CREATE TRIGGER group_try_offer AFTER UPDATE ON group_offers WHEN NEW.state != OLD.state BEGIN
        UPDATE group_waiting SET tried = 0 WHERE uid = NEW.uid;
    END;
    "#,
    // 33: polls (§4.9). Every vote (`closes` 0) and close (1), by the poll it names, whether the poll is
    // here or not; the envelope itself stays in `envelopes`. For this device's own votes: when the
    // last one went out, and one held back since (`late`: a close came first, so it never goes).
    // Closes to send again after a device was removed. And how far the envelopes from before this
    // version were read for polls: a row while that isn't done. Until then `ballot_new` has the
    // messages with the polls this device made itself.
    r#"
    CREATE TABLE ballot_notes (
        env_id TEXT PRIMARY KEY, conv BLOB NOT NULL, asker BLOB NOT NULL, message_id INTEGER NOT NULL,
        closes INTEGER NOT NULL, sender BLOB NOT NULL, at_ms INTEGER NOT NULL, device BLOB NOT NULL,
        note TEXT NOT NULL
    );
    CREATE INDEX ballot_notes_poll
        ON ballot_notes(conv, asker, message_id, closes, sender, at_ms, env_id);
    CREATE TABLE ballot_mine (
        conv BLOB NOT NULL, asker BLOB NOT NULL, message_id INTEGER NOT NULL,
        sent_ms INTEGER NOT NULL DEFAULT 0, picks TEXT, at_ms INTEGER NOT NULL DEFAULT 0,
        late INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (conv, asker, message_id)
    );
    CREATE TABLE ballot_again (
        conv BLOB NOT NULL, message_id INTEGER NOT NULL, PRIMARY KEY (conv, message_id)
    );
    CREATE TABLE ballot_new (env_id TEXT PRIMARY KEY);
    CREATE TABLE ballot_reading (after_id TEXT NOT NULL);
    INSERT INTO ballot_reading (after_id) SELECT '' WHERE EXISTS (SELECT 1 FROM envelopes);
    "#,
];

/// An open store.
pub struct Store {
    pub(crate) db: Connection,
}

impl Store {
    /// Opens (or creates) the database at `path`, encrypted with the 32-byte `key`, and runs any
    /// pending migrations. `":memory:"` opens a throwaway database for tests.
    pub fn open(path: &str, key: &[u8; 32]) -> Result<Self> {
        let db = Connection::open(path)?;
        let k = zeroize::Zeroizing::new(format!("x'{}'", hex::encode(key)));
        db.pragma_update(None, "key", k.as_str())?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        // Fails here, not later, when the key is wrong.
        db.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
        db.execute_batch("CREATE TABLE IF NOT EXISTS schema (version INTEGER NOT NULL)")?;
        let version: i64 =
            db.query_row("SELECT version FROM schema", [], |r| r.get(0)).optional()?.unwrap_or(0);
        if version == 0 {
            db.execute("INSERT INTO schema (version) VALUES (0)", [])?;
        }
        for (i, m) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(m)?;
            tx.execute("UPDATE schema SET version = ?1", params![i as i64 + 1])?;
            tx.commit()?;
        }
        Ok(Self { db })
    }

    /// Closes the database file. An empty, unencrypted in-memory database takes its place, so a
    /// later call fails with an error instead of reaching SQLCipher.
    pub(crate) fn close(&mut self) -> Result<()> {
        self.db = Connection::open_in_memory()?;
        Ok(())
    }

    pub(crate) fn meta(&self, k: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.db.query_row("SELECT v FROM meta WHERE k = ?1", params![k], |r| r.get(0)).optional()?)
    }

    pub(crate) fn set_meta(&self, k: &str, v: &[u8]) -> Result<()> {
        self.db.execute(
            "INSERT INTO meta (k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = ?2",
            params![k, v],
        )?;
        Ok(())
    }
}
