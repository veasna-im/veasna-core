//! History between own devices (PROTOCOL §7.2 and §7.2.1): carries the messages of
//! [`crate::SyncRound`] over a direct connection.

use super::{
    DIAL_TIMEOUT, NetError, NetResult, Node, STALL_TIMEOUT, io, now_ms, read_frame_steps, read_msg, timed,
    write_msg,
};
use crate::{Event, SyncTaken};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use veasna_proto::frames::{self, Frame, Message};
use veasna_proto::identity::{DeviceCert, PublicKey};

/// The most rounds that follow each other at once. The rest comes with the next sync.
const MAX_ROUNDS: usize = 30;

fn refused(e: crate::Error) -> NetError {
    NetError::Protocol(e.to_string())
}

impl Node {
    /// The answering side: sync_reply, then sync_wanted → ack and fetch_blobs → blobs, until the
    /// dialer closes the stream.
    pub(super) async fn serve_sync(
        &self,
        peer: &DeviceCert,
        mut send: SendStream,
        mut recv: RecvStream,
        offer: Message,
    ) -> NetResult<()> {
        let Message::SyncOffer { chats, since_ms, groups } = offer else {
            return Err(NetError::Protocol("expected sync_offer".into()));
        };
        let answer =
            self.core().sync_respond(&chats, since_ms, groups.as_ref(), peer, now_ms()).map_err(refused)?;
        tracing::debug!(
            "history for {}: giving {}, wanting {}",
            hex::encode(&peer.device_sign_pub[..4]),
            answer.envelopes.len(),
            answer.want.len()
        );
        self.group_events(answer.events);
        let reply =
            Message::SyncReply { envelopes: answer.envelopes, want: answer.want, groups: answer.groups };
        write_msg(&mut send, &reply).await?;
        loop {
            let msg = match tokio::time::timeout(STALL_TIMEOUT, read_msg(&mut recv)).await {
                Ok(Ok(m)) => m,
                // The dialer is done (or gone).
                _ => break,
            };
            match msg {
                Message::SyncWanted { envelopes, groups } => {
                    let taken = self
                        .core()
                        .sync_take_rest(&envelopes, groups.as_ref(), peer, now_ms())
                        .map_err(refused)?;
                    let accepted = taken.count + taken.group_events.len() as u32;
                    write_msg(&mut send, &Message::Ack { accepted }).await?;
                    self.history_events(taken);
                }
                Message::FetchBlobs { blobs } => self.serve_blobs(&mut send, &blobs, peer).await?,
                _ => break,
            }
        }
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
        Ok(())
    }

    async fn serve_blobs(
        &self,
        send: &mut SendStream,
        blobs: &[frames::BlobWant],
        peer: &DeviceCert,
    ) -> NetResult<()> {
        for w in blobs.iter().take(frames::MAX_FETCH_BLOBS) {
            let sha = w.sha256_hex.to_ascii_lowercase();
            if self.is_transfer_cancelled(&sha) {
                continue;
            }
            let data = self.core().sync_blob(&sha, peer, now_ms()).map_err(refused)?;
            if let Some(data) = data {
                self.write_blob_with_progress(send, &sha, &data).await?;
            }
        }
        write_msg(send, &Message::BlobsDone).await
    }

    /// Old messages from an own device are not news: one HistoryAdded instead of an event (and a
    /// notification) for each message. Other events pass on.
    fn history_events(&self, taken: SyncTaken) {
        self.group_events(taken.group_events);
        if taken.count == 0 {
            return;
        }
        for ev in taken.events {
            match ev {
                Event::MessageAdded { .. } | Event::MessageUpdated { .. } | Event::MessagesRead { .. } => {}
                ev => {
                    let _ = self.events.send(ev);
                }
            }
        }
        let _ = self.events.send(Event::HistoryAdded { count: taken.count });
    }

    /// Groups changed: tells the app, and wakes the delivery loop for what is due after it (§4.8.6).
    fn group_events(&self, events: Vec<Event>) {
        if events.is_empty() {
            return;
        }
        for ev in events {
            let _ = self.events.send(ev);
        }
        self.kick();
    }

    /// [`crate::Core::approve_for_groups`], and hands the groups over at once to those devices that can
    /// be reached. The others get them with their next sync.
    pub fn approve_for_groups(self: &Arc<Self>, devices: &[PublicKey]) -> crate::Result<bool> {
        let new = self.core().approve_for_groups(devices, now_ms())?;
        if new {
            self.kick();
            for device in devices.iter().copied() {
                let node = self.clone();
                self.run(async move {
                    if let Err(e) = node.sync_history(&device).await {
                        tracing::debug!("groups for {}: {e}", hex::encode(&device[..4]));
                    }
                });
            }
        }
        Ok(new)
    }

    /// [`crate::Core::answer_group_device`]. After a yes the device gets groups too, once it can be
    /// reached.
    pub fn answer_group_device(self: &Arc<Self>, device: &PublicKey, yes: bool) -> crate::Result<()> {
        let late = {
            let mut core = self.core();
            core.answer_group_device(device, yes, now_ms())?;
            core.take_late()
        };
        for l in late {
            let _ = self.events.send(l.event);
        }
        if !yes {
            return Ok(());
        }
        self.kick();
        let (node, device) = (self.clone(), *device);
        self.run(async move {
            if let Err(e) = node.sync_history(&device).await {
                tracing::debug!("groups with {}: {e}", hex::encode(&device[..4]));
            }
        });
        Ok(())
    }

    /// The dialing side of a history sync with another device of ours: rounds until nothing is
    /// left to take or to give. Returns how many envelopes and files arrived.
    pub async fn sync_history(&self, device: &PublicKey) -> NetResult<(u32, u32)> {
        let (mut got, mut files) = (0, 0);
        for _ in 0..MAX_ROUNDS {
            let (n, f, again) = self.sync_once(device).await?;
            got += n;
            files += f;
            if !again {
                break;
            }
        }
        Ok((got, files))
    }

    /// One round. Also returns whether another one has to follow at once.
    async fn sync_once(&self, device: &PublicKey) -> NetResult<(u32, u32, bool)> {
        let target = self.dial_addr(device)?;
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(target, super::ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
        let (mut send, mut recv) = conn.open_bi().await.map_err(io)?;
        let (cert_hex, my_list, opening) = {
            let c = self.core();
            (
                hex::encode(c.cert().to_bytes()),
                c.signed_relay_list().ok().flatten().unwrap_or_default(),
                c.sync_open(device, now_ms()).map_err(refused)?,
            )
        };
        write_msg(
            &mut send,
            &Message::Hello {
                v: 1,
                cert_hex,
                relay_list: my_list,
                app: self.app.clone(),
                hint: self.my_hint(),
            },
        )
        .await?;
        let mut round = opening.round;
        let offer = Message::SyncOffer { chats: opening.chats, since_ms: 0, groups: opening.groups };
        write_msg(&mut send, &offer).await?;
        let peer = timed(self.own_peer(&conn, &mut recv, device)).await?;
        let Frame::Json(Message::SyncReply { envelopes, want, groups }) = read_frame_steps(&mut recv).await?
        else {
            return Err(NetError::Protocol("expected sync_reply".into()));
        };
        let taken = self
            .core()
            .sync_take_reply(&mut round, &envelopes, groups.as_ref(), &peer, now_ms())
            .map_err(refused)?;
        let got = taken.count;
        self.history_events(taken);
        let rest =
            self.core().sync_rest(&mut round, &want, groups.as_ref(), &peer, now_ms()).map_err(refused)?;
        let mut accepted = 0;
        if let Some((envelopes, groups)) = rest {
            write_msg(&mut send, &Message::SyncWanted { envelopes, groups }).await?;
            let ack = tokio::time::timeout(STALL_TIMEOUT, read_msg(&mut recv)).await;
            let Message::Ack { accepted: n } = ack.map_err(|_| NetError::Timeout)?? else {
                return Err(NetError::Protocol("expected ack".into()));
            };
            accepted = n;
        }
        let again = self.core().sync_done(&round, accepted, device, now_ms()).map_err(refused)?;
        let files = self.fetch_files(&mut send, &mut recv, &peer).await?;
        let _ = send.finish();
        conn.close(0u32.into(), b"done");
        Ok((got, files, again))
    }

    /// Reads `hello_ok` and checks that it is from this device of ours.
    async fn own_peer(
        &self,
        conn: &Connection,
        recv: &mut RecvStream,
        device: &PublicKey,
    ) -> NetResult<DeviceCert> {
        match read_msg(recv).await? {
            Message::HelloOk { cert_hex, relay_list, hint, .. } => {
                self.take_relay_list(&relay_list);
                let c = DeviceCert::verify_hex(&cert_hex, now_ms(), &[])
                    .map_err(|e| NetError::Protocol(e.to_string()))?;
                if c.device_sign_pub != *device
                    || c.user_root_pub != self.core().root()
                    || conn.remote_id().as_bytes() != device
                {
                    return Err(NetError::Protocol("not one of our devices".into()));
                }
                self.note_hint(device, hint.as_ref());
                Ok(c)
            }
            Message::Refused { reason } => Err(NetError::Refused(reason)),
            _ => Err(NetError::Protocol("unexpected reply".into())),
        }
    }

    /// Asks for files of messages held here without their file. Returns how many came.
    async fn fetch_files(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        peer: &DeviceCert,
    ) -> NetResult<u32> {
        let missing: Vec<_> = self
            .core()
            .sync_blobs(peer)
            .unwrap_or_default()
            .into_iter()
            .filter(|w| !self.is_transfer_cancelled(&w.sha256_hex))
            .collect();
        if missing.is_empty() {
            return Ok(0);
        }
        let mut files = 0;
        write_msg(send, &Message::FetchBlobs { blobs: missing }).await?;
        // An app that doesn't do fetch_blobs answers nothing (§7.2).
        while let Ok(Frame::Blob { sha256, bytes }) = self.read_frame_with_progress(recv).await {
            let ready = self.core().store_blob(&hex::encode(sha256), &bytes, now_ms());
            match ready {
                Ok(ready) => {
                    files += 1;
                    for ev in ready {
                        let _ = self.events.send(ev);
                    }
                }
                Err(e) => tracing::debug!("a file from another device of ours: {e}"),
            }
        }
        Ok(files)
    }

    /// Keeps history in step with the account's other devices: each one at start, and every 10
    /// minutes while it can be reached.
    pub(super) async fn history_loop(self: Arc<Self>) {
        let last: Arc<Mutex<HashMap<PublicKey, std::time::Instant>>> = Arc::default();
        tokio::time::sleep(Duration::from_secs(8)).await;
        loop {
            let (devices, me) = {
                let c = self.core();
                (c.devices_of(&c.root(), now_ms()).unwrap_or_default(), c.cert().device_sign_pub)
            };
            // All own devices at once: an offline one never holds up the others.
            let mut round = tokio::task::JoinSet::new();
            for d in devices.into_iter().filter(|d| d.device_sign_pub != me) {
                let dev = d.device_sign_pub;
                let fresh = last
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&dev)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(600));
                if fresh {
                    continue;
                }
                let (node, last) = (self.clone(), last.clone());
                round.spawn(async move {
                    let r = node.sync_history(&dev).await;
                    let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
                    match r {
                        Ok((n, f)) => {
                            tracing::debug!("history with {}: {n} new, {f} files", hex::encode(&dev[..4]));
                            last.insert(dev, std::time::Instant::now());
                        }
                        Err(e) => {
                            tracing::debug!("history with {}: {e}", hex::encode(&dev[..4]));
                            // Not reachable now: try again in 2 minutes, not every round.
                            if let Some(t) = std::time::Instant::now().checked_sub(Duration::from_secs(480)) {
                                last.insert(dev, t);
                            }
                        }
                    }
                });
            }
            while round.join_next().await.is_some() {}
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }
}
