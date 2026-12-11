//! The direct transport: one iroh endpoint per device, the §6.2 exchange, and the delivery
//! loop. PROTOCOL §6.1 and §6.2; ARCHITECTURE.md §5.
//!
//! [`Node`] owns the [`Core`] behind a mutex. The engine stays synchronous; this module does the
//! waiting.

use crate::{Core, Event};
use iroh::endpoint::{Connection, RecvStream, SendStream, presets};
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::{Notify, broadcast};
use veasna_proto::beacon;
use veasna_proto::frames::{self, Frame, Hint, Message};
use veasna_proto::identity::{DeviceCert, PublicKey};
use veasna_proto::mailbox;

/// The ALPN of the direct transport (PROTOCOL §6.1).
pub const ALPN: &[u8] = b"imcloud/p2p/1";
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const BLOB_TIMEOUT: Duration = Duration::from_secs(600);
const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
const TICK: Duration = Duration::from_secs(30);

/// The route words in delivery reports for envelopes that came straight from the sender's device.
pub const VIA_DIRECT: &str = "direct P2P";

/// How the endpoint reaches the world.
#[derive(Clone, Debug, Default)]
pub struct NetConfig {
    /// Relays from the signed relay list (§10), plus any the user added. Empty: no relay at all
    /// (LAN and direct addresses only). Plain public iroh relays are never used by default.
    pub relays: Vec<RelayUrl>,
    /// Bind to this IPv4 address and port (port 0 = any).
    pub bind: Option<SocketAddr>,
    /// The app's version, sent in `hello` (§6.2).
    pub app: String,
    /// Send and listen for LAN beacons (§6.3).
    pub beacon: bool,
    /// Relay mailboxes this account keeps its offline mail in (PROTOCOL §9.2), at most 2. Their
    /// relays are added to `relays`.
    pub mailboxes: Vec<veasna_proto::mailbox::MailboxAddr>,
    /// This device's name in plain words ("Lite on the command line"), shown to contacts in
    /// delivery reports (§4.5). Never an address. Empty: no name.
    pub device_name: String,
}

/// An open connection a device made to us, and the addresses it came from.
type Inbound = (Connection, BTreeSet<TransportAddr>);

/// A running device: the engine, its endpoint and its background tasks.
pub struct Node {
    core: Mutex<Core>,
    endpoint: Endpoint,
    /// Fresh dial hints from `hello` / `hello_ok` and from the app (beacon, tests).
    addrs: Mutex<HashMap<PublicKey, BTreeSet<TransportAddr>>>,
    /// Open connections other devices made to us, with the addresses they came from.
    inbound: Mutex<HashMap<PublicKey, Vec<Inbound>>>,
    /// The passes our mailbox sessions registered last; a change restarts them (§9.2).
    passes_seen: Mutex<Vec<String>>,
    mail_wake: Notify,
    events: broadcast::Sender<Event>,
    kick: Notify,
    app: String,
    device_name: String,
}

/// Why a network step failed. Delivery failures are retried; they never reach the UI as errors.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("bind: {0}")]
    Bind(String),
    #[error("connect: {0}")]
    Connect(String),
    #[error("i/o: {0}")]
    Io(String),
    #[error("refused: {0}")]
    Refused(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("timed out")]
    Timeout,
}

type NetResult<T> = Result<T, NetError>;

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn io<E: std::fmt::Display>(e: E) -> NetError {
    NetError::Io(e.to_string())
}

async fn timed<T>(f: impl std::future::Future<Output = NetResult<T>>) -> NetResult<T> {
    tokio::time::timeout(IO_TIMEOUT, f).await.map_err(|_| NetError::Timeout)?
}

/// Reading or writing a blob frame of up to 100 MiB may take a while on a slow link.
async fn blob_timed<T>(f: impl std::future::Future<Output = NetResult<T>>) -> NetResult<T> {
    tokio::time::timeout(BLOB_TIMEOUT, f).await.map_err(|_| NetError::Timeout)?
}

async fn write_msg(send: &mut SendStream, m: &Message) -> NetResult<()> {
    let bytes = frames::encode_json(m).map_err(|e| NetError::Protocol(e.to_string()))?;
    send.write_all(&bytes).await.map_err(io)
}

async fn read_frame(recv: &mut RecvStream) -> NetResult<Frame> {
    let mut h = [0u8; frames::HEADER];
    recv.read_exact(&mut h).await.map_err(io)?;
    let (t, len) = frames::read_header(&h).map_err(|e| NetError::Protocol(e.to_string()))?;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload).await.map_err(io)?;
    frames::decode_payload(t, payload).map_err(|e| NetError::Protocol(e.to_string()))
}

async fn read_msg(recv: &mut RecvStream) -> NetResult<Message> {
    match read_frame(recv).await? {
        Frame::Json(m) => Ok(m),
        Frame::Blob { .. } => Err(NetError::Protocol("unexpected blob".into())),
    }
}

/// A UDP socket on the beacon port, shared with other apps on this machine, joined to the group.
fn beacon_socket() -> std::io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let (group, port) = beacon::BEACON_ADDR;
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    #[cfg(unix)]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)?;
    s.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    s.join_multicast_v4(&group.into(), &std::net::Ipv4Addr::UNSPECIFIED)?;
    s.set_multicast_loop_v4(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

fn endpoint_id(key: &PublicKey) -> NetResult<iroh::EndpointId> {
    iroh::PublicKey::from_bytes(key).map_err(|e| NetError::Protocol(e.to_string()))
}

impl Node {
    /// Binds the endpoint with the device signing key and starts the accept and delivery loops.
    pub async fn start(core: Core, cfg: NetConfig) -> NetResult<Arc<Self>> {
        let secret = SecretKey::from_bytes(&core.endpoint_secret());
        let mut cfg = cfg;
        let mut own_mailboxes = Vec::new();
        for m in cfg.mailboxes.iter().take(veasna_proto::mailbox::MAX_MAILBOXES) {
            let url: RelayUrl =
                m.relay_url.parse().map_err(|e| NetError::Bind(format!("mailbox relay: {e}")))?;
            let mut id = [0u8; 32];
            hex::decode_to_slice(&m.endpoint_id_hex, &mut id)
                .map_err(|_| NetError::Bind("mailbox endpoint id must be 64 hex".into()))?;
            if !cfg.relays.contains(&url) {
                cfg.relays.push(url.clone());
            }
            own_mailboxes.push((url, id, m.clone()));
        }
        let relay_mode = if cfg.relays.is_empty() {
            RelayMode::Disabled
        } else {
            let map = RelayMap::empty();
            for url in &cfg.relays {
                map.insert(url.clone(), Arc::new(iroh::RelayConfig::new(url.clone(), None)));
            }
            RelayMode::Custom(map)
        };
        let mut b = Endpoint::builder(presets::Minimal)
            .secret_key(secret)
            .relay_mode(relay_mode)
            .alpns(vec![ALPN.to_vec()]);
        if let Some(addr) = cfg.bind {
            b = b.bind_addr(addr).map_err(|e| NetError::Bind(e.to_string()))?;
        }
        let endpoint = b.bind().await.map_err(|e| NetError::Bind(e.to_string()))?;
        let (events, _) = broadcast::channel(256);
        let node = Arc::new(Self {
            core: Mutex::new(core),
            endpoint,
            addrs: Mutex::new(HashMap::new()),
            events,
            kick: Notify::new(),
            app: cfg.app,
            inbound: Mutex::new(HashMap::new()),
            passes_seen: Mutex::new(Vec::new()),
            mail_wake: Notify::new(),
            device_name: cfg.device_name,
        });
        let list: Vec<_> = own_mailboxes.iter().map(|(_, _, m)| m.clone()).collect();
        node.core().set_own_mailboxes(&list, now_ms()).map_err(|e| NetError::Bind(e.to_string()))?;
        tokio::spawn(Self::accept_loop(node.clone()));
        tokio::spawn(Self::delivery_loop(node.clone()));
        for (url, id, _) in own_mailboxes {
            tokio::spawn(Self::mailbox_loop(node.clone(), url, id));
        }
        if cfg.beacon {
            match beacon_socket() {
                Ok(sock) => {
                    let sock = Arc::new(sock);
                    tokio::spawn(Self::beacon_send(node.clone(), sock.clone()));
                    tokio::spawn(Self::beacon_listen(node.clone(), sock));
                }
                Err(e) => tracing::warn!("LAN beacon off: {e}"),
            }
        }
        Ok(node)
    }

    /// The engine. Hold the guard briefly: the network tasks share it.
    pub fn core(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Events for the UI (messages, requests, accepts).
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.events.subscribe()
    }

    /// This device's endpoint id and current addresses.
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// The local sockets the endpoint listens on.
    pub fn bound_sockets(&self) -> Vec<SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// Adds a way to reach a device (from the LAN beacon, a QR code, or a test).
    pub fn add_addr(&self, device: &PublicKey, addr: TransportAddr) {
        self.addrs.lock().unwrap_or_else(|p| p.into_inner()).entry(*device).or_default().insert(addr);
    }

    /// Wakes the delivery loop now (after sending something).
    pub fn kick(&self) {
        self.kick.notify_one();
    }

    /// Stops the endpoint.
    pub async fn shutdown(&self) {
        self.endpoint.close().await;
    }

    fn note_hint(&self, device: &PublicKey, hint: Option<&Hint>) {
        let Some(h) = hint else { return };
        let mut set = BTreeSet::new();
        if let Ok(url) = h.relay.parse::<RelayUrl>() {
            set.insert(TransportAddr::Relay(url));
        }
        for a in h.addrs.iter().take(frames::MAX_HINT_ADDRS) {
            if let Ok(sa) = a.parse::<SocketAddr>() {
                set.insert(TransportAddr::Ip(sa));
            }
        }
        if !set.is_empty() {
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).entry(*device).or_default().extend(set);
        }
    }

    /// The hint we send: our home relay and public addresses only (§6.2, §7.3).
    fn my_hint(&self) -> Option<Hint> {
        let addr = self.endpoint.addr();
        let mut h = Hint::default();
        for a in &addr.addrs {
            match a {
                TransportAddr::Relay(url) if h.relay.is_empty() => h.relay = url.to_string(),
                TransportAddr::Ip(sa)
                    if veasna_proto::card::is_public(&sa.ip()) && h.addrs.len() < frames::MAX_HINT_ADDRS =>
                {
                    h.addrs.push(sa.to_string())
                }
                _ => {}
            }
        }
        (!h.relay.is_empty() || !h.addrs.is_empty()).then_some(h)
    }

    // -----------------------------------------------------------------------------------------
    // LAN beacon (§6.3)

    fn quic_port(&self) -> Option<u16> {
        self.endpoint.bound_sockets().iter().find(|s| s.is_ipv4()).map(|s| s.port())
    }

    async fn beacon_send(self: Arc<Self>, sock: Arc<tokio::net::UdpSocket>) {
        let (group, port) = beacon::BEACON_ADDR;
        let to = SocketAddr::from((group, port));
        loop {
            if let Some(quic) = self.quic_port() {
                let me = self.core().cert().device_sign_pub;
                let _ = sock.send_to(&beacon::packet(&me, now_ms(), quic), to).await;
            }
            tokio::time::sleep(Duration::from_millis(beacon::BEACON_EVERY_MS)).await;
        }
    }

    async fn beacon_listen(self: Arc<Self>, sock: Arc<tokio::net::UdpSocket>) {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else { continue };
            let Some((tag, quic_port)) = beacon::parse(&buf[..n]) else { continue };
            let known = self.core().known_device_keys().unwrap_or_default();
            let now = now_ms();
            if let Some(dev) = known.iter().find(|k| beacon::matches(&tag, k, now)) {
                let addr = TransportAddr::Ip(SocketAddr::new(from.ip(), quic_port));
                let fresh = self
                    .addrs
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .entry(*dev)
                    .or_default()
                    .insert(addr);
                if fresh {
                    let _ = self.core().wake(dev);
                    self.kick();
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Receiving side

    async fn accept_loop(self: Arc<Self>) {
        while let Some(incoming) = self.endpoint.accept().await {
            let node = self.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                if conn.alpn() != ALPN {
                    return;
                }
                node.note_inbound(&conn);
                while let Ok((send, recv)) = conn.accept_bi().await {
                    let node = node.clone();
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        if let Err(e) = node.serve(&conn, send, recv).await {
                            tracing::debug!("serve: {e}");
                        }
                    });
                }
            });
        }
    }

    /// A device that dials in from a new address has restarted: its older connections to us are
    /// dead, and iroh would keep routing our own dials through them until they time out. Close them.
    fn note_inbound(&self, conn: &Connection) {
        let remote: PublicKey = *conn.remote_id().as_bytes();
        let here: BTreeSet<TransportAddr> = conn.paths().iter().map(|p| p.remote_addr().clone()).collect();
        let mut map = self.inbound.lock().unwrap_or_else(|p| p.into_inner());
        let list = map.entry(remote).or_default();
        list.retain(|(c, from)| {
            if c.close_reason().is_some() {
                return false;
            }
            if !here.is_empty() && from.is_disjoint(&here) {
                tracing::debug!(
                    "{}: dialed in from a new address, closing its old connection",
                    hex::encode(&remote[..4])
                );
                c.close(1u32.into(), b"superseded");
                return false;
            }
            true
        });
        list.push((conn.clone(), here));
    }

    async fn serve(&self, conn: &Connection, mut send: SendStream, mut recv: RecvStream) -> NetResult<()> {
        let remote: PublicKey = *conn.remote_id().as_bytes();
        let Message::Hello { cert_hex, hint, .. } = timed(read_msg(&mut recv)).await? else {
            return Err(NetError::Protocol("expected hello".into()));
        };
        let now = now_ms();
        let check = DeviceCert::verify_hex(&cert_hex, now, &[])
            .map_err(|e| e.to_string())
            .and_then(|c| {
                if c.device_sign_pub == remote {
                    Ok(c)
                } else {
                    Err("certificate is not for this connection".into())
                }
            })
            .and_then(|c| match self.core().is_blocked(&c.user_root_pub) {
                Ok(false) => Ok(c),
                _ => Err("blocked".into()),
            });
        let cert = match check {
            Ok(c) => c,
            Err(reason) => {
                let _ = write_msg(&mut send, &Message::Refused { reason: reason.clone() }).await;
                let _ = send.finish();
                return Err(NetError::Refused(reason));
            }
        };
        self.note_hint(&remote, hint.as_ref());
        // A device that reached us can be reached the same way (PROTOCOL §6.4): mail for it goes
        // out even when we never heard its beacon and its card had no address. These are fresh, so
        // they replace what we knew (an app that restarted listens on a new port).
        let fresh: BTreeSet<TransportAddr> = conn.paths().iter().map(|p| p.remote_addr().clone()).collect();
        if !fresh.is_empty() {
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).insert(remote, fresh);
        }
        let mine = hex::encode(self.core().cert().to_bytes());
        write_msg(
            &mut send,
            &Message::HelloOk {
                cert_hex: mine,
                relay_list: String::new(),
                app: self.app.clone(),
                hint: self.my_hint(),
            },
        )
        .await?;
        let envelopes = match timed(read_msg(&mut recv)).await? {
            Message::Push { envelopes } => envelopes,
            _ => return Err(NetError::Protocol("expected push".into())),
        };
        let mut accepted = 0u32;
        let mut events = Vec::new();
        // Messages from a contact that reached this device, for its delivery report (§4.5).
        let mut reached: Vec<(String, i64)> = Vec::new();
        let wanted = {
            let mut core = self.core();
            for env in envelopes.iter().take(frames::MAX_PUSH_ENVELOPES) {
                match core.receive(env, now) {
                    Ok(Event::Duplicate) => {}
                    Ok(ev) => {
                        tracing::debug!("envelope {} kind {}: {ev:?}", env.id, env.kind);
                        if matches!(ev, Event::MessageAdded { .. }) {
                            reached.push((env.id.clone(), env.random_id));
                        }
                        accepted += 1;
                        events.push(ev);
                    }
                    Err(e) => {
                        tracing::debug!("envelope {} from {}: {e}", env.id, hex::encode(cert.user_root_pub))
                    }
                }
            }
            // Files of messages we now hold (only approved senders' messages are stored, so an
            // unapproved sender is asked for nothing).
            core.wanted_blobs(&envelopes).unwrap_or_default()
        };
        write_msg(&mut send, &Message::Need { blobs: wanted.clone() }).await?;
        loop {
            match blob_timed(read_frame(&mut recv)).await? {
                Frame::Json(Message::BlobsDone) => break,
                Frame::Blob { sha256, bytes } => {
                    let sha = hex::encode(sha256);
                    // Keep only what we asked for; the frame decoder already checked the hash.
                    if wanted.contains(&sha) {
                        match self.core().store_blob(&sha, &bytes, now_ms()) {
                            Ok(ready) => events.extend(ready),
                            Err(e) => tracing::debug!("blob {sha}: {e}"),
                        }
                    }
                }
                _ => return Err(NetError::Protocol("expected blobs_done".into())),
            }
        }
        {
            let mut core = self.core();
            if !reached.is_empty() && cert.user_root_pub != core.root() {
                let _ =
                    core.report_delivered(&cert.user_root_pub, &reached, VIA_DIRECT, &self.device_name, now);
            }
            // The device is online: anything waiting for it can go now.
            let _ = core.wake(&remote);
        }
        write_msg(&mut send, &Message::Ack { accepted }).await?;
        let _ = send.finish();
        for ev in events {
            let _ = self.events.send(ev);
        }
        self.kick();
        // Let the ack reach the dialer before the stream is dropped.
        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Sending side

    async fn delivery_loop(self: Arc<Self>) {
        loop {
            // A contact was approved or removed: mailbox sessions register their passes again.
            let passes = self.core().own_passes().unwrap_or_default();
            {
                let mut seen = self.passes_seen.lock().unwrap_or_else(|p| p.into_inner());
                if *seen != passes {
                    *seen = passes;
                    self.mail_wake.notify_waiters();
                }
            }
            let due = self.core().due(now_ms()).unwrap_or_default();
            let mut tasks = Vec::new();
            for out in due {
                let node = self.clone();
                tasks.push(tokio::spawn(async move {
                    let ids: Vec<String> = out.envelopes.iter().map(|e| e.id.clone()).collect();
                    let r = node.push(&out.device_sign_pub, &out.root, out.envelopes).await;
                    let mut core = node.core();
                    match r {
                        Ok(n) => {
                            tracing::debug!(
                                "pushed {} to {}: {n} accepted",
                                ids.len(),
                                hex::encode(out.device_sign_pub)
                            );
                            let _ = core.delivered(&out.device_sign_pub, &ids);
                        }
                        Err(e) => {
                            tracing::debug!("push to {}: {e}", hex::encode(out.device_sign_pub));
                            let _ = core.retry_later(&out.device_sign_pub, &ids, now_ms());
                        }
                    }
                }));
            }
            for t in tasks {
                let _ = t.await;
            }
            let mail = self.core().due_for_mailbox(now_ms()).unwrap_or_default();
            for out in mail {
                let ids: Vec<String> = out.envelopes.iter().map(|e| e.id.clone()).collect();
                match self.put_mail(&out).await {
                    Ok(done) if !done.is_empty() => {
                        tracing::debug!(
                            "{} of {} envelopes left in {}'s mailbox",
                            done.len(),
                            ids.len(),
                            hex::encode(&out.root[..4])
                        );
                        let _ = self.core().mailboxed(&out.root, &done);
                    }
                    Ok(_) => {}
                    Err(e) => tracing::debug!("mailbox put for {}: {e}", hex::encode(&out.root[..4])),
                }
            }
            tokio::select! {
                _ = self.kick.notified() => {}
                _ = tokio::time::sleep(TICK) => {}
            }
        }
    }

    fn dial_addr(&self, device: &PublicKey) -> NetResult<EndpointAddr> {
        let mut addrs: BTreeSet<TransportAddr> =
            self.addrs.lock().unwrap_or_else(|p| p.into_inner()).get(device).cloned().unwrap_or_default();
        if let Ok(Some((relay, ips))) = self.core().card_hint(device) {
            if let Ok(url) = relay.parse::<RelayUrl>() {
                addrs.insert(TransportAddr::Relay(url));
            }
            addrs.extend(ips.into_iter().map(TransportAddr::Ip));
        }
        Ok(EndpointAddr { id: endpoint_id(device)?, addrs })
    }

    /// One §6.2 exchange: hello + push (+ blobs_done) pipelined, then hello_ok, need, ack.
    async fn push(
        &self,
        device: &PublicKey,
        root: &PublicKey,
        envelopes: Vec<veasna_proto::envelope::Envelope>,
    ) -> NetResult<u32> {
        let target = self.dial_addr(device)?;
        tracing::debug!("dial {} at {:?}", hex::encode(&device[..4]), target.addrs);
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(target, ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
        tracing::debug!("connected {}", hex::encode(&device[..4]));
        let (mut send, mut recv) = conn.open_bi().await.map_err(io)?;
        let cert_hex = hex::encode(self.core().cert().to_bytes());
        write_msg(
            &mut send,
            &Message::Hello {
                v: 1,
                cert_hex,
                relay_list: String::new(),
                app: self.app.clone(),
                hint: self.my_hint(),
            },
        )
        .await?;
        // Files these envelopes point at, which the receiver may ask for (§6.2).
        let offered = self.core().blobs_of(&envelopes).unwrap_or_default();
        write_msg(&mut send, &Message::Push { envelopes }).await?;
        if offered.is_empty() {
            write_msg(&mut send, &Message::BlobsDone).await?;
        }
        let result = timed(async {
            match read_msg(&mut recv).await? {
                Message::HelloOk { cert_hex, hint, .. } => {
                    let c = DeviceCert::verify_hex(&cert_hex, now_ms(), &[])
                        .map_err(|e| NetError::Protocol(e.to_string()))?;
                    if c.device_sign_pub != *device
                        || c.user_root_pub != *root
                        || conn.remote_id().as_bytes() != device
                    {
                        return Err(NetError::Protocol("device key mismatch".into()));
                    }
                    self.note_hint(device, hint.as_ref());
                }
                Message::Refused { reason } => return Err(NetError::Refused(reason)),
                _ => return Err(NetError::Protocol("unexpected reply".into())),
            }
            tracing::debug!("hello_ok from {}", hex::encode(&device[..4]));
            let Message::Need { blobs } = read_msg(&mut recv).await? else {
                return Err(NetError::Protocol("expected need".into()));
            };
            Ok(blobs)
        })
        .await;
        let result = match result {
            Ok(need) if !offered.is_empty() => {
                tracing::debug!("need {} of {} offered blobs", need.len(), offered.len());
                // Send at most what was asked, and only blobs of this push.
                for sha in need.iter().map(|h| h.to_ascii_lowercase()).filter(|h| offered.contains(h)) {
                    let data = self.core().blob(&sha).ok().flatten();
                    if let Some(data) = data {
                        let frame =
                            frames::encode_blob(&data).map_err(|e| NetError::Protocol(e.to_string()))?;
                        blob_timed(async { send.write_all(&frame).await.map_err(io) }).await?;
                    }
                }
                write_msg(&mut send, &Message::BlobsDone).await?;
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        let result = match result {
            Err(e) => Err(e),
            Ok(()) => {
                timed(async {
                    match read_msg(&mut recv).await? {
                        Message::Ack { accepted } => Ok(accepted),
                        _ => Err(NetError::Protocol("expected ack".into())),
                    }
                })
                .await
            }
        };
        let _ = send.finish();
        conn.close(0u32.into(), b"done");
        result
    }

    // -----------------------------------------------------------------------------------------
    // Relay mailboxes (PROTOCOL §9)

    /// Opens a session with a relay's own endpoint and agrees on version 2. Returns the stream and
    /// the `welcome` challenge.
    async fn relay_session(&self, url: &RelayUrl, relay_id: &PublicKey) -> NetResult<RelaySessionV2> {
        let target =
            EndpointAddr { id: endpoint_id(relay_id)?, addrs: [TransportAddr::Relay(url.clone())].into() };
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(target, mailbox::RELAY_ALPN))
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
        let (send, recv) = conn.open_bi().await.map_err(io)?;
        let mut s = RelaySession { conn, send, recv, v2: false };
        s.write(&mailbox::Frame::Hello { v: mailbox::MAILBOX_VERSION }).await?;
        match s.read().await? {
            mailbox::Frame::Welcome { v, features, challenge }
                if v >= 2 && features.iter().any(|f| f == "mailbox") =>
            {
                s.v2 = true;
                let mut c = [0u8; 32];
                hex::decode_to_slice(&challenge, &mut c)
                    .map_err(|_| NetError::Protocol("bad challenge".into()))?;
                Ok(s.with_challenge(c))
            }
            mailbox::Frame::Welcome { .. } => Err(NetError::Refused("this relay has no mailbox".into())),
            mailbox::Frame::Error { code, message } => Err(NetError::Refused(format!("{code}: {message}"))),
            _ => Err(NetError::Protocol("expected welcome".into())),
        }
    }

    /// Leaves envelopes in one of a contact's mailboxes (§9.4). Returns the ids now held there.
    async fn put_mail(&self, out: &crate::MailOut) -> NetResult<Vec<String>> {
        let mut last = NetError::Refused("no mailbox".into());
        for m in &out.mailboxes {
            let (Ok(url), Ok(id)) = (m.relay_url.parse::<RelayUrl>(), hex::decode(&m.endpoint_id_hex)) else {
                continue;
            };
            let Ok(id) = <[u8; 32]>::try_from(id) else { continue };
            let pass_pub = hex::encode(mailbox::pass_public(&out.pass_seed));
            let mut done = Vec::new();
            let r: NetResult<()> = async {
                let mut s = self.relay_session(&url, &id).await?;
                for chunk in out.envelopes.chunks(mailbox::MAX_PUT) {
                    let mut envelopes = Vec::new();
                    let mut passes = Vec::new();
                    for e in chunk {
                        let mut env_id = [0u8; 32];
                        if hex::decode_to_slice(&e.id, &mut env_id).is_err() {
                            continue;
                        }
                        let Ok(v) = serde_json::from_str::<serde_json::Value>(&e.to_json()) else { continue };
                        envelopes.push(v);
                        passes.push(mailbox::PutPass {
                            id: e.id.clone(),
                            pass_pub_hex: pass_pub.clone(),
                            sig_hex: hex::encode(mailbox::pass_sign(&out.pass_seed, &env_id)),
                        });
                    }
                    s.write(&mailbox::Frame::Put { envelopes, passes }).await?;
                    match s.read().await? {
                        mailbox::Frame::PutResult { items } => {
                            for i in items {
                                if i.delivered() {
                                    done.push(i.id);
                                } else {
                                    tracing::debug!("mailbox refused {}: {}", i.id, i.reason);
                                }
                            }
                        }
                        mailbox::Frame::Error { code, message } => {
                            return Err(NetError::Refused(format!("{code}: {message}")));
                        }
                        _ => return Err(NetError::Protocol("expected put_result".into())),
                    }
                }
                s.close();
                Ok(())
            }
            .await;
            match r {
                Ok(()) => return Ok(done),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Keeps this device registered on one of its own mailboxes and takes the mail that waits
    /// there (§9.2), reconnecting with back-off.
    async fn mailbox_loop(self: Arc<Self>, url: RelayUrl, relay_id: PublicKey) {
        let mut backoff = Duration::from_secs(2);
        loop {
            match self.mailbox_session(&url, &relay_id).await {
                Ok(()) => {
                    backoff = Duration::from_secs(2);
                    continue;
                }
                Err(e) => {
                    tracing::debug!("mailbox {url}: {e}");
                    backoff = (backoff * 2).min(Duration::from_secs(120));
                }
            }
            tokio::time::sleep(backoff).await;
        }
    }

    async fn mailbox_session(&self, url: &RelayUrl, relay_id: &PublicKey) -> NetResult<()> {
        let mut s = self.relay_session(url, relay_id).await?;
        let (cert, sig) = {
            let c = self.core();
            (hex::encode(c.cert().to_bytes()), hex::encode(c.register_sig(relay_id, &s.challenge)))
        };
        let mut passes = self.core().own_passes().unwrap_or_default();
        s.write(&mailbox::Frame::Register { cert: cert.clone(), sig: sig.clone(), passes: passes.clone() })
            .await?;
        let tag = match s.read().await? {
            mailbox::Frame::Registered { mailbox, .. } => mailbox,
            mailbox::Frame::Error { code, message } => {
                return Err(NetError::Refused(format!("{code}: {message}")));
            }
            _ => return Err(NetError::Protocol("expected registered".into())),
        };
        tracing::debug!("mailbox {url} registered");
        let registered_at = std::time::Instant::now();
        let key = url.to_string();
        let mut ack: Vec<String> = Vec::new();
        loop {
            // New contacts: register again so their passes count (same session, same challenge).
            let now_passes = self.core().own_passes().unwrap_or_default();
            if now_passes != passes || registered_at.elapsed() > Duration::from_secs(86_400) {
                passes = now_passes;
                s.write(&mailbox::Frame::Register {
                    cert: cert.clone(),
                    sig: sig.clone(),
                    passes: passes.clone(),
                })
                .await?;
                if !matches!(s.read().await?, mailbox::Frame::Registered { .. }) {
                    return Err(NetError::Protocol("expected registered".into()));
                }
            }
            let since = self.core().mail_seq(&key).unwrap_or(0);
            let frame = if ack.is_empty() {
                mailbox::Frame::Wait { mailbox: tag.clone(), since_seq: since, wait_ms: mailbox::MAX_WAIT_MS }
            } else {
                mailbox::Frame::Fetch {
                    mailbox: tag.clone(),
                    since_seq: since,
                    ack: std::mem::take(&mut ack),
                }
            };
            s.write(&frame).await?;
            let (items, next_seq) = loop {
                let frame = tokio::select! {
                    f = s.read_long() => f?,
                    // New passes: start a fresh session, which registers them at once.
                    _ = self.mail_wake.notified() => {
                        s.close();
                        return Ok(());
                    }
                };
                match frame {
                    mailbox::Frame::Mail { items, next_seq, .. } => break (items, next_seq),
                    // A late answer to something else (another feature): skip it.
                    mailbox::Frame::Pong { .. } | mailbox::Frame::Unknown => continue,
                    mailbox::Frame::Error { code, message } => {
                        return Err(NetError::Refused(format!("{code}: {message}")));
                    }
                    _ => return Err(NetError::Protocol("expected mail".into())),
                }
            };
            if !items.is_empty() {
                self.take_mail(&items);
                ack = items
                    .iter()
                    .filter_map(|i| i.envelope.get("id").and_then(|v| v.as_str()).map(String::from))
                    .collect();
            }
            if next_seq > since {
                let _ = self.core().set_mail_seq(&key, next_seq);
            }
        }
    }

    /// Opens mail fetched from our mailbox, like a push (§9.2), and reports it delivered.
    fn take_mail(&self, items: &[mailbox::MailItem]) {
        tracing::debug!("{} envelopes fetched from our relay mailbox", items.len());
        let now = now_ms();
        let mut events = Vec::new();
        let mut reached: HashMap<PublicKey, Vec<(String, i64)>> = HashMap::new();
        {
            let mut core = self.core();
            let me = core.root();
            for item in items {
                let Ok(env) = veasna_proto::envelope::Envelope::from_json(&item.envelope.to_string()) else {
                    continue;
                };
                match core.receive(&env, now) {
                    Ok(Event::Duplicate) => {}
                    Ok(ev) => {
                        if let Event::MessageAdded { contact_hex, .. } = &ev {
                            let mut root = [0u8; 32];
                            if hex::decode_to_slice(contact_hex, &mut root).is_ok() && root != me {
                                reached.entry(root).or_default().push((env.id.clone(), env.random_id));
                            }
                        }
                        events.push(ev);
                    }
                    Err(e) => tracing::debug!("mail {}: {e}", env.id),
                }
            }
            for (root, items) in reached {
                let _ = core.report_delivered(&root, &items, VIA_MAILBOX, &self.device_name, now);
            }
        }
        for ev in events {
            let _ = self.events.send(ev);
        }
        self.kick();
    }
}

/// The route words in delivery reports for mail fetched from our relay mailbox.
pub const VIA_MAILBOX: &str = "relay mailbox";

/// One session with a relay's own endpoint (§9.2).
struct RelaySession {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    v2: bool,
}

/// A session that agreed on version 2, with its registration challenge.
struct RelaySessionV2 {
    inner: RelaySession,
    challenge: [u8; 32],
}

impl RelaySession {
    fn with_challenge(self, challenge: [u8; 32]) -> RelaySessionV2 {
        RelaySessionV2 { inner: self, challenge }
    }

    async fn write(&mut self, f: &mailbox::Frame) -> NetResult<()> {
        let bytes = mailbox::encode_frame(f).map_err(|e| NetError::Protocol(e.to_string()))?;
        timed(async { self.send.write_all(&bytes).await.map_err(io) }).await
    }

    async fn read_within(&mut self, limit: Duration) -> NetResult<mailbox::Frame> {
        let v2 = self.v2;
        let recv = &mut self.recv;
        tokio::time::timeout(limit, async {
            let mut h = [0u8; 4];
            recv.read_exact(&mut h).await.map_err(io)?;
            let len = mailbox::frame_len(h, v2).map_err(|e| NetError::Protocol(e.to_string()))?;
            let mut body = vec![0u8; len];
            recv.read_exact(&mut body).await.map_err(io)?;
            mailbox::decode_frame(&body).map_err(|e| NetError::Protocol(e.to_string()))
        })
        .await
        .map_err(|_| NetError::Timeout)?
    }

    async fn read(&mut self) -> NetResult<mailbox::Frame> {
        self.read_within(IO_TIMEOUT).await
    }
}

impl RelaySessionV2 {
    async fn write(&mut self, f: &mailbox::Frame) -> NetResult<()> {
        self.inner.write(f).await
    }

    async fn read(&mut self) -> NetResult<mailbox::Frame> {
        self.inner.read().await
    }

    /// Reads the answer to a `wait`, which may take up to 25 s.
    async fn read_long(&mut self) -> NetResult<mailbox::Frame> {
        self.inner.read_within(IO_TIMEOUT + Duration::from_millis(mailbox::MAX_WAIT_MS)).await
    }

    fn close(mut self) {
        let _ = self.inner.send.finish();
        self.inner.conn.close(0u32.into(), b"done");
    }
}
