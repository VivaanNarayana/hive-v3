//! The node agent: glues Local Engine (L1) + AI Manager (L2) + Network (L4).
//!
//! Offline-first lifecycle:
//!   - On startup, restore the pinned master key, the pinned master cert
//!     digest, the node's ed25519 identity key, and the last *verified*
//!     signed config from the data dir, so the node protects immediately
//!     even if the Master is unreachable.
//!   - A background maintainer keeps (re)connecting: handshake, key/cert
//!     pinning, config sync, outbox flush, then listens for pushed updates
//!     until the connection drops. While the Master is down it syncs signed
//!     bundles from gossip peers instead.
//!   - Reports are signed with the node identity key; undeliverable reports
//!     queue in a persistent outbox and flush on reconnect.
//!
//! Gossip: every node runs a small QUIC server. Newly applied bundles are
//! re-gossiped to known peers; peers can also pull the newest bundle via
//! `SyncRequest`. All gossip content is verified against the pinned master
//! key — peers can relay updates but never forge them.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use tracing::{info, warn};

use hive_ai::{analyze, TrustStore};
use hive_core::{
    HeuristicConfig, Message, ScanResult, SignedReport, ThreatReport, UpdateBundle, Verdict,
};
use hive_engine::{file_mtime, Engine};
use hive_net::{recv_msg, request, send_msg, CertHash, CertObserver};

use crate::quarantine::Quarantine;

const RECONNECT_DELAY: Duration = Duration::from_secs(3);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const WATCH_DEBOUNCE: Duration = Duration::from_millis(500);

pub struct AgentOptions {
    pub node_id: String,
    pub master_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub secret: String,
    pub pinned_key: Option<VerifyingKey>,
    /// Pre-pinned master TLS cert digest (otherwise TOFU, persisted).
    pub cert_pin: Option<CertHash>,
    /// Bootstrap gossip peers (more learned from the Master).
    pub peers: Vec<SocketAddr>,
    pub quarantine_enabled: bool,
}

/// One sweep's outcome: fresh results plus how much the cache saved.
pub struct SweepSummary {
    pub results: Vec<ScanResult>,
    pub skipped: usize,
    pub quarantined: Vec<String>,
}

struct AgentInner {
    node_id: String,
    data_dir: PathBuf,
    master_addr: SocketAddr,
    /// ed25519 identity key: signs every report this node emits.
    identity: SigningKey,
    /// Pinned master verifying key (flag > disk > TOFU on first contact).
    master_key: RwLock<Option<VerifyingKey>>,
    /// Observed master cert digest from the last TLS handshake.
    cert_observer: CertObserver,
    /// Whether a cert pin was already active for this endpoint.
    cert_pinned: bool,
    config: RwLock<HeuristicConfig>,
    /// Last verified signed bundle (served to peers via SyncRequest).
    last_bundle: Mutex<Option<UpdateBundle>>,
    trust: Mutex<TrustStore>,
    quarantine: Option<Quarantine>,
    conn: RwLock<Option<quinn::Connection>>,
    /// Reports awaiting delivery (persisted across restarts).
    outbox: Mutex<Vec<ThreatReport>>,
    /// Known gossip peers.
    peers: Mutex<HashSet<SocketAddr>>,
    /// Outbound endpoint for peer connections (gossip is signature-trusted).
    peer_endpoint: quinn::Endpoint,
    /// This node's gossip listen address.
    gossip_addr: SocketAddr,
}

#[derive(Clone)]
pub struct Agent {
    inner: Arc<AgentInner>,
}

// ---------------------------------------------------------------------------
// Persistence helpers
// ---------------------------------------------------------------------------

fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("master.key")
}

fn cert_pin_path(data_dir: &Path) -> PathBuf {
    data_dir.join("master.cert")
}

fn identity_path(data_dir: &Path) -> PathBuf {
    data_dir.join("identity.key")
}

fn cache_path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.cache")
}

fn outbox_path(data_dir: &Path) -> PathBuf {
    data_dir.join("outbox.bin")
}

fn load_pinned_key(data_dir: &Path) -> Option<VerifyingKey> {
    let hex_str = std::fs::read_to_string(key_path(data_dir)).ok()?;
    let bytes: [u8; 32] = hex::decode(hex_str.trim()).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&bytes).ok()
}

fn save_pinned_key(data_dir: &Path, key: &VerifyingKey) {
    if let Err(e) = std::fs::write(key_path(data_dir), hex::encode(key.to_bytes())) {
        warn!("failed to persist pinned master key: {e}");
    }
}

fn load_cert_pin(data_dir: &Path) -> Option<CertHash> {
    let hex_str = std::fs::read_to_string(cert_pin_path(data_dir)).ok()?;
    hex::decode(hex_str.trim()).ok()?.try_into().ok()
}

fn save_cert_pin(data_dir: &Path, digest: &CertHash) {
    if let Err(e) = std::fs::write(cert_pin_path(data_dir), hex::encode(digest)) {
        warn!("failed to persist master cert pin: {e}");
    }
}

/// Load (or create and persist) the node's ed25519 identity key.
fn load_or_create_identity(data_dir: &Path) -> Result<SigningKey> {
    let path = identity_path(data_dir);
    if let Ok(bytes) = std::fs::read(&path) {
        if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ok(SigningKey::from_bytes(&arr));
        }
        warn!("malformed identity key at {}; regenerating", path.display());
    }
    let secret: [u8; 32] = rand::random();
    let key = SigningKey::from_bytes(&secret);
    std::fs::write(&path, key.to_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(key)
}

/// Load the cached signed config, verifying against the pinned key.
/// An unverifiable cache is ignored — the node falls back to defaults
/// rather than trusting unauthenticated heuristics (fail closed).
fn load_cached_bundle(
    data_dir: &Path,
    key: &VerifyingKey,
) -> Option<(UpdateBundle, HeuristicConfig)> {
    let blob = std::fs::read(cache_path(data_dir)).ok()?;
    let bundle: UpdateBundle = bincode::deserialize(&blob).ok()?;
    match bundle.verify(key) {
        Ok(config) => Some((bundle, config)),
        Err(e) => {
            warn!("cached config rejected ({e}); ignoring");
            None
        }
    }
}

fn save_cached_config(data_dir: &Path, bundle: &UpdateBundle) {
    match bincode::serialize(bundle) {
        Ok(blob) => {
            if let Err(e) = std::fs::write(cache_path(data_dir), blob) {
                warn!("failed to persist config cache: {e}");
            }
        }
        Err(e) => warn!("failed to encode config cache: {e}"),
    }
}

fn load_outbox(data_dir: &Path) -> Vec<ThreatReport> {
    std::fs::read(outbox_path(data_dir))
        .ok()
        .and_then(|blob| bincode::deserialize(&blob).ok())
        .unwrap_or_default()
}

fn save_outbox(data_dir: &Path, outbox: &[ThreatReport]) {
    if outbox.is_empty() {
        std::fs::remove_file(outbox_path(data_dir)).ok();
        return;
    }
    if let Ok(blob) = bincode::serialize(outbox) {
        if let Err(e) = std::fs::write(outbox_path(data_dir), blob) {
            warn!("failed to persist outbox: {e}");
        }
    }
}

// ---------------------------------------------------------------------------
// Agent
// ---------------------------------------------------------------------------

impl Agent {
    /// Start the agent. Never fails just because the Master is down:
    /// the node comes up with its cached (verified) config and the
    /// connection maintainer keeps retrying — or syncing from gossip
    /// peers — in the background.
    pub fn start(opts: AgentOptions) -> Result<Agent> {
        std::fs::create_dir_all(&opts.data_dir)
            .with_context(|| format!("create {}", opts.data_dir.display()))?;

        let identity = load_or_create_identity(&opts.data_dir)?;
        let pinned = opts.pinned_key.or_else(|| load_pinned_key(&opts.data_dir));
        let cert_pin = opts.cert_pin.or_else(|| load_cert_pin(&opts.data_dir));
        let cert_pinned = cert_pin.is_some();

        let (master_endpoint, cert_observer) = hive_net::client_endpoint_pinned(cert_pin)?;
        let peer_endpoint = hive_net::client_endpoint()?;
        let gossip_server = hive_net::server_endpoint("127.0.0.1:0".parse().unwrap())?;
        let gossip_addr = gossip_server.local_addr()?;

        let cached = pinned
            .as_ref()
            .and_then(|key| load_cached_bundle(&opts.data_dir, key));
        let (last_bundle, config) = match cached {
            Some((bundle, config)) => {
                info!(
                    "[{}] restored verified config v{} from cache (offline-capable)",
                    opts.node_id, config.version
                );
                (Some(bundle), config)
            }
            None => (None, HeuristicConfig::default()),
        };

        let trust = TrustStore::open(&opts.data_dir.join("trust.db"), &opts.secret)
            .context("open trust store")?;
        let quarantine = if opts.quarantine_enabled {
            Some(Quarantine::open(&opts.data_dir, &opts.secret)?)
        } else {
            None
        };

        let inner = Arc::new(AgentInner {
            node_id: opts.node_id,
            data_dir: opts.data_dir.clone(),
            master_addr: opts.master_addr,
            identity,
            master_key: RwLock::new(pinned),
            cert_observer,
            cert_pinned,
            config: RwLock::new(config),
            last_bundle: Mutex::new(last_bundle),
            trust: Mutex::new(trust),
            quarantine,
            conn: RwLock::new(None),
            outbox: Mutex::new(load_outbox(&opts.data_dir)),
            peers: Mutex::new(opts.peers.into_iter().collect()),
            peer_endpoint,
            gossip_addr,
        });

        let agent = Agent { inner };
        agent.spawn_gossip_server(gossip_server);
        agent.spawn_connection_maintainer(master_endpoint);
        Ok(agent)
    }

    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    pub fn config_version(&self) -> u32 {
        self.inner.config.read().unwrap().version
    }

    pub fn gossip_addr(&self) -> SocketAddr {
        self.inner.gossip_addr
    }

    pub fn identity_key(&self) -> VerifyingKey {
        self.inner.identity.verifying_key()
    }

    pub fn is_online(&self) -> bool {
        self.inner
            .conn
            .read()
            .unwrap()
            .as_ref()
            .is_some_and(|c| c.close_reason().is_none())
    }

    pub fn quarantine(&self) -> Option<&Quarantine> {
        self.inner.quarantine.as_ref()
    }

    pub fn trust_snapshot<T>(&self, f: impl FnOnce(&TrustStore) -> T) -> T {
        f(&self.inner.trust.lock().unwrap())
    }

    pub fn outbox_len(&self) -> usize {
        self.inner.outbox.lock().unwrap().len()
    }

    pub async fn wait_online(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if self.is_online() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.is_online()
    }

    pub async fn wait_config_version(&self, version: u32, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if self.config_version() >= version {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.config_version() >= version
    }

    // -----------------------------------------------------------------
    // Connection maintenance
    // -----------------------------------------------------------------

    fn spawn_connection_maintainer(&self, endpoint: quinn::Endpoint) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            loop {
                match Self::connect_once(&inner, &endpoint).await {
                    Ok(conn) => {
                        // Serve this connection until it drops.
                        Self::update_listener(&inner, &conn).await;
                        *inner.conn.write().unwrap() = None;
                        info!("[{}] master connection lost; will retry", inner.node_id);
                    }
                    Err(e) => {
                        tracing::debug!("[{}] master unreachable: {e}", inner.node_id);
                        // The hive outlives its Master: pull the newest
                        // signed bundle from gossip peers instead.
                        Self::sync_from_peers(&inner).await;
                    }
                }
                tokio::time::sleep(RECONNECT_DELAY).await;
            }
        });
    }

    /// One connect + handshake + sync + outbox flush cycle.
    async fn connect_once(
        inner: &Arc<AgentInner>,
        endpoint: &quinn::Endpoint,
    ) -> Result<quinn::Connection> {
        let connecting = endpoint.connect(inner.master_addr, "localhost")?;
        let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .context("connect timeout")?
            .context("connect")?;

        let reply = request(
            &conn,
            &Message::Hello {
                node_id: inner.node_id.clone(),
                pubkey: inner.identity.verifying_key().to_bytes().to_vec(),
                listen_addr: Some(inner.gossip_addr.to_string()),
            },
        )
        .await
        .context("hello handshake")?;

        let Message::HelloAck {
            master_key,
            update,
            peers,
        } = reply
        else {
            bail!("unexpected handshake reply");
        };

        let advertised: [u8; 32] = master_key
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("malformed master key"))?;
        let advertised = VerifyingKey::from_bytes(&advertised).context("parse master key")?;

        // Pinned key beats whatever the wire advertises (MITM defense).
        let pinned = *inner.master_key.read().unwrap();
        let key = match pinned {
            Some(pinned) => {
                if pinned != advertised {
                    bail!("master key mismatch: refusing to join (possible MITM)");
                }
                pinned
            }
            None => {
                info!(
                    "[{}] pinning master key {} (trust-on-first-use)",
                    inner.node_id,
                    hex::encode(advertised.to_bytes())
                );
                *inner.master_key.write().unwrap() = Some(advertised);
                save_pinned_key(&inner.data_dir, &advertised);
                advertised
            }
        };

        // TOFU-persist the TLS cert digest: from the next restart on, only
        // a server presenting this exact cert can even complete a handshake.
        if !inner.cert_pinned {
            if let Some(digest) = *inner.cert_observer.lock().unwrap() {
                save_cert_pin(&inner.data_dir, &digest);
            }
        }

        // Fail closed: never apply a config the pinned key didn't sign.
        let config = update.verify(&key).context("initial config rejected")?;
        Self::apply_config(inner, config, &update);
        info!(
            "[{}] joined hive, synced signed config v{}",
            inner.node_id,
            inner.config.read().unwrap().version
        );

        // Learn gossip peers from the Master.
        {
            let mut known = inner.peers.lock().unwrap();
            for peer in peers {
                if let Ok(addr) = peer.parse::<SocketAddr>() {
                    if addr != inner.gossip_addr {
                        known.insert(addr);
                    }
                }
            }
        }

        *inner.conn.write().unwrap() = Some(conn.clone());
        Self::flush_outbox(inner, &conn).await;
        Ok(conn)
    }

    /// Apply a verified config if newer; remember the signed bundle for
    /// peers; re-gossip on change. Returns whether anything changed.
    fn apply_config(
        inner: &Arc<AgentInner>,
        new_config: HeuristicConfig,
        bundle: &UpdateBundle,
    ) -> bool {
        let applied = {
            let mut current = inner.config.write().unwrap();
            if new_config.version > current.version {
                info!(
                    "[{}] applied signed heuristic update v{} ({} known-bad hashes, {} signatures)",
                    inner.node_id,
                    new_config.version,
                    new_config.known_bad.len(),
                    new_config.signatures.len()
                );
                *current = new_config;
                true
            } else {
                false
            }
        };
        {
            let mut last = inner.last_bundle.lock().unwrap();
            if last.as_ref().is_none_or(|b| b.version < bundle.version) {
                *last = Some(bundle.clone());
                save_cached_config(&inner.data_dir, bundle);
            }
        }
        if applied {
            Self::gossip_to_peers(inner, bundle.clone());
        }
        applied
    }

    /// Relay a signed bundle to every known peer. Peers verify the master
    /// signature themselves; relays cannot forge updates.
    fn gossip_to_peers(inner: &Arc<AgentInner>, bundle: UpdateBundle) {
        let peers: Vec<SocketAddr> = inner.peers.lock().unwrap().iter().copied().collect();
        for addr in peers {
            let endpoint = inner.peer_endpoint.clone();
            let bundle = bundle.clone();
            let node_id = inner.node_id.clone();
            tokio::spawn(async move {
                let Ok(connecting) = endpoint.connect(addr, "localhost") else {
                    return;
                };
                let Ok(Ok(conn)) = tokio::time::timeout(CONNECT_TIMEOUT, connecting).await else {
                    return;
                };
                if let Ok(mut stream) = conn.open_uni().await {
                    if send_msg(&mut stream, &Message::Gossip(bundle)).await.is_ok() {
                        tracing::debug!("[{node_id}] gossiped update to {addr}");
                    }
                    stream.finish().ok();
                }
            });
        }
    }

    /// Pull the newest signed bundle from gossip peers (used while the
    /// Master is unreachable). Only verified bundles are applied.
    async fn sync_from_peers(inner: &Arc<AgentInner>) {
        let Some(key) = *inner.master_key.read().unwrap() else {
            return; // nothing pinned yet — cannot verify peer data
        };
        let peers: Vec<SocketAddr> = inner.peers.lock().unwrap().iter().copied().collect();
        for addr in peers {
            let Ok(connecting) = inner.peer_endpoint.connect(addr, "localhost") else {
                continue;
            };
            let Ok(Ok(conn)) = tokio::time::timeout(CONNECT_TIMEOUT, connecting).await else {
                continue;
            };
            if let Ok(Message::Update(bundle)) = request(&conn, &Message::SyncRequest).await {
                match bundle.verify(&key) {
                    Ok(config) => {
                        if Self::apply_config(inner, config, &bundle) {
                            info!(
                                "[{}] synced config v{} from peer {addr} (master offline)",
                                inner.node_id, bundle.version
                            );
                        }
                    }
                    Err(e) => warn!(
                        "[{}] REJECTED peer bundle from {addr} (signature invalid): {e}",
                        inner.node_id
                    ),
                }
            }
        }
    }

    /// Serve gossip pushes and sync pulls from peers.
    fn spawn_gossip_server(&self, endpoint: quinn::Endpoint) {
        let inner = self.inner.clone();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let inner = inner.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    loop {
                        tokio::select! {
                            // Push: a peer gossips a bundle at us.
                            uni = conn.accept_uni() => {
                                let Ok(mut stream) = uni else { return };
                                if let Ok(Message::Gossip(bundle)) = recv_msg(&mut stream).await {
                                    let key = *inner.master_key.read().unwrap();
                                    let Some(key) = key else { continue };
                                    match bundle.verify(&key) {
                                        Ok(config) => {
                                            if Self::apply_config(&inner, config, &bundle) {
                                                info!(
                                                    "[{}] applied gossiped update v{} from {}",
                                                    inner.node_id,
                                                    bundle.version,
                                                    conn.remote_address()
                                                );
                                            }
                                        }
                                        Err(e) => warn!(
                                            "[{}] REJECTED gossiped bundle (signature invalid): {e}",
                                            inner.node_id
                                        ),
                                    }
                                }
                            }
                            // Pull: a peer asks for our newest bundle.
                            bi = conn.accept_bi() => {
                                let Ok((mut send, mut recv)) = bi else { return };
                                if let Ok(Message::SyncRequest) = recv_msg(&mut recv).await {
                                    let bundle = inner.last_bundle.lock().unwrap().clone();
                                    let reply = match bundle {
                                        Some(bundle) => Message::Update(bundle),
                                        None => Message::Ack,
                                    };
                                    send_msg(&mut send, &reply).await.ok();
                                }
                                send.finish().ok();
                            }
                        }
                    }
                });
            }
        });
    }

    /// Deliver queued reports after (re)connecting.
    async fn flush_outbox(inner: &Arc<AgentInner>, conn: &quinn::Connection) {
        let pending: Vec<ThreatReport> = {
            let mut outbox = inner.outbox.lock().unwrap();
            std::mem::take(&mut *outbox)
        };
        if pending.is_empty() {
            return;
        }
        info!("[{}] flushing {} queued report(s)", inner.node_id, pending.len());
        let mut failed = Vec::new();
        for report in pending {
            let deliverable = SignedReport::sign(&report, &inner.identity)
                .ok()
                .map(Message::Report);
            match deliverable {
                Some(msg) if request(conn, &msg).await.is_ok() => {}
                _ => failed.push(report),
            }
        }
        let mut outbox = inner.outbox.lock().unwrap();
        outbox.extend(failed);
        save_outbox(&inner.data_dir, &outbox);
    }

    /// Receive Master-pushed updates until the connection drops.
    async fn update_listener(inner: &Arc<AgentInner>, conn: &quinn::Connection) {
        loop {
            let mut stream = match conn.accept_uni().await {
                Ok(s) => s,
                Err(_) => return, // connection closed
            };
            let msg = match recv_msg(&mut stream).await {
                Ok(m) => m,
                Err(e) => {
                    warn!("[{}] bad update stream: {e}", inner.node_id);
                    continue;
                }
            };
            if let Message::Update(bundle) = msg {
                let key = *inner.master_key.read().unwrap();
                let Some(key) = key else { continue };
                match bundle.verify(&key) {
                    Ok(new_config) => {
                        Self::apply_config(inner, new_config, &bundle);
                    }
                    Err(e) => {
                        warn!("[{}] REJECTED update (signature invalid): {e}", inner.node_id);
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------
    // Scan pipeline
    // -----------------------------------------------------------------

    /// Incremental sweep of a directory: unchanged files (size+mtime match
    /// under the current config version) are skipped via the trust cache.
    pub async fn sweep(&self, dir: &Path) -> Result<SweepSummary> {
        let config_version = self.config_version();
        let mut to_scan = Vec::new();
        let mut skipped = 0usize;
        for entry in walkdir::WalkDir::new(dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let path = entry.path().to_path_buf();
            let cached = entry.metadata().ok().is_some_and(|meta| {
                self.inner
                    .trust
                    .lock()
                    .unwrap()
                    .cached_verdict(
                        &path.display().to_string(),
                        meta.len(),
                        file_mtime(&meta),
                        config_version,
                    )
                    .is_some()
            });
            if cached {
                skipped += 1;
            } else {
                to_scan.push(path);
            }
        }
        let mut summary = self.scan_files(to_scan).await?;
        summary.skipped = skipped;
        Ok(summary)
    }

    /// Scan an explicit set of files through the full pipeline:
    /// engine layers -> ensemble verdict -> trust record -> quarantine ->
    /// signed report (delivered now or queued in the outbox).
    pub async fn scan_files(&self, files: Vec<PathBuf>) -> Result<SweepSummary> {
        let config = self.inner.config.read().unwrap().clone();
        let engine_config = config.clone();
        let raws = tokio::task::spawn_blocking(move || {
            Engine::new(engine_config).scan_paths(&files)
        })
        .await
        .context("scan task")?;

        let mut results = Vec::with_capacity(raws.len());
        let mut quarantined = Vec::new();
        for raw in raws {
            let result = analyze(raw, &config);
            self.inner.trust.lock().unwrap().record(&result);

            // Build the report before quarantine moves the file.
            let report = (result.verdict >= Verdict::Suspicious)
                .then(|| ThreatReport::from_scan(&self.inner.node_id, &result));

            if result.verdict == Verdict::Malicious {
                if let Some(q) = &self.inner.quarantine {
                    match q.quarantine(&result) {
                        Ok(meta) => {
                            info!(
                                "[{}] QUARANTINED {} ({}…)",
                                self.inner.node_id,
                                meta.original_path,
                                &meta.sha256[..12]
                            );
                            quarantined.push(meta.original_path);
                        }
                        Err(e) => warn!(
                            "[{}] quarantine failed for {}: {e}",
                            self.inner.node_id, result.path
                        ),
                    }
                }
            }

            if let Some(report) = report {
                self.deliver_report(report).await;
            }
            results.push(result);
        }
        self.inner.trust.lock().unwrap().save()?;
        Ok(SweepSummary {
            results,
            skipped: 0,
            quarantined,
        })
    }

    /// Operator-driven false-positive recovery: attest that a file is Clean.
    /// A quorum of distinct node identities attesting Clean makes the Master
    /// promote the hash to known-good in the next signed config.
    pub async fn attest_clean(&self, path: &Path) -> Result<String> {
        let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let sha256 = hive_core::sha256_hex(&data);
        let report = ThreatReport {
            node_id: self.inner.node_id.clone(),
            sha256: sha256.clone(),
            path: path.display().to_string(),
            verdict: Verdict::Clean,
            confidence: 0.0,
            layers: vec![],
            matched_patterns: vec![],
            excerpt: data[..data.len().min(64)].to_vec(),
            timestamp: hive_core::now_ts(),
        };
        self.deliver_report(report).await;
        Ok(sha256)
    }

    /// Sign and send now if online; otherwise queue durably for reconnect.
    async fn deliver_report(&self, report: ThreatReport) {
        let conn = self.inner.conn.read().unwrap().clone();
        let delivered = match conn {
            Some(conn) => {
                match SignedReport::sign(&report, &self.inner.identity) {
                    Ok(signed) => match request(&conn, &Message::Report(signed)).await {
                        Ok(Message::Ack) => {
                            info!(
                                "[{}] reported {} ({}) to master [signed]",
                                self.inner.node_id,
                                &report.sha256[..12],
                                report.verdict
                            );
                            true
                        }
                        _ => false,
                    },
                    Err(_) => false,
                }
            }
            None => false,
        };
        if !delivered {
            let mut outbox = self.inner.outbox.lock().unwrap();
            outbox.push(report);
            save_outbox(&self.inner.data_dir, &outbox);
            info!(
                "[{}] master offline — report queued ({} pending)",
                self.inner.node_id,
                outbox.len()
            );
        }
    }

    // -----------------------------------------------------------------
    // Real-time watcher
    // -----------------------------------------------------------------

    /// Watch `dir` for file events and scan changed files through the full
    /// pipeline with a debounce window. Runs until the process exits.
    pub async fn watch(&self, dir: &Path) -> Result<()> {
        use notify::{Event, RecursiveMode, Watcher};

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<PathBuf>();
        let mut watcher =
            notify::recommended_watcher(move |res: notify::Result<Event>| {
                if let Ok(event) = res {
                    if event.kind.is_create() || event.kind.is_modify() {
                        for path in event.paths {
                            tx.send(path).ok();
                        }
                    }
                }
            })
            .context("create watcher")?;
        watcher
            .watch(dir, RecursiveMode::Recursive)
            .with_context(|| format!("watch {}", dir.display()))?;
        info!("[{}] real-time protection active on {}", self.inner.node_id, dir.display());

        loop {
            // Block for the first event, then debounce a batch.
            let Some(first) = rx.recv().await else {
                bail!("watch channel closed");
            };
            let mut batch: HashSet<PathBuf> = HashSet::new();
            batch.insert(first);
            loop {
                match tokio::time::timeout(WATCH_DEBOUNCE, rx.recv()).await {
                    Ok(Some(path)) => {
                        batch.insert(path);
                    }
                    Ok(None) => bail!("watch channel closed"),
                    Err(_) => break, // quiet period elapsed
                }
            }
            let files: Vec<PathBuf> = batch
                .into_iter()
                .filter(|p| p.is_file())
                .collect();
            if files.is_empty() {
                continue;
            }
            match self.scan_files(files).await {
                Ok(summary) => {
                    for result in summary
                        .results
                        .iter()
                        .filter(|r| r.verdict > Verdict::Clean)
                    {
                        warn!(
                            "[{}] real-time detection: {} -> {} ({:.2})",
                            self.inner.node_id, result.path, result.verdict, result.composite
                        );
                    }
                }
                Err(e) => warn!("[{}] real-time scan failed: {e}", self.inner.node_id),
            }
        }
    }
}
