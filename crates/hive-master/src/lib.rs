//! hive-master — Layer 3: the Master AI.
//!
//! Aggregates signed `ThreatReport`s from authenticated nodes, reaches
//! quorum consensus on which file hashes are confirmed malicious (or, via
//! Clean attestations, confirmed benign), tunes ensemble weights from the
//! consensus evidence, then stages a new versioned `HeuristicConfig`, signs
//! it with ed25519, and broadcasts it to every connected node.
//!
//! Identity model: consensus is counted by distinct verified node identity
//! keys (ed25519), not by self-declared node IDs — a single rogue peer
//! cannot spoof multiple reporters. A trust-on-first-use registry binds
//! node IDs to identity keys and rejects rebinding attempts.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context, Result};
use ed25519_dalek::{SigningKey, VerifyingKey};
use quinn::{Connection, Endpoint};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use hive_core::{
    ByteSignature, HeuristicConfig, LayerKind, Message, SignedReport, ThreatReport, UpdateBundle,
    Verdict,
};
use hive_net::{recv_msg, send_msg};

/// Bounded perceptron-style learning rate for weight tuning.
const TUNE_RATE: f64 = 0.05;
const WEIGHT_MIN: f64 = 0.2;
const WEIGHT_MAX: f64 = 2.0;

#[derive(Debug, Clone, Copy)]
pub struct ConsensusPolicy {
    /// Minimum number of distinct reporting identities before consensus.
    pub min_reporters: usize,
    /// Fraction of reporters that must call the file Malicious.
    pub malicious_ratio: f64,
}

impl Default for ConsensusPolicy {
    fn default() -> Self {
        ConsensusPolicy {
            min_reporters: 2,
            malicious_ratio: 0.66,
        }
    }
}

struct Inner {
    config: HeuristicConfig,
    /// sha256 -> identity (pubkey hex) -> latest malicious/suspicious report.
    reports: HashMap<String, HashMap<String, ThreatReport>>,
    /// sha256 -> identities attesting the file is Clean (false-positive recovery).
    clean_votes: HashMap<String, HashSet<String>>,
    /// TOFU registry: node_id -> identity key (pubkey hex).
    registry: HashMap<String, String>,
    /// identity -> advertised gossip address.
    peers: HashMap<String, String>,
    connections: Vec<Connection>,
}

/// Everything the Master must remember across restarts. Stored in the
/// master's data dir, which is trusted (it also holds the signing key —
/// whoever controls that dir controls the hive by design).
#[derive(Serialize, Deserialize)]
struct PersistedState {
    signing_key: [u8; 32],
    cert_der: Vec<u8>,
    cert_key_der: Vec<u8>,
    config: HeuristicConfig,
    reports: HashMap<String, HashMap<String, ThreatReport>>,
    clean_votes: HashMap<String, HashSet<String>>,
    registry: HashMap<String, String>,
}

pub struct Master {
    inner: Mutex<Inner>,
    signing: SigningKey,
    /// (cert DER, PKCS#8 key DER) — persisted so client cert pins survive restarts.
    cert: (Vec<u8>, Vec<u8>),
    policy: ConsensusPolicy,
    state_path: Option<PathBuf>,
}

impl Master {
    pub fn new(config: HeuristicConfig, policy: ConsensusPolicy) -> Arc<Self> {
        let secret: [u8; 32] = rand::random();
        let cert = hive_net::generate_cert().expect("certificate generation");
        Arc::new(Master {
            inner: Mutex::new(Inner {
                config,
                reports: HashMap::new(),
                clean_votes: HashMap::new(),
                registry: HashMap::new(),
                peers: HashMap::new(),
                connections: Vec::new(),
            }),
            signing: SigningKey::from_bytes(&secret),
            cert,
            policy,
            state_path: None,
        })
    }

    /// Open a persistent Master: restores the signing key (so the key nodes
    /// pinned stays valid), the TLS cert (so cert pins stay valid), the
    /// heuristic config, and the consensus ledger from `data_dir`.
    pub fn load_or_create(
        data_dir: &Path,
        default_config: HeuristicConfig,
        policy: ConsensusPolicy,
    ) -> Result<Arc<Self>> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("create {}", data_dir.display()))?;
        let state_path = data_dir.join("master.db");

        let master = if state_path.exists() {
            let blob = std::fs::read(&state_path)
                .with_context(|| format!("read {}", state_path.display()))?;
            let state: PersistedState =
                bincode::deserialize(&blob).context("decode master state")?;
            info!(
                "restored master state: config v{}, {} tracked hash(es), {} registered node(s)",
                state.config.version,
                state.reports.len(),
                state.registry.len()
            );
            Master {
                inner: Mutex::new(Inner {
                    config: state.config,
                    reports: state.reports,
                    clean_votes: state.clean_votes,
                    registry: state.registry,
                    peers: HashMap::new(),
                    connections: Vec::new(),
                }),
                signing: SigningKey::from_bytes(&state.signing_key),
                cert: (state.cert_der, state.cert_key_der),
                policy,
                state_path: Some(state_path),
            }
        } else {
            let secret: [u8; 32] = rand::random();
            Master {
                inner: Mutex::new(Inner {
                    config: default_config,
                    reports: HashMap::new(),
                    clean_votes: HashMap::new(),
                    registry: HashMap::new(),
                    peers: HashMap::new(),
                    connections: Vec::new(),
                }),
                signing: SigningKey::from_bytes(&secret),
                cert: hive_net::generate_cert()?,
                policy,
                state_path: Some(state_path),
            }
        };
        let master = Arc::new(master);
        master.persist()?;
        Ok(master)
    }

    /// Write the durable state to disk (no-op for in-memory masters).
    pub fn persist(&self) -> Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let inner = self.inner.lock().unwrap();
        let state = PersistedState {
            signing_key: self.signing.to_bytes(),
            cert_der: self.cert.0.clone(),
            cert_key_der: self.cert.1.clone(),
            config: inner.config.clone(),
            reports: inner.reports.clone(),
            clean_votes: inner.clean_votes.clone(),
            registry: inner.registry.clone(),
        };
        drop(inner);
        let blob = bincode::serialize(&state).context("encode master state")?;
        std::fs::write(path, blob).with_context(|| format!("write {}", path.display()))
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    /// TLS certificate material for building the server endpoint.
    pub fn cert_material(&self) -> (Vec<u8>, Vec<u8>) {
        self.cert.clone()
    }

    /// SHA-256 digest of the server cert, for client pinning.
    pub fn cert_digest(&self) -> hive_net::CertHash {
        hive_net::cert_hash(&self.cert.0)
    }

    pub fn config_version(&self) -> u32 {
        self.inner.lock().unwrap().config.version
    }

    pub fn confirmed_bad(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .config
            .known_bad
            .iter()
            .cloned()
            .collect()
    }

    pub fn confirmed_good(&self) -> Vec<String> {
        self.inner
            .lock()
            .unwrap()
            .config
            .known_good
            .iter()
            .cloned()
            .collect()
    }

    pub fn current_weights(&self) -> hive_core::LayerWeights {
        self.inner.lock().unwrap().config.weights.clone()
    }

    /// Sign and return the current config as a distributable bundle.
    pub fn current_bundle(&self) -> Result<UpdateBundle> {
        let config = self.inner.lock().unwrap().config.clone();
        UpdateBundle::sign(&config, &self.signing)
    }

    /// Verify a signed report's identity key, then ingest it. Forged or
    /// tampered reports are rejected before touching consensus state.
    pub fn ingest_signed(&self, signed: &SignedReport) -> Result<Option<UpdateBundle>> {
        let (identity, report) = signed
            .verify()
            .map_err(|e| anyhow::anyhow!("rejected unauthenticated report: {e}"))?;
        self.ingest(&identity, report)
    }

    /// Ingest a verified report under a node identity. Returns a signed
    /// update bundle if this report changed the global config (malicious
    /// consensus or clean-attestation quorum).
    pub fn ingest(&self, identity: &str, report: ThreatReport) -> Result<Option<UpdateBundle>> {
        if report.verdict == Verdict::Clean {
            return self.ingest_clean_attestation(identity, &report);
        }

        let mut inner = self.inner.lock().unwrap();
        info!(
            "report from {} ({}…): {} ({}) confidence={:.3}",
            report.node_id,
            &identity[..8.min(identity.len())],
            &report.sha256[..12.min(report.sha256.len())],
            report.verdict,
            report.confidence
        );

        if inner.config.known_bad.contains(&report.sha256) {
            return Ok(None); // already confirmed; nothing new to stage
        }

        let sha = report.sha256.clone();
        inner
            .reports
            .entry(sha.clone())
            .or_default()
            .insert(identity.to_string(), report);

        let evidence: Vec<ThreatReport> = inner.reports[&sha].values().cloned().collect();
        let reporters = evidence.len();
        let malicious = evidence
            .iter()
            .filter(|r| r.verdict == Verdict::Malicious)
            .count();
        let ratio = malicious as f64 / reporters as f64;

        if reporters < self.policy.min_reporters || ratio < self.policy.malicious_ratio {
            info!(
                "no consensus yet for {}: {reporters} reporter(s), {malicious} malicious",
                &sha[..12]
            );
            drop(inner);
            self.persist()?;
            return Ok(None);
        }

        // --- Consensus reached: stage a new heuristic config ---
        info!(
            "CONSENSUS: {} confirmed malicious by {malicious}/{reporters} identities",
            &sha[..12]
        );

        let derived_sig = derive_signature(&sha, evidence.iter());
        tune_weights(&mut inner.config.weights, evidence.iter());
        inner.config.version += 1;
        inner.config.known_bad.insert(sha.clone());
        if let Some(sig) = derived_sig {
            if !inner.config.signatures.iter().any(|s| s.id == sig.id) {
                info!("derived new byte signature '{}' from consensus evidence", sig.id);
                inner.config.signatures.push(sig);
            }
        }
        let bundle = UpdateBundle::sign(&inner.config, &self.signing)?;
        info!(
            "staged heuristic update v{} ({} known-bad hashes, {} signatures, weights tuned)",
            inner.config.version,
            inner.config.known_bad.len(),
            inner.config.signatures.len()
        );
        drop(inner);
        self.persist()?;
        Ok(Some(bundle))
    }

    /// A Clean attestation (operator-driven `hive trust`). Quorum of distinct
    /// identities promotes the hash to known-good — false-positive recovery.
    fn ingest_clean_attestation(
        &self,
        identity: &str,
        report: &ThreatReport,
    ) -> Result<Option<UpdateBundle>> {
        let mut inner = self.inner.lock().unwrap();
        let sha = report.sha256.clone();
        info!(
            "CLEAN attestation for {} from {} ({}…)",
            &sha[..12.min(sha.len())],
            report.node_id,
            &identity[..8.min(identity.len())]
        );

        if inner.config.known_good.contains(&sha) {
            return Ok(None);
        }
        inner
            .clean_votes
            .entry(sha.clone())
            .or_default()
            .insert(identity.to_string());

        let votes = inner.clean_votes[&sha].len();
        if votes < self.policy.min_reporters {
            info!("no clean quorum yet for {}: {votes} attestation(s)", &sha[..12]);
            drop(inner);
            self.persist()?;
            return Ok(None);
        }

        info!(
            "CLEAN CONSENSUS: {} attested benign by {votes} identities — promoting to known-good",
            &sha[..12]
        );
        inner.config.version += 1;
        inner.config.known_good.insert(sha.clone());
        inner.config.known_bad.remove(&sha);
        // Retire any signature derived from this (now trusted) content.
        let derived_id = format!("hive-derived-{}", &sha[..12.min(sha.len())]);
        inner.config.signatures.retain(|s| s.id != derived_id);
        inner.reports.remove(&sha);

        let bundle = UpdateBundle::sign(&inner.config, &self.signing)?;
        drop(inner);
        self.persist()?;
        Ok(Some(bundle))
    }

    /// Push a signed update to every live node connection.
    pub async fn broadcast(&self, bundle: UpdateBundle) {
        let conns: Vec<Connection> = {
            let mut inner = self.inner.lock().unwrap();
            inner.connections.retain(|c| c.close_reason().is_none());
            inner.connections.clone()
        };
        info!(
            "broadcasting update v{} to {} node(s)",
            bundle.version,
            conns.len()
        );
        for conn in conns {
            let bundle = bundle.clone();
            tokio::spawn(async move {
                match conn.open_uni().await {
                    Ok(mut stream) => {
                        if let Err(e) = send_msg(&mut stream, &Message::Update(bundle)).await {
                            warn!("update push failed: {e}");
                        }
                        stream.finish().ok();
                    }
                    Err(e) => warn!("open_uni failed: {e}"),
                }
            });
        }
    }

    /// Accept loop: serve node connections until the endpoint closes.
    pub async fn serve(self: Arc<Self>, endpoint: Endpoint) {
        info!(
            "master AI listening on {} (key {})",
            endpoint.local_addr().map(|a| a.to_string()).unwrap_or_default(),
            hex::encode(self.verifying_key().to_bytes())
        );
        while let Some(incoming) = endpoint.accept().await {
            let master = self.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        warn!("handshake failed: {e}");
                        return;
                    }
                };
                master.inner.lock().unwrap().connections.push(conn.clone());
                if let Err(e) = master.handle_connection(conn).await {
                    info!("connection closed: {e}");
                }
            });
        }
    }

    /// TOFU registry: bind node_id -> identity on first contact; refuse a
    /// different key claiming an already-bound node_id (fail closed).
    fn register_node(
        &self,
        node_id: &str,
        pubkey: &[u8],
        listen_addr: Option<String>,
    ) -> Result<Vec<String>> {
        let identity = hex::encode(pubkey);
        let mut inner = self.inner.lock().unwrap();
        match inner.registry.get(node_id) {
            Some(known) if known != &identity => {
                bail!("node id '{node_id}' is bound to a different identity key — rejecting");
            }
            Some(_) => {}
            None => {
                inner.registry.insert(node_id.to_string(), identity.clone());
            }
        }
        if let Some(addr) = listen_addr {
            inner.peers.insert(identity.clone(), addr);
        }
        // Peer list for gossip: everyone except the caller.
        Ok(inner
            .peers
            .iter()
            .filter(|(id, _)| *id != &identity)
            .map(|(_, addr)| addr.clone())
            .collect())
    }

    async fn handle_connection(self: &Arc<Self>, conn: Connection) -> Result<()> {
        loop {
            let (mut send, mut recv) = conn.accept_bi().await?;
            let msg = recv_msg(&mut recv).await?;
            match msg {
                Message::Hello {
                    node_id,
                    pubkey,
                    listen_addr,
                } => match self.register_node(&node_id, &pubkey, listen_addr) {
                    Ok(peers) => {
                        info!(
                            "node '{node_id}' joined the hive from {}",
                            conn.remote_address()
                        );
                        self.persist().ok();
                        let ack = Message::HelloAck {
                            master_key: self.verifying_key().to_bytes().to_vec(),
                            update: self.current_bundle()?,
                            peers,
                        };
                        send_msg(&mut send, &ack).await?;
                    }
                    Err(e) => {
                        warn!("REJECTED hello from {}: {e}", conn.remote_address());
                        send.finish().ok();
                        conn.close(1u32.into(), b"identity rejected");
                        return Ok(());
                    }
                },
                Message::Report(signed) => {
                    match self.ingest_signed(&signed) {
                        Ok(update) => {
                            send_msg(&mut send, &Message::Ack).await?;
                            if let Some(bundle) = update {
                                self.broadcast(bundle).await;
                            }
                        }
                        Err(e) => {
                            warn!("{e}");
                            send_msg(&mut send, &Message::Ack).await?;
                        }
                    }
                }
                other => {
                    warn!("unexpected message: {other:?}");
                    send_msg(&mut send, &Message::Ack).await?;
                }
            }
            send.finish().ok();
        }
    }
}

/// Derive a byte signature from consensus evidence: if every reporter saw the
/// same leading excerpt, that excerpt becomes a pattern able to catch
/// variants of the family that share the header but not the exact hash.
fn derive_signature<'a>(
    sha256: &str,
    reports: impl Iterator<Item = &'a ThreatReport>,
) -> Option<ByteSignature> {
    let mut excerpt: Option<&[u8]> = None;
    for report in reports {
        if report.excerpt.len() < 16 {
            return None;
        }
        match excerpt {
            None => excerpt = Some(&report.excerpt),
            Some(prev) if prev == report.excerpt.as_slice() => {}
            Some(_) => return None, // reporters disagree; don't derive
        }
    }
    excerpt.map(|bytes| ByteSignature {
        id: format!("hive-derived-{}", &sha256[..12.min(sha256.len())]),
        pattern: bytes.to_vec(),
        severity: 0.9,
    })
}

/// Bounded perceptron-style weight tuning: layers that scored decisively on
/// confirmed-malicious evidence gain weight; layers that stayed quiet lose
/// a little. Clamped so no update can disable a layer or let one dominate.
fn tune_weights<'a>(
    weights: &mut hive_core::LayerWeights,
    reports: impl Iterator<Item = &'a ThreatReport>,
) {
    let mut sums: HashMap<LayerKind, (f64, usize)> = HashMap::new();
    for report in reports {
        for layer in &report.layers {
            if layer.layer == LayerKind::Hash {
                continue;
            }
            let entry = sums.entry(layer.layer).or_insert((0.0, 0));
            entry.0 += layer.score;
            entry.1 += 1;
        }
    }
    let nudge = |kind: LayerKind, w: &mut f64| {
        if let Some((sum, n)) = sums.get(&kind) {
            let avg = sum / *n as f64;
            *w = (*w + TUNE_RATE * (avg - 0.5)).clamp(WEIGHT_MIN, WEIGHT_MAX);
        }
    };
    nudge(LayerKind::Entropy, &mut weights.entropy);
    nudge(LayerKind::Pe, &mut weights.pe);
    nudge(LayerKind::Patterns, &mut weights.patterns);
    nudge(LayerKind::Histogram, &mut weights.histogram);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_core::{now_ts, LayerScore};

    fn report(node: &str, sha: &str, verdict: Verdict) -> ThreatReport {
        ThreatReport {
            node_id: node.into(),
            sha256: sha.into(),
            path: "x".into(),
            verdict,
            confidence: 0.95,
            layers: vec![
                LayerScore {
                    layer: LayerKind::Entropy,
                    score: 1.0,
                    detail: String::new(),
                },
                LayerScore {
                    layer: LayerKind::Histogram,
                    score: 0.1,
                    detail: String::new(),
                },
            ],
            matched_patterns: vec![],
            excerpt: b"HIVE-DEMO-DROPPER v1.0 header bytes....".to_vec(),
            timestamp: now_ts(),
        }
    }

    fn identity(n: u8) -> String {
        hex::encode([n; 32])
    }

    #[test]
    fn single_report_does_not_reach_consensus() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "c".repeat(64);
        let out = master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap();
        assert!(out.is_none());
        assert!(!master.confirmed_bad().contains(&sha));
    }

    #[test]
    fn quorum_promotes_hash_and_signs_update() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "c".repeat(64);
        assert!(master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap()
            .is_none());
        let bundle = master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Malicious))
            .unwrap()
            .expect("quorum should stage an update");

        assert_eq!(bundle.version, 2);
        let cfg = bundle.verify(&master.verifying_key()).unwrap();
        assert!(cfg.known_bad.contains(&sha));
        assert!(cfg
            .signatures
            .iter()
            .any(|s| s.id.starts_with("hive-derived-")));
    }

    #[test]
    fn same_identity_cannot_self_quorum() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "c".repeat(64);
        // One rogue peer reporting under two node names but one key.
        master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap();
        let out = master
            .ingest(&identity(1), report("node-a2", &sha, Verdict::Malicious))
            .unwrap();
        assert!(out.is_none(), "one identity must not reach quorum alone");
    }

    #[test]
    fn forged_signed_report_is_rejected() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let secret: [u8; 32] = rand::random();
        let key = SigningKey::from_bytes(&secret);
        let mut signed =
            SignedReport::sign(&report("node-a", &"c".repeat(64), Verdict::Malicious), &key)
                .unwrap();
        signed.payload[0] ^= 0xFF;
        assert!(master.ingest_signed(&signed).is_err());
        assert_eq!(master.config_version(), 1);
    }

    #[test]
    fn suspicious_votes_do_not_meet_malicious_ratio() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "d".repeat(64);
        master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Suspicious))
            .unwrap();
        let out = master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Suspicious))
            .unwrap();
        assert!(out.is_none());
    }

    #[test]
    fn mixed_votes_two_thirds_reach_consensus() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "e".repeat(64);
        master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap();
        master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Suspicious))
            .unwrap();
        let out = master
            .ingest(&identity(3), report("node-c", &sha, Verdict::Malicious))
            .unwrap();
        assert!(out.is_some(), "2/3 malicious should reach 0.66 ratio");
    }

    #[test]
    fn already_confirmed_hash_is_idempotent() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "f".repeat(64);
        master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap();
        assert!(master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Malicious))
            .unwrap()
            .is_some());
        assert!(master
            .ingest(&identity(3), report("node-c", &sha, Verdict::Malicious))
            .unwrap()
            .is_none());
        assert_eq!(master.config_version(), 2);
    }

    #[test]
    fn clean_attestation_quorum_promotes_known_good() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let sha = "a".repeat(64);
        // First the hive confirms it bad.
        master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap();
        master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Malicious))
            .unwrap()
            .expect("malicious consensus");
        assert!(master.confirmed_bad().contains(&sha));

        // Operators attest it clean (false positive).
        assert!(master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Clean))
            .unwrap()
            .is_none());
        let bundle = master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Clean))
            .unwrap()
            .expect("clean quorum should stage an update");

        let cfg = bundle.verify(&master.verifying_key()).unwrap();
        assert!(cfg.known_good.contains(&sha));
        assert!(!cfg.known_bad.contains(&sha));
        assert!(
            !cfg.signatures.iter().any(|s| s.id == format!("hive-derived-{}", &sha[..12])),
            "derived signature must be retired on clean consensus"
        );
    }

    #[test]
    fn weight_tuning_is_bounded_and_directional() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        let before = master.current_weights();
        let sha = "b".repeat(64);
        master
            .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
            .unwrap();
        master
            .ingest(&identity(2), report("node-b", &sha, Verdict::Malicious))
            .unwrap()
            .expect("consensus");
        let after = master.current_weights();
        // Entropy scored 1.0 in evidence -> weight goes up.
        assert!(after.entropy > before.entropy);
        // Histogram scored 0.1 -> weight goes down, but stays above the floor.
        assert!(after.histogram < before.histogram);
        assert!(after.histogram >= WEIGHT_MIN);
    }

    #[test]
    fn registry_rejects_identity_rebinding() {
        let master = Master::new(HeuristicConfig::default(), ConsensusPolicy::default());
        master
            .register_node("node-a", &[1u8; 32], None)
            .expect("first binding");
        master
            .register_node("node-a", &[1u8; 32], None)
            .expect("same key may reconnect");
        assert!(
            master.register_node("node-a", &[2u8; 32], None).is_err(),
            "different key claiming the same node id must be rejected"
        );
    }

    #[test]
    fn persisted_master_survives_restart_with_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let sha = "9".repeat(64);
        let (key, cert_digest, version) = {
            let master = Master::load_or_create(
                dir.path(),
                HeuristicConfig::default(),
                ConsensusPolicy::default(),
            )
            .unwrap();
            master
                .ingest(&identity(1), report("node-a", &sha, Verdict::Malicious))
                .unwrap();
            master
                .ingest(&identity(2), report("node-b", &sha, Verdict::Malicious))
                .unwrap()
                .expect("consensus");
            (
                master.verifying_key(),
                master.cert_digest(),
                master.config_version(),
            )
        };

        // "Restart": a fresh instance from the same data dir.
        let master = Master::load_or_create(
            dir.path(),
            HeuristicConfig::default(),
            ConsensusPolicy::default(),
        )
        .unwrap();
        assert_eq!(master.verifying_key(), key, "pinned key must survive restart");
        assert_eq!(master.cert_digest(), cert_digest, "cert pin must survive restart");
        assert_eq!(master.config_version(), version);
        assert!(master.confirmed_bad().contains(&sha));
        master.current_bundle().unwrap().verify(&key).unwrap();
    }
}
