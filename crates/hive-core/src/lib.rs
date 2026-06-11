//! hive-core — shared types, wire protocol, and signed update bundles for Hive v3.
//!
//! Every other crate in the workspace depends on this one. It deliberately has
//! no networking or I/O so the protocol stays auditable in one place.

use std::collections::BTreeSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical known-bad test sample body (a harmless EICAR-style stand-in).
///
/// The real EICAR string is intentionally NOT used: writing it to disk would
/// trip the host's resident antivirus during demos. This body's SHA-256 is
/// seeded into the default known-bad set so the hash layer can be exercised.
pub const TEST_SAMPLE_BODY: &[u8] = b"HIVE-STANDARD-ANTIVIRUS-TEST-SAMPLE!$H+H*-v3\n";

/// SHA-256 (lowercase hex) of `TEST_SAMPLE_BODY`.
pub fn test_sample_sha256() -> String {
    sha256_hex(TEST_SAMPLE_BODY)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Verdicts and layer scores
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Clean => write!(f, "CLEAN"),
            Verdict::Suspicious => write!(f, "SUSPICIOUS"),
            Verdict::Malicious => write!(f, "MALICIOUS"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LayerKind {
    Hash,
    Entropy,
    Pe,
    Patterns,
    Histogram,
}

impl fmt::Display for LayerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LayerKind::Hash => write!(f, "hash"),
            LayerKind::Entropy => write!(f, "entropy"),
            LayerKind::Pe => write!(f, "pe"),
            LayerKind::Patterns => write!(f, "patterns"),
            LayerKind::Histogram => write!(f, "histogram"),
        }
    }
}

/// Output of one detection layer for one file, in `[0.0, 1.0]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerScore {
    pub layer: LayerKind,
    pub score: f64,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Heuristic configuration (the artifact the Master AI updates)
// ---------------------------------------------------------------------------

/// Ensemble weights per heuristic layer. The hash layer is not weighted: a
/// known-bad / known-good hash hit short-circuits the ensemble entirely.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerWeights {
    pub entropy: f64,
    pub pe: f64,
    pub patterns: f64,
    pub histogram: f64,
}

impl LayerWeights {
    pub fn for_kind(&self, kind: LayerKind) -> f64 {
        match kind {
            LayerKind::Hash => 0.0,
            LayerKind::Entropy => self.entropy,
            LayerKind::Pe => self.pe,
            LayerKind::Patterns => self.patterns,
            LayerKind::Histogram => self.histogram,
        }
    }
}

/// A byte signature matched by the pattern layer (Aho-Corasick).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ByteSignature {
    pub id: String,
    pub pattern: Vec<u8>,
    /// Contribution to the pattern-layer score when matched, in `[0.0, 1.0]`.
    pub severity: f64,
}

/// The complete, versioned heuristic state of a node. This is what the
/// Master AI stages, signs, and broadcasts as an update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicConfig {
    pub version: u32,
    pub weights: LayerWeights,
    pub suspicious_threshold: f64,
    pub malicious_threshold: f64,
    /// SHA-256 hex digests confirmed malicious (seeded + consensus-promoted).
    pub known_bad: BTreeSet<String>,
    /// SHA-256 hex digests explicitly trusted.
    pub known_good: BTreeSet<String>,
    pub signatures: Vec<ByteSignature>,
}

impl Default for HeuristicConfig {
    fn default() -> Self {
        let mut known_bad = BTreeSet::new();
        known_bad.insert(test_sample_sha256());

        let sig = |id: &str, pattern: &[u8], severity: f64| ByteSignature {
            id: id.to_string(),
            pattern: pattern.to_vec(),
            severity,
        };

        HeuristicConfig {
            version: 1,
            weights: LayerWeights {
                entropy: 0.8,
                pe: 1.0,
                patterns: 1.2,
                histogram: 0.5,
            },
            suspicious_threshold: 0.5,
            malicious_threshold: 0.8,
            known_bad,
            known_good: BTreeSet::new(),
            signatures: vec![
                sig("hive-test-sample", TEST_SAMPLE_BODY, 1.0),
                sig("api-virtualallocex", b"VirtualAllocEx", 0.35),
                sig("api-writeprocessmemory", b"WriteProcessMemory", 0.35),
                sig("api-createremotethread", b"CreateRemoteThread", 0.35),
                sig("powershell-encoded", b"powershell -enc", 0.6),
                sig("cmd-spawn", b"cmd.exe /c ", 0.2),
            ],
        }
    }
}

// ---------------------------------------------------------------------------
// Reports and scan results
// ---------------------------------------------------------------------------

/// Final per-file analysis result produced by the AI Manager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// File modification time (secs since epoch); 0 for in-memory scans.
    pub mtime: u64,
    pub layers: Vec<LayerScore>,
    pub matched_patterns: Vec<String>,
    /// First bytes of the file; the Master may derive a signature from it.
    pub excerpt: Vec<u8>,
    pub composite: f64,
    pub verdict: Verdict,
    pub config_version: u32,
}

/// What a node sends to the Master AI when a file is Suspicious or worse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatReport {
    pub node_id: String,
    pub sha256: String,
    pub path: String,
    pub verdict: Verdict,
    pub confidence: f64,
    pub layers: Vec<LayerScore>,
    pub matched_patterns: Vec<String>,
    pub excerpt: Vec<u8>,
    pub timestamp: u64,
}

impl ThreatReport {
    pub fn from_scan(node_id: &str, scan: &ScanResult) -> Self {
        ThreatReport {
            node_id: node_id.to_string(),
            sha256: scan.sha256.clone(),
            path: scan.path.clone(),
            verdict: scan.verdict,
            confidence: scan.composite,
            layers: scan.layers.clone(),
            matched_patterns: scan.matched_patterns.clone(),
            excerpt: scan.excerpt.clone(),
            timestamp: now_ts(),
        }
    }
}

// ---------------------------------------------------------------------------
// Signed update bundles
// ---------------------------------------------------------------------------

/// An ed25519-signed `HeuristicConfig`. Nodes refuse any bundle whose
/// signature does not verify against the pinned Master public key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateBundle {
    pub version: u32,
    /// bincode-serialized `HeuristicConfig` (the exact bytes that were signed).
    pub config_bytes: Vec<u8>,
    /// ed25519 signature over `config_bytes`.
    pub signature: Vec<u8>,
}

impl UpdateBundle {
    pub fn sign(config: &HeuristicConfig, key: &SigningKey) -> Result<Self> {
        let config_bytes = bincode::serialize(config).context("serialize config")?;
        let signature = key.sign(&config_bytes).to_bytes().to_vec();
        Ok(UpdateBundle {
            version: config.version,
            config_bytes,
            signature,
        })
    }

    /// Verify the signature and return the embedded config. Fails closed.
    pub fn verify(&self, key: &VerifyingKey) -> Result<HeuristicConfig> {
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("malformed signature length"))?;
        let sig = EdSignature::from_bytes(&sig_bytes);
        key.verify(&self.config_bytes, &sig)
            .map_err(|e| anyhow!("update bundle signature invalid: {e}"))?;
        let config: HeuristicConfig =
            bincode::deserialize(&self.config_bytes).context("deserialize config")?;
        if config.version != self.version {
            bail!("bundle version mismatch");
        }
        Ok(config)
    }
}

// ---------------------------------------------------------------------------
// Signed reports (node identity)
// ---------------------------------------------------------------------------

/// A `ThreatReport` signed by the reporting node's ed25519 identity key.
/// The Master counts consensus by distinct verified identity keys, so a
/// single rogue peer cannot spoof multiple reporters to poison consensus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedReport {
    /// bincode-serialized `ThreatReport` (the exact signed bytes).
    pub payload: Vec<u8>,
    /// ed25519 signature over `payload`.
    pub signature: Vec<u8>,
    /// The reporting node's identity public key (32 bytes).
    pub pubkey: Vec<u8>,
}

impl SignedReport {
    pub fn sign(report: &ThreatReport, key: &SigningKey) -> Result<Self> {
        let payload = bincode::serialize(report).context("serialize report")?;
        let signature = key.sign(&payload).to_bytes().to_vec();
        Ok(SignedReport {
            payload,
            signature,
            pubkey: key.verifying_key().to_bytes().to_vec(),
        })
    }

    /// Verify the signature and return (identity key hex, report).
    pub fn verify(&self) -> Result<(String, ThreatReport)> {
        let pk: [u8; 32] = self
            .pubkey
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("malformed identity key"))?;
        let pk = VerifyingKey::from_bytes(&pk).context("parse identity key")?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("malformed signature length"))?;
        pk.verify(&self.payload, &EdSignature::from_bytes(&sig_bytes))
            .map_err(|e| anyhow!("report signature invalid: {e}"))?;
        let report: ThreatReport =
            bincode::deserialize(&self.payload).context("deserialize report")?;
        Ok((hex::encode(self.pubkey.as_slice()), report))
    }
}

// ---------------------------------------------------------------------------
// Wire protocol
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    /// Node -> Master on connect: identity key + optional gossip address.
    Hello {
        node_id: String,
        pubkey: Vec<u8>,
        listen_addr: Option<String>,
    },
    /// Master -> Node reply: pinned key material, current signed config,
    /// and known peer gossip addresses.
    HelloAck {
        master_key: Vec<u8>,
        update: UpdateBundle,
        peers: Vec<String>,
    },
    /// Node -> Master threat intelligence (or Clean attestation), signed by
    /// the node's identity key.
    Report(SignedReport),
    /// Master -> Node staged heuristic update (also sent in HelloAck).
    Update(UpdateBundle),
    /// Peer -> Peer relay of a master-signed update bundle.
    Gossip(UpdateBundle),
    /// Peer -> Peer: ask for the newest signed bundle the peer holds.
    SyncRequest,
    Ack,
}

pub fn encode_message(msg: &Message) -> Result<Vec<u8>> {
    bincode::serialize(msg).context("encode message")
}

pub fn decode_message(bytes: &[u8]) -> Result<Message> {
    bincode::deserialize(bytes).context("decode message")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (SigningKey, VerifyingKey) {
        let secret: [u8; 32] = rand::random();
        let sk = SigningKey::from_bytes(&secret);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    #[test]
    fn update_bundle_roundtrip() {
        let (sk, vk) = keypair();
        let mut cfg = HeuristicConfig::default();
        cfg.version = 7;
        cfg.known_bad.insert("deadbeef".into());
        let bundle = UpdateBundle::sign(&cfg, &sk).unwrap();
        let got = bundle.verify(&vk).unwrap();
        assert_eq!(got.version, 7);
        assert!(got.known_bad.contains("deadbeef"));
    }

    #[test]
    fn tampered_bundle_rejected() {
        let (sk, vk) = keypair();
        let cfg = HeuristicConfig::default();
        let mut bundle = UpdateBundle::sign(&cfg, &sk).unwrap();
        // Flip one byte of the signed payload.
        let idx = bundle.config_bytes.len() / 2;
        bundle.config_bytes[idx] ^= 0xFF;
        assert!(bundle.verify(&vk).is_err());
    }

    #[test]
    fn wrong_key_rejected() {
        let (sk, _) = keypair();
        let (_, other_vk) = keypair();
        let bundle = UpdateBundle::sign(&HeuristicConfig::default(), &sk).unwrap();
        assert!(bundle.verify(&other_vk).is_err());
    }

    #[test]
    fn signed_report_roundtrip_and_forgery_rejected() {
        let (sk, _) = keypair();
        let report = ThreatReport {
            node_id: "n".into(),
            sha256: "a".repeat(64),
            path: "x".into(),
            verdict: Verdict::Malicious,
            confidence: 0.9,
            layers: vec![],
            matched_patterns: vec![],
            excerpt: vec![],
            timestamp: now_ts(),
        };
        let signed = SignedReport::sign(&report, &sk).unwrap();
        let (identity, got) = signed.verify().unwrap();
        assert_eq!(identity, hex::encode(sk.verifying_key().to_bytes()));
        assert_eq!(got.sha256, report.sha256);

        // Tampering with the payload breaks verification.
        let mut forged = signed.clone();
        forged.payload[0] ^= 0xFF;
        assert!(forged.verify().is_err());

        // Claiming someone else's identity breaks verification.
        let (other, _) = keypair();
        let mut spoofed = signed;
        spoofed.pubkey = other.verifying_key().to_bytes().to_vec();
        assert!(spoofed.verify().is_err());
    }

    #[test]
    fn default_config_seeds_test_sample() {
        let cfg = HeuristicConfig::default();
        assert!(cfg.known_bad.contains(&test_sample_sha256()));
        assert!(cfg.signatures.iter().any(|s| s.id == "hive-test-sample"));
    }
}
