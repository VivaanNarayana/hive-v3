//! Encrypted local trust storage.
//!
//! File trust records are serialized with bincode and sealed with
//! AES-256-GCM. The key is derived from a node secret via Argon2id with a
//! per-store random salt. Any tampering breaks GCM authentication, in which
//! case the store fails safe to empty (no silently trusted files).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use hive_core::{now_ts, ScanResult, Verdict};

const MAGIC: &[u8; 8] = b"HIVETS1\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustRecord {
    pub sha256: String,
    pub verdict: Verdict,
    pub confidence: f64,
    pub first_seen: u64,
    pub last_seen: u64,
    pub scan_count: u64,
    pub last_path: String,
    /// File size at last scan (incremental-scan cache key).
    pub size: u64,
    /// File mtime at last scan (incremental-scan cache key).
    pub mtime: u64,
    /// Heuristic config version the verdict was produced under.
    pub config_version: u32,
}

pub struct TrustStore {
    path: PathBuf,
    key: [u8; 32],
    salt: [u8; SALT_LEN],
    records: HashMap<String, TrustRecord>,
    /// path -> sha256 index for incremental-scan lookups.
    by_path: HashMap<String, String>,
}

/// Argon2id key derivation, shared with the quarantine store.
pub fn derive_key(secret: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(secret.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("argon2 key derivation failed: {e}"))?;
    Ok(key)
}

impl TrustStore {
    /// Open (or create) a trust store at `path`, keyed by `secret`.
    ///
    /// A corrupt or tampered store logs a warning and starts empty rather
    /// than trusting unauthenticated data.
    pub fn open(path: &Path, secret: &str) -> Result<Self> {
        if path.exists() {
            let blob = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            match Self::decrypt_blob(&blob, secret) {
                Ok((salt, key, records)) => {
                    let by_path = records
                        .values()
                        .map(|r: &TrustRecord| (r.last_path.clone(), r.sha256.clone()))
                        .collect();
                    return Ok(TrustStore {
                        path: path.to_path_buf(),
                        key,
                        salt,
                        records,
                        by_path,
                    })
                }
                Err(e) => {
                    tracing::warn!(
                        "trust store {} failed authentication ({e}); starting empty (fail-safe)",
                        path.display()
                    );
                }
            }
        }
        let salt: [u8; SALT_LEN] = rand::random();
        let key = derive_key(secret, &salt)?;
        Ok(TrustStore {
            path: path.to_path_buf(),
            key,
            salt,
            records: HashMap::new(),
            by_path: HashMap::new(),
        })
    }

    fn decrypt_blob(
        blob: &[u8],
        secret: &str,
    ) -> Result<([u8; SALT_LEN], [u8; 32], HashMap<String, TrustRecord>)> {
        if blob.len() < MAGIC.len() + SALT_LEN + NONCE_LEN || &blob[..MAGIC.len()] != MAGIC {
            bail!("bad header");
        }
        let mut off = MAGIC.len();
        let salt: [u8; SALT_LEN] = blob[off..off + SALT_LEN].try_into().unwrap();
        off += SALT_LEN;
        let nonce: [u8; NONCE_LEN] = blob[off..off + NONCE_LEN].try_into().unwrap();
        off += NONCE_LEN;
        let key = derive_key(secret, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce), &blob[off..])
            .map_err(|_| anyhow!("AES-GCM authentication failed"))?;
        let records = bincode::deserialize(&plaintext).context("decode records")?;
        Ok((salt, key, records))
    }

    pub fn save(&self) -> Result<()> {
        let plaintext = bincode::serialize(&self.records).context("encode records")?;
        let cipher = Aes256Gcm::new_from_slice(&self.key).map_err(|e| anyhow!("{e}"))?;
        let nonce_bytes: [u8; NONCE_LEN] = rand::random();
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
            .map_err(|_| anyhow!("AES-GCM encryption failed"))?;
        let mut blob = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&self.salt);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(&self.path, blob).with_context(|| format!("write {}", self.path.display()))
    }

    /// Fold a scan result into the trust history for that file hash.
    pub fn record(&mut self, scan: &ScanResult) {
        let now = now_ts();
        self.records
            .entry(scan.sha256.clone())
            .and_modify(|r| {
                r.verdict = scan.verdict;
                r.confidence = scan.composite;
                r.last_seen = now;
                r.scan_count += 1;
                r.last_path = scan.path.clone();
                r.size = scan.size;
                r.mtime = scan.mtime;
                r.config_version = scan.config_version;
            })
            .or_insert_with(|| TrustRecord {
                sha256: scan.sha256.clone(),
                verdict: scan.verdict,
                confidence: scan.composite,
                first_seen: now,
                last_seen: now,
                scan_count: 1,
                last_path: scan.path.clone(),
                size: scan.size,
                mtime: scan.mtime,
                config_version: scan.config_version,
            });
        self.by_path
            .insert(scan.path.clone(), scan.sha256.clone());
    }

    pub fn get(&self, sha256: &str) -> Option<&TrustRecord> {
        self.records.get(sha256)
    }

    /// Incremental-scan cache lookup: returns the prior record for `path`
    /// only if the file is unchanged (size + mtime match) AND the verdict
    /// was produced under the current config version. Any heuristic update
    /// invalidates the cache by version mismatch.
    pub fn cached_verdict(
        &self,
        path: &str,
        size: u64,
        mtime: u64,
        config_version: u32,
    ) -> Option<&TrustRecord> {
        let sha = self.by_path.get(path)?;
        let rec = self.records.get(sha)?;
        (rec.size == size
            && rec.mtime == mtime
            && mtime != 0
            && rec.config_version == config_version)
            .then_some(rec)
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &TrustRecord> {
        self.records.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(hash: &str, verdict: Verdict) -> ScanResult {
        ScanResult {
            path: "f.bin".into(),
            sha256: hash.into(),
            size: 1,
            mtime: 1000,
            layers: vec![],
            matched_patterns: vec![],
            excerpt: vec![],
            composite: 0.9,
            verdict,
            config_version: 1,
        }
    }

    #[test]
    fn cached_verdict_hits_and_invalidates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.db");
        let mut store = TrustStore::open(&path, "s").unwrap();
        store.record(&scan(&"a".repeat(64), Verdict::Clean));

        // Unchanged file, same config version -> cache hit.
        assert!(store.cached_verdict("f.bin", 1, 1000, 1).is_some());
        // Modified file -> miss.
        assert!(store.cached_verdict("f.bin", 1, 2000, 1).is_none());
        assert!(store.cached_verdict("f.bin", 2, 1000, 1).is_none());
        // Config update -> miss (forces re-evaluation).
        assert!(store.cached_verdict("f.bin", 1, 1000, 2).is_none());
        // Unknown path -> miss.
        assert!(store.cached_verdict("other.bin", 1, 1000, 1).is_none());
    }

    #[test]
    fn roundtrip_persists_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.db");
        {
            let mut store = TrustStore::open(&path, "secret-a").unwrap();
            store.record(&scan(&"a".repeat(64), Verdict::Malicious));
            store.record(&scan(&"b".repeat(64), Verdict::Clean));
            store.save().unwrap();
        }
        let store = TrustStore::open(&path, "secret-a").unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.get(&"a".repeat(64)).unwrap().verdict,
            Verdict::Malicious
        );
    }

    #[test]
    fn tampered_store_fails_safe_to_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.db");
        {
            let mut store = TrustStore::open(&path, "secret-a").unwrap();
            store.record(&scan(&"a".repeat(64), Verdict::Clean));
            store.save().unwrap();
        }
        // Flip one ciphertext byte.
        let mut blob = std::fs::read(&path).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        std::fs::write(&path, blob).unwrap();

        let store = TrustStore::open(&path, "secret-a").unwrap();
        assert!(store.is_empty(), "tampered store must not yield records");
    }

    #[test]
    fn wrong_secret_fails_safe_to_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.db");
        {
            let mut store = TrustStore::open(&path, "secret-a").unwrap();
            store.record(&scan(&"a".repeat(64), Verdict::Clean));
            store.save().unwrap();
        }
        let store = TrustStore::open(&path, "wrong-secret").unwrap();
        assert!(store.is_empty());
    }
}
