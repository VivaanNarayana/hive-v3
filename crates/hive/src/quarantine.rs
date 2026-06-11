//! Encrypted quarantine: Malicious files are moved out of the watch path
//! into sealed AES-256-GCM containers so the bytes can never execute.
//!
//! Each `<sha256>.qtn` file is self-contained:
//! `MAGIC || salt || nonce || AES-GCM(bincode(QuarantineEntry))`, with the
//! key derived from the node secret via Argon2id (same KDF as the trust
//! store). Tampering breaks GCM authentication and the entry is unreadable.

use std::path::{Path, PathBuf};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use hive_ai::derive_key;
use hive_core::{now_ts, ScanResult};

const MAGIC: &[u8; 8] = b"HIVEQT1\0";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineMeta {
    pub sha256: String,
    pub original_path: String,
    pub size: u64,
    pub confidence: f64,
    pub quarantined_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct QuarantineEntry {
    meta: QuarantineMeta,
    bytes: Vec<u8>,
}

pub struct Quarantine {
    dir: PathBuf,
    secret: String,
}

impl Quarantine {
    pub fn open(data_dir: &Path, secret: &str) -> Result<Self> {
        let dir = data_dir.join("quarantine");
        std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
        Ok(Quarantine {
            dir,
            secret: secret.to_string(),
        })
    }

    fn entry_path(&self, sha256: &str) -> PathBuf {
        self.dir.join(format!("{sha256}.qtn"))
    }

    /// Seal the file behind `scan` into the quarantine and delete the
    /// original. The original is only removed after the sealed container is
    /// durably written (no window where the bytes exist nowhere).
    pub fn quarantine(&self, scan: &ScanResult) -> Result<QuarantineMeta> {
        let source = Path::new(&scan.path);
        let bytes =
            std::fs::read(source).with_context(|| format!("read {}", source.display()))?;

        let meta = QuarantineMeta {
            sha256: scan.sha256.clone(),
            original_path: scan.path.clone(),
            size: bytes.len() as u64,
            confidence: scan.composite,
            quarantined_at: now_ts(),
        };
        let entry = QuarantineEntry {
            meta: meta.clone(),
            bytes,
        };

        let salt: [u8; SALT_LEN] = rand::random();
        let nonce: [u8; NONCE_LEN] = rand::random();
        let key = derive_key(&self.secret, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))?;
        let plaintext = bincode::serialize(&entry).context("encode entry")?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
            .map_err(|_| anyhow!("AES-GCM encryption failed"))?;

        let mut blob = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        let target = self.entry_path(&scan.sha256);
        std::fs::write(&target, blob).with_context(|| format!("write {}", target.display()))?;
        std::fs::remove_file(source)
            .with_context(|| format!("remove original {}", source.display()))?;
        Ok(meta)
    }

    fn decrypt_entry(&self, path: &Path) -> Result<QuarantineEntry> {
        let blob = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        if blob.len() < MAGIC.len() + SALT_LEN + NONCE_LEN || &blob[..MAGIC.len()] != MAGIC {
            bail!("bad quarantine header: {}", path.display());
        }
        let mut off = MAGIC.len();
        let salt = &blob[off..off + SALT_LEN];
        off += SALT_LEN;
        let nonce = &blob[off..off + NONCE_LEN];
        off += NONCE_LEN;
        let key = derive_key(&self.secret, salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce), &blob[off..])
            .map_err(|_| anyhow!("quarantine entry failed authentication (tampered or wrong secret)"))?;
        bincode::deserialize(&plaintext).context("decode entry")
    }

    pub fn list(&self) -> Result<Vec<QuarantineMeta>> {
        let mut entries = Vec::new();
        for item in std::fs::read_dir(&self.dir)? {
            let path = item?.path();
            if path.extension().is_some_and(|e| e == "qtn") {
                match self.decrypt_entry(&path) {
                    Ok(entry) => entries.push(entry.meta),
                    Err(e) => tracing::warn!("unreadable quarantine entry {}: {e}", path.display()),
                }
            }
        }
        entries.sort_by_key(|m| m.quarantined_at);
        Ok(entries)
    }

    /// Restore a quarantined file to `dest` (or its original path) and
    /// remove the container. Verifies content integrity by re-hashing.
    pub fn restore(&self, sha256: &str, dest: Option<&Path>) -> Result<PathBuf> {
        let container = self.entry_path(sha256);
        if !container.exists() {
            bail!("no quarantine entry for {sha256}");
        }
        let entry = self.decrypt_entry(&container)?;
        if hive_core::sha256_hex(&entry.bytes) != entry.meta.sha256 {
            bail!("quarantine content hash mismatch — refusing to restore");
        }
        let target = dest
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(&entry.meta.original_path));
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(&target, &entry.bytes)
            .with_context(|| format!("write {}", target.display()))?;
        std::fs::remove_file(&container).ok();
        Ok(target)
    }

    pub fn len(&self) -> usize {
        std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().is_some_and(|x| x == "qtn"))
                    .count()
            })
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_core::Verdict;

    fn scan_for(path: &Path, bytes: &[u8]) -> ScanResult {
        ScanResult {
            path: path.display().to_string(),
            sha256: hive_core::sha256_hex(bytes),
            size: bytes.len() as u64,
            mtime: 1,
            layers: vec![],
            matched_patterns: vec![],
            excerpt: vec![],
            composite: 0.95,
            verdict: Verdict::Malicious,
            config_version: 1,
        }
    }

    #[test]
    fn seal_and_restore_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.bin");
        std::fs::write(&bad, b"malicious bytes here").unwrap();
        let scan = scan_for(&bad, b"malicious bytes here");

        let q = Quarantine::open(dir.path(), "secret").unwrap();
        let meta = q.quarantine(&scan).unwrap();
        assert!(!bad.exists(), "original must be removed");
        assert_eq!(q.len(), 1);
        assert_eq!(meta.sha256, scan.sha256);

        let listed = q.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].original_path, scan.path);

        let restored = q.restore(&scan.sha256, None).unwrap();
        assert_eq!(restored, bad);
        assert_eq!(std::fs::read(&bad).unwrap(), b"malicious bytes here");
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn tampered_container_refuses_restore() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.bin");
        std::fs::write(&bad, b"payload").unwrap();
        let scan = scan_for(&bad, b"payload");

        let q = Quarantine::open(dir.path(), "secret").unwrap();
        q.quarantine(&scan).unwrap();

        let container = dir.path().join("quarantine").join(format!("{}.qtn", scan.sha256));
        let mut blob = std::fs::read(&container).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        std::fs::write(&container, blob).unwrap();

        assert!(q.restore(&scan.sha256, None).is_err());
    }

    #[test]
    fn wrong_secret_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad.bin");
        std::fs::write(&bad, b"payload").unwrap();
        let scan = scan_for(&bad, b"payload");

        Quarantine::open(dir.path(), "secret").unwrap().quarantine(&scan).unwrap();
        let q2 = Quarantine::open(dir.path(), "other").unwrap();
        assert!(q2.list().unwrap().is_empty());
        assert!(q2.restore(&scan.sha256, None).is_err());
    }
}
