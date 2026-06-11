//! hive-engine — Layer 1: the local multi-layer scan engine.
//!
//! Five detection layers run over every file:
//!   1. Hash       — SHA-256 lookup against known-bad / known-good sets
//!   2. Entropy    — Shannon entropy, whole-file + sliding windows
//!   3. PE/ELF     — structural heuristics on executables (goblin)
//!   4. Patterns   — Aho-Corasick byte-signature matching
//!   5. Histogram  — 256-bucket byte-distribution statistics
//!
//! Zip archives are unpacked (bounded: entry count, per-entry size, no
//! nested archives) and each entry runs through the same layers; the
//! archive inherits its worst entry's scores.
//!
//! The engine only produces raw per-layer scores; verdicts are the job of the
//! AI Manager (hive-ai), so heuristics and policy stay decoupled.

use std::io::Read;
use std::path::Path;

use aho_corasick::AhoCorasick;
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use hive_core::{sha256_hex, HeuristicConfig, LayerKind, LayerScore};

/// Files larger than this are skipped (prototype guard).
const MAX_FILE_SIZE: u64 = 128 * 1024 * 1024;
/// How many leading bytes are captured for Master-side signature derivation.
const EXCERPT_LEN: usize = 64;
/// Zip-bomb guards: bounded entry count and decompressed size, depth 1 only.
const MAX_ZIP_ENTRIES: usize = 64;
const MAX_ZIP_ENTRY_SIZE: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashStatus {
    KnownBad,
    KnownGood,
    Unknown,
}

/// Raw engine output for one file. No verdict yet — see `hive-ai`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawScan {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// File modification time (secs since epoch); 0 for in-memory scans.
    pub mtime: u64,
    pub hash_status: HashStatus,
    pub layers: Vec<LayerScore>,
    pub matched_patterns: Vec<String>,
    pub excerpt: Vec<u8>,
}

/// Modification time as seconds since the epoch (0 if unavailable).
pub fn file_mtime(meta: &std::fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct Engine {
    config: HeuristicConfig,
    matcher: Option<AhoCorasick>,
    /// (signature id, severity), index-aligned with the matcher's patterns.
    sig_meta: Vec<(String, f64)>,
}

impl Engine {
    pub fn new(config: HeuristicConfig) -> Self {
        let sig_meta: Vec<(String, f64)> = config
            .signatures
            .iter()
            .map(|s| (s.id.clone(), s.severity))
            .collect();
        let matcher = if config.signatures.is_empty() {
            None
        } else {
            AhoCorasick::new(config.signatures.iter().map(|s| s.pattern.as_slice())).ok()
        };
        Engine {
            config,
            matcher,
            sig_meta,
        }
    }

    pub fn config(&self) -> &HeuristicConfig {
        &self.config
    }

    pub fn scan_file(&self, path: &Path) -> Result<RawScan> {
        let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if meta.len() > MAX_FILE_SIZE {
            bail!("file too large: {}", path.display());
        }
        let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let mut scan = self.scan_bytes(&path.display().to_string(), &data);
        scan.mtime = file_mtime(&meta);
        Ok(scan)
    }

    /// Recursively scan a directory in parallel. Unreadable files are skipped.
    pub fn scan_dir(&self, dir: &Path) -> Vec<RawScan> {
        let files: Vec<_> = WalkDir::new(dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.path().to_path_buf())
            .collect();
        self.scan_paths(&files)
    }

    /// Scan an explicit set of files in parallel. Unreadable files are skipped.
    pub fn scan_paths(&self, files: &[std::path::PathBuf]) -> Vec<RawScan> {
        files
            .par_iter()
            .filter_map(|path| match self.scan_file(path) {
                Ok(scan) => Some(scan),
                Err(e) => {
                    tracing::warn!("skipping {}: {e}", path.display());
                    None
                }
            })
            .collect()
    }

    pub fn scan_bytes(&self, path: &str, data: &[u8]) -> RawScan {
        self.scan_bytes_at_depth(path, data, 0)
    }

    fn scan_bytes_at_depth(&self, path: &str, data: &[u8], depth: usize) -> RawScan {
        let sha256 = sha256_hex(data);

        let hash_status = if self.config.known_bad.contains(&sha256) {
            HashStatus::KnownBad
        } else if self.config.known_good.contains(&sha256) {
            HashStatus::KnownGood
        } else {
            HashStatus::Unknown
        };
        let hash_layer = LayerScore {
            layer: LayerKind::Hash,
            score: if hash_status == HashStatus::KnownBad { 1.0 } else { 0.0 },
            detail: match hash_status {
                HashStatus::KnownBad => {
                    format!("sha256 in known-bad set (config v{})", self.config.version)
                }
                HashStatus::KnownGood => "sha256 in known-good set".to_string(),
                HashStatus::Unknown => "no hash intelligence".to_string(),
            },
        };

        let (patterns_layer, matched_patterns) = self.patterns_layer(data);
        let mut layers = vec![
            hash_layer,
            entropy_layer(data),
            patterns_layer,
            histogram_layer(data),
        ];
        if let Some(binary) = binary_layer(data) {
            layers.push(binary);
        }

        let mut scan = RawScan {
            path: path.to_string(),
            sha256,
            size: data.len() as u64,
            mtime: 0,
            hash_status,
            layers,
            matched_patterns,
            excerpt: data[..data.len().min(EXCERPT_LEN)].to_vec(),
        };

        // Look inside zip archives (top level only — no nested recursion).
        if depth == 0 {
            for entry in self.scan_zip_entries(path, data) {
                merge_archive_entry(&mut scan, entry);
            }
        }
        scan
    }

    /// Scan each entry of a zip archive through the same layers, with
    /// zip-bomb guards: bounded entry count, bounded decompressed size per
    /// entry, and no recursion into nested archives.
    fn scan_zip_entries(&self, path: &str, data: &[u8]) -> Vec<RawScan> {
        if data.len() < 4 || &data[..4] != b"PK\x03\x04" {
            return Vec::new();
        }
        let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) else {
            return Vec::new();
        };
        let mut scans = Vec::new();
        for i in 0..archive.len().min(MAX_ZIP_ENTRIES) {
            let Ok(mut entry) = archive.by_index(i) else {
                continue;
            };
            if entry.is_dir() || entry.size() > MAX_ZIP_ENTRY_SIZE {
                continue;
            }
            let name = entry.name().to_string();
            let mut bytes = Vec::new();
            // Hard cap the actual read regardless of the declared size.
            if entry
                .by_ref()
                .take(MAX_ZIP_ENTRY_SIZE + 1)
                .read_to_end(&mut bytes)
                .is_err()
                || bytes.len() as u64 > MAX_ZIP_ENTRY_SIZE
            {
                continue;
            }
            scans.push(self.scan_bytes_at_depth(&format!("{path}!{name}"), &bytes, 1));
        }
        scans
    }

    fn patterns_layer(&self, data: &[u8]) -> (LayerScore, Vec<String>) {
        let mut matched: Vec<String> = Vec::new();
        let mut score = 0.0_f64;
        if let Some(matcher) = &self.matcher {
            for m in matcher.find_iter(data) {
                let (id, severity) = &self.sig_meta[m.pattern().as_usize()];
                if !matched.contains(id) {
                    matched.push(id.clone());
                    score += severity;
                }
            }
        }
        let detail = if matched.is_empty() {
            "no signature matches".to_string()
        } else {
            format!("matched: {}", matched.join(", "))
        };
        (
            LayerScore {
                layer: LayerKind::Patterns,
                score: score.min(1.0),
                detail,
            },
            matched,
        )
    }
}

// ---------------------------------------------------------------------------
// Entropy layer
// ---------------------------------------------------------------------------

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Map raw entropy (0..8 bits/byte) onto a suspicion score.
/// Plain text sits around 4-5; compressed/encrypted payloads above 7.
fn map_entropy(e: f64) -> f64 {
    if e < 5.0 {
        0.0
    } else if e < 6.5 {
        (e - 5.0) / 1.5 * 0.3
    } else if e < 7.5 {
        0.3 + (e - 6.5) * 0.7
    } else {
        1.0
    }
}

fn entropy_layer(data: &[u8]) -> LayerScore {
    let whole = shannon_entropy(data);
    // Sliding windows catch a small packed blob inside a large benign file.
    let mut max_window = 0.0_f64;
    if data.len() >= 512 {
        let mut start = 0;
        while start + 256 <= data.len() {
            max_window = max_window.max(shannon_entropy(&data[start..start + 256]));
            start += 128;
        }
    }
    let score = map_entropy(whole).max(map_entropy(max_window) * 0.85);
    LayerScore {
        layer: LayerKind::Entropy,
        score,
        detail: format!("whole={whole:.2} bits/byte, max_window={max_window:.2}"),
    }
}

// ---------------------------------------------------------------------------
// Byte-histogram layer
// ---------------------------------------------------------------------------

fn histogram_layer(data: &[u8]) -> LayerScore {
    if data.is_empty() {
        return LayerScore {
            layer: LayerKind::Histogram,
            score: 0.0,
            detail: "empty file".to_string(),
        };
    }
    let mut counts = [0u64; 256];
    let mut printable = 0u64;
    for &b in data {
        counts[b as usize] += 1;
        if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
            printable += 1;
        }
    }
    let n = data.len() as f64;
    let expected = n / 256.0;
    // Chi-square distance from a uniform byte distribution. Encrypted/packed
    // data is near-uniform (low chi2); text is heavily concentrated (high).
    let chi2: f64 = counts
        .iter()
        .map(|&c| {
            let d = c as f64 - expected;
            d * d / expected
        })
        .sum();
    let uniformity = 1.0 / (1.0 + chi2 / n);
    let printable_ratio = printable as f64 / n;
    // Near-uniform AND non-printable bytes => looks packed/encrypted.
    let score = (uniformity * (1.0 - printable_ratio)).clamp(0.0, 1.0);
    LayerScore {
        layer: LayerKind::Histogram,
        score,
        detail: format!("uniformity={uniformity:.2}, printable={printable_ratio:.2}"),
    }
}

// ---------------------------------------------------------------------------
// Archive merging
// ---------------------------------------------------------------------------

/// Fold a zip entry's scan into the archive's: the archive inherits its
/// worst entry's per-layer scores, pattern matches, and known-bad status.
fn merge_archive_entry(archive: &mut RawScan, entry: RawScan) {
    if entry.hash_status == HashStatus::KnownBad {
        archive.hash_status = HashStatus::KnownBad;
        if let Some(hash) = archive.layers.iter_mut().find(|l| l.layer == LayerKind::Hash) {
            hash.score = 1.0;
            hash.detail = format!("{}: sha256 in known-bad set", entry.path);
        }
    }
    for layer in entry.layers {
        if layer.layer == LayerKind::Hash {
            continue; // handled via hash_status above
        }
        match archive.layers.iter_mut().find(|l| l.layer == layer.layer) {
            Some(existing) => {
                if layer.score > existing.score {
                    existing.score = layer.score;
                    existing.detail = format!("{}: {}", entry.path, layer.detail);
                }
            }
            None => archive.layers.push(LayerScore {
                layer: layer.layer,
                score: layer.score,
                detail: format!("{}: {}", entry.path, layer.detail),
            }),
        }
    }
    for pattern in entry.matched_patterns {
        if !archive.matched_patterns.contains(&pattern) {
            archive.matched_patterns.push(pattern);
        }
    }
}

// ---------------------------------------------------------------------------
// Binary structure layer (PE + ELF)
// ---------------------------------------------------------------------------

/// Structural heuristics for executables. Returns `None` for non-binaries
/// (the layer is simply not applicable).
fn binary_layer(data: &[u8]) -> Option<LayerScore> {
    if data.len() >= 2 && &data[..2] == b"MZ" {
        pe_layer(data)
    } else if data.len() >= 4 && &data[..4] == b"\x7fELF" {
        elf_layer(data)
    } else {
        None
    }
}

/// ELF program flags.
const PF_X: u32 = 1;
const PF_W: u32 = 2;

fn elf_layer(data: &[u8]) -> Option<LayerScore> {
    let elf = match goblin::elf::Elf::parse(data) {
        Ok(elf) => elf,
        Err(_) => {
            return Some(LayerScore {
                layer: LayerKind::Pe,
                score: 0.4,
                detail: "ELF magic present but parse failed (corrupt/obfuscated)".to_string(),
            })
        }
    };

    let mut score = 0.0_f64;
    let mut notes: Vec<String> = Vec::new();
    let mut max_segment_entropy = 0.0_f64;
    let mut wx_hit = false;

    for ph in &elf.program_headers {
        if !wx_hit && ph.p_flags & PF_X != 0 && ph.p_flags & PF_W != 0 {
            wx_hit = true;
            score += 0.35;
            notes.push("writable+executable segment".to_string());
        }
        let start = ph.p_offset as usize;
        let len = ph.p_filesz as usize;
        if len > 0 && start.saturating_add(len) <= data.len() {
            max_segment_entropy =
                max_segment_entropy.max(shannon_entropy(&data[start..start + len]));
        }
    }

    if max_segment_entropy > 7.2 {
        score += 0.3;
        notes.push(format!("high-entropy segment ({max_segment_entropy:.2})"));
    }

    if elf.section_headers.is_empty() && data.len() > 4096 {
        score += 0.2;
        notes.push("section headers stripped (likely packed)".to_string());
    }
    if elf.dynsyms.is_empty() && !elf.program_headers.is_empty() && data.len() > 16384 {
        score += 0.2;
        notes.push("no dynamic symbols in a large binary (likely static-packed)".to_string());
    }

    let detail = if notes.is_empty() {
        "ELF: no structural anomalies".to_string()
    } else {
        format!("ELF: {}", notes.join("; "))
    };
    Some(LayerScore {
        layer: LayerKind::Pe,
        score: score.min(1.0),
        detail,
    })
}

// ---------------------------------------------------------------------------
// PE layer
// ---------------------------------------------------------------------------

const SEC_EXECUTE: u32 = 0x2000_0000;
const SEC_WRITE: u32 = 0x8000_0000;
const PACKER_SECTIONS: &[&str] = &[
    "upx0", "upx1", ".upx", ".packed", ".themida", ".vmp0", ".vmp1", ".aspack", ".petite",
];
const INJECTION_IMPORTS: &[&str] = &[
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "QueueUserAPC",
];

fn pe_layer(data: &[u8]) -> Option<LayerScore> {
    if data.len() < 64 {
        return None;
    }
    let pe = match goblin::pe::PE::parse(data) {
        Ok(pe) => pe,
        Err(_) => {
            return Some(LayerScore {
                layer: LayerKind::Pe,
                score: 0.4,
                detail: "MZ header present but PE parse failed (corrupt/obfuscated)".to_string(),
            })
        }
    };

    let mut score = 0.0_f64;
    let mut notes: Vec<String> = Vec::new();
    let mut max_section_entropy = 0.0_f64;
    let mut packer_hit = false;
    let mut wx_hit = false;

    for sec in &pe.sections {
        let name = sec.name().unwrap_or("").to_string();
        let lname = name.to_lowercase();
        if !packer_hit && PACKER_SECTIONS.iter().any(|p| lname.contains(p)) {
            packer_hit = true;
            score += 0.35;
            notes.push(format!("packer section '{name}'"));
        }
        if !wx_hit && sec.characteristics & SEC_EXECUTE != 0 && sec.characteristics & SEC_WRITE != 0
        {
            wx_hit = true;
            score += 0.35;
            notes.push(format!("writable+executable section '{name}'"));
        }
        let start = sec.pointer_to_raw_data as usize;
        let len = sec.size_of_raw_data as usize;
        if len > 0 && start.saturating_add(len) <= data.len() {
            max_section_entropy = max_section_entropy.max(shannon_entropy(&data[start..start + len]));
        }
    }

    if max_section_entropy > 7.2 {
        score += 0.3;
        notes.push(format!("high-entropy section ({max_section_entropy:.2})"));
    }

    let injection_hits = pe
        .imports
        .iter()
        .filter(|imp| INJECTION_IMPORTS.contains(&imp.name.as_ref()))
        .count();
    if injection_hits >= 3 {
        score += 0.4;
        notes.push(format!("{injection_hits} process-injection imports"));
    } else if injection_hits == 2 {
        score += 0.2;
        notes.push("2 process-injection imports".to_string());
    }

    if pe.imports.len() < 3 && data.len() > 4096 {
        score += 0.2;
        notes.push("import table nearly empty (likely packed)".to_string());
    }

    let detail = if notes.is_empty() {
        "no structural anomalies".to_string()
    } else {
        notes.join("; ")
    };
    Some(LayerScore {
        layer: LayerKind::Pe,
        score: score.min(1.0),
        detail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_core::TEST_SAMPLE_BODY;

    fn pseudo_random(len: usize) -> Vec<u8> {
        // Deterministic xorshift so tests are stable.
        let mut state = 0x2545F491_4F6CDD1D_u64;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn entropy_of_constant_data_is_zero() {
        assert_eq!(shannon_entropy(&[0u8; 4096]), 0.0);
    }

    #[test]
    fn entropy_of_random_data_is_high() {
        let e = shannon_entropy(&pseudo_random(65536));
        assert!(e > 7.5, "entropy was {e}");
    }

    #[test]
    fn known_bad_hash_is_flagged() {
        let engine = Engine::new(HeuristicConfig::default());
        let scan = engine.scan_bytes("test-sample", TEST_SAMPLE_BODY);
        assert_eq!(scan.hash_status, HashStatus::KnownBad);
        let hash = scan
            .layers
            .iter()
            .find(|l| l.layer == LayerKind::Hash)
            .unwrap();
        assert_eq!(hash.score, 1.0);
    }

    #[test]
    fn pattern_layer_matches_signatures() {
        let engine = Engine::new(HeuristicConfig::default());
        let data = b"some bytes VirtualAllocEx more WriteProcessMemory end";
        let scan = engine.scan_bytes("mem", data);
        assert!(scan
            .matched_patterns
            .iter()
            .any(|p| p == "api-virtualallocex"));
        assert!(scan
            .matched_patterns
            .iter()
            .any(|p| p == "api-writeprocessmemory"));
    }

    #[test]
    fn benign_text_scores_low_everywhere() {
        let engine = Engine::new(HeuristicConfig::default());
        let data = b"The quarterly report shows steady growth across all regions.\n".repeat(64);
        let scan = engine.scan_bytes("report.txt", &data);
        for layer in &scan.layers {
            assert!(layer.score < 0.2, "{} scored {}", layer.layer, layer.score);
        }
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                writer.start_file(*name, opts).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn zip_with_known_bad_entry_is_flagged() {
        let engine = Engine::new(HeuristicConfig::default());
        let archive = make_zip(&[
            ("readme.txt", b"perfectly normal documentation"),
            ("payload.bin", TEST_SAMPLE_BODY),
        ]);
        let scan = engine.scan_bytes("bundle.zip", &archive);
        assert_eq!(scan.hash_status, HashStatus::KnownBad);
        let hash = scan.layers.iter().find(|l| l.layer == LayerKind::Hash).unwrap();
        assert_eq!(hash.score, 1.0);
        assert!(hash.detail.contains("payload.bin"));
    }

    #[test]
    fn zip_entry_patterns_propagate_to_archive() {
        let engine = Engine::new(HeuristicConfig::default());
        let archive = make_zip(&[(
            "tool.bin",
            b"VirtualAllocEx WriteProcessMemory CreateRemoteThread".as_slice(),
        )]);
        let scan = engine.scan_bytes("tools.zip", &archive);
        assert!(scan
            .matched_patterns
            .iter()
            .any(|p| p == "api-createremotethread"));
        let patterns = scan
            .layers
            .iter()
            .find(|l| l.layer == LayerKind::Patterns)
            .unwrap();
        assert!(patterns.score > 0.9, "patterns scored {}", patterns.score);
        assert!(patterns.detail.contains("tool.bin"));
    }

    #[test]
    fn benign_zip_stays_clean() {
        let engine = Engine::new(HeuristicConfig::default());
        let body = b"The quarterly report shows steady growth.\n".repeat(32);
        let archive = make_zip(&[("report.txt", body.as_slice())]);
        let scan = engine.scan_bytes("docs.zip", &archive);
        assert_eq!(scan.hash_status, HashStatus::Unknown);
        let patterns = scan
            .layers
            .iter()
            .find(|l| l.layer == LayerKind::Patterns)
            .unwrap();
        assert_eq!(patterns.score, 0.0);
    }

    #[test]
    fn corrupt_elf_gets_structural_suspicion() {
        let engine = Engine::new(HeuristicConfig::default());
        let mut data = b"\x7fELF".to_vec();
        data.extend_from_slice(&[0u8; 100]);
        let scan = engine.scan_bytes("weird.elf", &data);
        let binary = scan
            .layers
            .iter()
            .find(|l| l.layer == LayerKind::Pe)
            .expect("ELF magic should engage the binary layer");
        assert!(binary.score > 0.0);
        assert!(binary.detail.contains("ELF"));
    }

    #[test]
    fn random_blob_trips_entropy_and_histogram() {
        let engine = Engine::new(HeuristicConfig::default());
        let scan = engine.scan_bytes("blob.bin", &pseudo_random(8192));
        let entropy = scan
            .layers
            .iter()
            .find(|l| l.layer == LayerKind::Entropy)
            .unwrap();
        assert!(entropy.score > 0.9);
        let hist = scan
            .layers
            .iter()
            .find(|l| l.layer == LayerKind::Histogram)
            .unwrap();
        assert!(hist.score > 0.3, "histogram scored {}", hist.score);
    }
}
