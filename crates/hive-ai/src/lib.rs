//! hive-ai — Layer 2: the per-node AI Manager.
//!
//! Takes raw layer scores from the engine and produces verdicts via a
//! weighted ensemble with a logistic squash, then persists trust decisions
//! into an AES-256-GCM encrypted local store.

pub mod trust;

use hive_core::{HeuristicConfig, LayerKind, ScanResult, Verdict};
use hive_engine::{HashStatus, RawScan};

pub use trust::{derive_key, TrustRecord, TrustStore};

/// Logistic squash centered so a 0.45 weighted average maps to 0.5.
fn squash(raw: f64) -> f64 {
    1.0 / (1.0 + (-10.0 * (raw - 0.45)).exp())
}

/// Turn a raw engine scan into a final verdict using the active config.
///
/// Rules, in priority order:
///   1. Known-good hash  -> Clean (confidence 0.0), full short-circuit.
///   2. Known-bad hash   -> Malicious (confidence 1.0), full short-circuit.
///   3. Otherwise: weighted average of applicable heuristic layers
///      (entropy, patterns, histogram, and PE when the file is a PE),
///      squashed through a logistic curve and thresholded.
pub fn analyze(raw: RawScan, config: &HeuristicConfig) -> ScanResult {
    let (composite, verdict) = match raw.hash_status {
        HashStatus::KnownGood => (0.0, Verdict::Clean),
        HashStatus::KnownBad => (1.0, Verdict::Malicious),
        HashStatus::Unknown => {
            let mut weighted = 0.0_f64;
            let mut total_weight = 0.0_f64;
            for layer in &raw.layers {
                if layer.layer == LayerKind::Hash {
                    continue; // hash is an override layer, not an ensemble vote
                }
                let w = config.weights.for_kind(layer.layer);
                weighted += w * layer.score;
                total_weight += w;
            }
            let avg = if total_weight > 0.0 {
                weighted / total_weight
            } else {
                0.0
            };
            let composite = squash(avg);
            let verdict = if composite >= config.malicious_threshold {
                Verdict::Malicious
            } else if composite >= config.suspicious_threshold {
                Verdict::Suspicious
            } else {
                Verdict::Clean
            };
            (composite, verdict)
        }
    };

    ScanResult {
        path: raw.path,
        sha256: raw.sha256,
        size: raw.size,
        mtime: raw.mtime,
        layers: raw.layers,
        matched_patterns: raw.matched_patterns,
        excerpt: raw.excerpt,
        composite,
        verdict,
        config_version: config.version,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_core::LayerScore;

    fn raw(hash_status: HashStatus, layers: Vec<(LayerKind, f64)>) -> RawScan {
        RawScan {
            path: "x".into(),
            sha256: "0".repeat(64),
            size: 100,
            mtime: 0,
            hash_status,
            layers: layers
                .into_iter()
                .map(|(layer, score)| LayerScore {
                    layer,
                    score,
                    detail: String::new(),
                })
                .collect(),
            matched_patterns: vec![],
            excerpt: vec![],
        }
    }

    #[test]
    fn known_bad_short_circuits_to_malicious() {
        let cfg = HeuristicConfig::default();
        let r = analyze(raw(HashStatus::KnownBad, vec![(LayerKind::Entropy, 0.0)]), &cfg);
        assert_eq!(r.verdict, Verdict::Malicious);
        assert_eq!(r.composite, 1.0);
    }

    #[test]
    fn known_good_short_circuits_to_clean() {
        let cfg = HeuristicConfig::default();
        let r = analyze(raw(HashStatus::KnownGood, vec![(LayerKind::Entropy, 1.0)]), &cfg);
        assert_eq!(r.verdict, Verdict::Clean);
    }

    #[test]
    fn hot_layers_yield_malicious() {
        let cfg = HeuristicConfig::default();
        let r = analyze(
            raw(
                HashStatus::Unknown,
                vec![
                    (LayerKind::Hash, 0.0),
                    (LayerKind::Entropy, 1.0),
                    (LayerKind::Patterns, 1.0),
                    (LayerKind::Histogram, 0.6),
                ],
            ),
            &cfg,
        );
        assert_eq!(r.verdict, Verdict::Malicious, "composite={}", r.composite);
    }

    #[test]
    fn cold_layers_yield_clean() {
        let cfg = HeuristicConfig::default();
        let r = analyze(
            raw(
                HashStatus::Unknown,
                vec![
                    (LayerKind::Hash, 0.0),
                    (LayerKind::Entropy, 0.0),
                    (LayerKind::Patterns, 0.0),
                    (LayerKind::Histogram, 0.05),
                ],
            ),
            &cfg,
        );
        assert_eq!(r.verdict, Verdict::Clean, "composite={}", r.composite);
    }

    #[test]
    fn patterns_alone_yield_suspicious() {
        let cfg = HeuristicConfig::default();
        let r = analyze(
            raw(
                HashStatus::Unknown,
                vec![
                    (LayerKind::Hash, 0.0),
                    (LayerKind::Entropy, 0.0),
                    (LayerKind::Patterns, 1.0),
                    (LayerKind::Histogram, 0.0),
                ],
            ),
            &cfg,
        );
        assert_eq!(r.verdict, Verdict::Suspicious, "composite={}", r.composite);
    }
}
