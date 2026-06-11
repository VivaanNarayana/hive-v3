//! The integrated Hive v3 prototype demo.
//!
//! Spawns the Master AI plus agent nodes in-process over localhost QUIC,
//! then walks the full pipeline:
//!
//!   scan -> analyze -> quarantine -> report -> consensus -> signed update
//!        -> real-time protection on a previously unexposed node
//!
//! Also demonstrates the resident-scanner features (encrypted quarantine,
//! incremental sweeps, master restart), the hardening features (signed
//! reports, forged-report rejection), and P2P gossip: a brand-new node
//! synchronizing the hive's signed intelligence from a peer while the
//! Master is completely offline.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use hive_core::{HeuristicConfig, Verdict, TEST_SAMPLE_BODY};
use hive_master::{ConsensusPolicy, Master};

use crate::node::{Agent, AgentOptions};
use crate::print_result;

const BENIGN_BODY: &[u8] =
    b"Quarterly report: steady growth across all regions. Headcount stable.\n\
      Engineering shipped the v2 milestone on time and under budget.\n";

/// Deterministic pseudo-random bytes (xorshift64*) so every copy of the
/// demo dropper is byte-identical -> identical SHA-256 on every node.
fn pseudo_random(len: usize, mut state: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// An EICAR-style demo dropper: completely inert, but it carries the
/// behavioral fingerprints real heuristics look for — process-injection API
/// strings, an encoded-PowerShell launcher, and a 4 KiB high-entropy
/// "encrypted payload" blob.
fn demo_dropper_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"HIVE-DEMO-DROPPER v1.0 \x00 [inert test artifact, not executable]\n");
    bytes.extend_from_slice(b"stage1: VirtualAllocEx WriteProcessMemory CreateRemoteThread\n");
    bytes.extend_from_slice(b"stage2: powershell -enc SQBuAHYAbwBrAGUALQBNAGkAbQBpAGsAYQB0AHoA\n");
    bytes.extend_from_slice(b"stage3: cmd.exe /c reg add HKCU\\Software\\HiveDemo /f\n");
    bytes.extend_from_slice(b"--- encrypted payload follows ---\n");
    bytes.extend_from_slice(&pseudo_random(4096, 0x9E37_79B9_7F4A_7C15));
    bytes
}

fn banner(title: &str) {
    println!("\n=== {title} ===");
}

fn summarize(results: &[hive_core::ScanResult]) {
    for result in results {
        print_result(result, false);
    }
}

pub async fn run() -> Result<()> {
    println!("Hive v3 — integrated pipeline demo");
    println!("scan -> analyze -> quarantine -> report -> consensus -> signed update -> protection");

    // -- Layer 3: Master AI (persistent) --------------------------------------
    banner("STAGE 0: bootstrap the hive");
    let root = tempfile::tempdir().context("create demo workspace")?;
    let master_dir = root.path().join("master");
    let master = Master::load_or_create(
        &master_dir,
        HeuristicConfig::default(),
        ConsensusPolicy::default(),
    )?;
    let (cert_der, key_der) = master.cert_material();
    let server =
        hive_net::server_endpoint_with_cert("127.0.0.1:0".parse().unwrap(), cert_der, key_der)?;
    let master_addr = server.local_addr()?;
    let master_key = master.verifying_key();
    tokio::spawn(master.clone().serve(server.clone()));
    println!(
        "master AI up on {master_addr} (persistent state in data dir)\n\
         ed25519 key {}\n\
         TLS cert pin {}",
        hex::encode(master_key.to_bytes()),
        hex::encode(master.cert_digest()),
    );

    // -- Workspaces ------------------------------------------------------------
    let node_dirs = |name: &str| -> Result<(PathBuf, PathBuf)> {
        let watch = root.path().join(name).join("watch");
        let data = root.path().join(name).join("data");
        std::fs::create_dir_all(&watch)?;
        std::fs::create_dir_all(&data)?;
        Ok((watch, data))
    };
    let (alpha_watch, alpha_data) = node_dirs("alpha")?;
    let (beta_watch, beta_data) = node_dirs("beta")?;
    let (gamma_watch, gamma_data) = node_dirs("gamma")?;

    let dropper = demo_dropper_bytes();
    let dropper_sha = hive_core::sha256_hex(&dropper);

    // Benign files everywhere; the known-bad test sample on alpha; the
    // unknown dropper hits alpha and beta first. Gamma starts clean.
    for watch in [&alpha_watch, &beta_watch, &gamma_watch] {
        std::fs::write(watch.join("quarterly-report.txt"), BENIGN_BODY)?;
    }
    std::fs::write(alpha_watch.join("test-sample.bin"), TEST_SAMPLE_BODY)?;
    std::fs::write(alpha_watch.join("invoice-viewer.bin"), &dropper)?;
    std::fs::write(beta_watch.join("crack-tool.bin"), &dropper)?;
    println!(
        "planted unknown dropper (sha256 {}…) on alpha and beta; gamma is clean",
        &dropper_sha[..16]
    );

    // -- Layers 1+2+4: agent nodes ----------------------------------------------
    let start = |id: &str, data: PathBuf, peers: Vec<std::net::SocketAddr>| -> Result<Agent> {
        Agent::start(AgentOptions {
            node_id: id.to_string(),
            master_addr,
            data_dir: data,
            secret: format!("demo-secret-{id}"),
            pinned_key: Some(master_key), // demo wires the pinned key directly
            cert_pin: None,               // TOFU-pinned on first contact
            peers,
            quarantine_enabled: true,
        })
    };
    let alpha = start("node-alpha", alpha_data.clone(), vec![])?;
    let beta = start("node-beta", beta_data, vec![])?;
    let gamma = start("node-gamma", gamma_data.clone(), vec![])?;
    for agent in [&alpha, &beta, &gamma] {
        if !agent.wait_online(Duration::from_secs(10)).await {
            bail!("{} failed to come online", agent.node_id());
        }
    }
    println!("3 nodes joined the hive with pinned master key (config v1 synced + verified)");

    // -- STAGE 1: local detection + quarantine on alpha and beta -----------------
    banner("STAGE 1: scan + analyze + quarantine (local multi-layer heuristics)");
    println!("node-alpha sweep:");
    let alpha_sweep = alpha.sweep(&alpha_watch).await?;
    summarize(&alpha_sweep.results);
    println!("node-beta sweep:");
    let beta_sweep = beta.sweep(&beta_watch).await?;
    summarize(&beta_sweep.results);
    println!("node-gamma sweep (nothing suspicious on disk yet):");
    let gamma_sweep = gamma.sweep(&gamma_watch).await?;
    summarize(&gamma_sweep.results);

    let detected = |sweep: &crate::node::SweepSummary| {
        sweep
            .results
            .iter()
            .any(|r| r.sha256 == dropper_sha && r.verdict == Verdict::Malicious)
    };
    if !detected(&alpha_sweep) || !detected(&beta_sweep) {
        bail!("expected alpha and beta to flag the dropper heuristically");
    }
    if alpha_watch.join("invoice-viewer.bin").exists() {
        bail!("alpha should have quarantined the dropper");
    }
    println!(
        "\nalpha and beta flagged the dropper with NO hash intel (pure heuristics),\n\
         sealed it into encrypted quarantine (alpha: {} entries, beta: {}),\n\
         and reported it upstream.",
        alpha.quarantine().map(|q| q.len()).unwrap_or(0),
        beta.quarantine().map(|q| q.len()).unwrap_or(0),
    );

    // -- STAGE 2: consensus + signed update ---------------------------------------
    banner("STAGE 2: master consensus -> staged, signed heuristic update");
    for agent in [&alpha, &beta, &gamma] {
        if !agent.wait_config_version(2, Duration::from_secs(10)).await {
            bail!("{} did not receive config v2", agent.node_id());
        }
    }
    println!(
        "master reached quorum (2 distinct nodes, 100% malicious >= 66% policy),\n\
         staged config v2 (known-bad hash + derived byte signature), signed it\n\
         with ed25519, and broadcast it. All 3 nodes verified and applied v2."
    );
    println!(
        "  alpha config v{}, beta config v{}, gamma config v{}",
        alpha.config_version(),
        beta.config_version(),
        gamma.config_version()
    );

    // -- STAGE 3: real-time protection on gamma ------------------------------------
    banner("STAGE 3: dropper lands on node-gamma (real-time watcher, zero exposure)");
    let watcher_gamma = gamma.clone();
    let watcher_dir = gamma_watch.clone();
    tokio::spawn(async move {
        watcher_gamma.watch(&watcher_dir).await.ok();
    });
    tokio::time::sleep(Duration::from_millis(300)).await; // let the watcher arm

    let landing = gamma_watch.join("totally-legit-update.bin");
    std::fs::write(&landing, &dropper)?;
    println!("dropper written to {}", landing.display());

    let mut quarantined = false;
    for _ in 0..100 {
        if !landing.exists() && gamma.quarantine().map(|q| q.len()).unwrap_or(0) > 0 {
            quarantined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !quarantined {
        bail!("gamma's real-time watcher should have quarantined the dropper");
    }
    let record = gamma
        .trust_snapshot(|t| t.get(&dropper_sha).cloned())
        .context("gamma has no trust record for the dropper")?;
    if record.verdict != Verdict::Malicious || record.confidence != 1.0 {
        bail!("gamma should have hash-blocked the dropper at confidence 1.0");
    }
    println!(
        "\ngamma's real-time watcher caught the file within the debounce window and\n\
         hash-blocked it at confidence 1.00 — intelligence from hive consensus,\n\
         not local analysis — then sealed it into encrypted quarantine."
    );

    // -- STAGE 4: incremental sweeps -------------------------------------------------
    banner("STAGE 4: incremental scanning (trust-store cache)");
    let first = gamma.sweep(&gamma_watch).await?;
    let second = gamma.sweep(&gamma_watch).await?;
    println!(
        "sweep #1 under config v2: {} scanned, {} skipped\n\
         sweep #2 (nothing changed): {} scanned, {} skipped",
        first.results.len(),
        first.skipped,
        second.results.len(),
        second.skipped
    );
    if second.skipped == 0 || !second.results.is_empty() {
        bail!("second sweep should have been fully served from the cache");
    }
    println!("unchanged files were skipped without re-hashing; any config update\ninvalidates the cache by version mismatch.");

    // -- STAGE 5: master persistence ---------------------------------------------------
    banner("STAGE 5: master state survives restart");
    let reloaded = Master::load_or_create(
        &master_dir,
        HeuristicConfig::default(),
        ConsensusPolicy::default(),
    )?;
    if reloaded.verifying_key() != master_key {
        bail!("restarted master must keep the key nodes pinned");
    }
    if reloaded.config_version() != master.config_version() {
        bail!("restarted master lost config state");
    }
    println!(
        "a fresh master instance restored from the data dir: same ed25519 key\n\
         (nodes' pins stay valid), config v{}, {} confirmed known-bad hash(es).",
        reloaded.config_version(),
        reloaded.confirmed_bad().len()
    );

    // -- STAGE 6: hardening — forged reports are rejected ------------------------------
    banner("STAGE 6: hardening (signed reports, spoof rejection)");
    let rogue_secret: [u8; 32] = rand::random();
    let rogue_key = ed25519_dalek::SigningKey::from_bytes(&rogue_secret);
    let fake = hive_core::ThreatReport {
        node_id: "node-alpha".into(), // claims to be alpha
        sha256: "0".repeat(64),
        path: "fake.bin".into(),
        verdict: Verdict::Malicious,
        confidence: 1.0,
        layers: vec![],
        matched_patterns: vec![],
        excerpt: vec![0u8; 32],
        timestamp: hive_core::now_ts(),
    };
    let mut forged = hive_core::SignedReport::sign(&fake, &rogue_key)?;
    forged.payload[0] ^= 0xFF; // tampered after signing
    match master.ingest_signed(&forged) {
        Err(e) => println!("master rejected a tampered report: {e}"),
        Ok(_) => bail!("master must reject tampered reports"),
    }
    let version_before = master.config_version();
    println!(
        "consensus state untouched (config still v{version_before}); every accepted report\n\
         must carry a valid ed25519 signature, and quorum counts distinct identity\n\
         keys — one rogue peer cannot impersonate a quorum. Weights after tuning: {:?}",
        master.current_weights()
    );

    // -- STAGE 7: P2P gossip with the master OFFLINE -------------------------------------
    banner("STAGE 7: master goes dark — gossip keeps the hive alive");
    server.close(0u32.into(), b"demo: master offline");
    println!("master endpoint closed. spawning node-delta with only a peer address...");

    let (delta_watch, delta_data) = node_dirs("delta")?;
    std::fs::write(delta_watch.join("quarterly-report.txt"), BENIGN_BODY)?;
    let delta = Agent::start(AgentOptions {
        node_id: "node-delta".to_string(),
        master_addr, // dead — forces the peer-sync path
        data_dir: delta_data,
        secret: "demo-secret-node-delta".to_string(),
        pinned_key: Some(master_key), // pinned master key still verifies gossip
        cert_pin: None,
        peers: vec![alpha.gossip_addr()],
        quarantine_enabled: true,
    })?;
    if !delta.wait_config_version(2, Duration::from_secs(30)).await {
        bail!("delta should have synced config v2 from peer gossip");
    }
    println!(
        "delta synced signed config v{} from node-alpha via gossip — verified\n\
         against the pinned master key, with the master completely offline.",
        delta.config_version()
    );

    std::fs::write(delta_watch.join("invoice-final.bin"), &dropper)?;
    let delta_sweep = delta.sweep(&delta_watch).await?;
    summarize(&delta_sweep.results);
    let blocked = delta_sweep
        .results
        .iter()
        .find(|r| r.sha256 == dropper_sha)
        .context("delta did not scan the dropper")?;
    if blocked.verdict != Verdict::Malicious || blocked.composite != 1.0 {
        bail!("delta should have hash-blocked the dropper at confidence 1.0");
    }
    if delta.outbox_len() == 0 {
        bail!("delta's report should be queued in the outbox while the master is down");
    }
    println!(
        "\ndelta blocked + quarantined the dropper at confidence 1.00 using\n\
         peer-synced intelligence, and queued its report durably ({} pending)\n\
         for whenever the master returns.",
        delta.outbox_len()
    );

    // -- STAGE 8: summary -----------------------------------------------------------------
    banner("STAGE 8: pipeline summary");
    println!("master confirmed known-bad hashes:");
    for hash in master.confirmed_bad() {
        println!("  {hash}");
    }
    for (name, agent) in [
        ("alpha", &alpha),
        ("beta", &beta),
        ("gamma", &gamma),
        ("delta", &delta),
    ] {
        let (records, malicious) = agent.trust_snapshot(|t| {
            (
                t.len(),
                t.iter().filter(|r| r.verdict == Verdict::Malicious).count(),
            )
        });
        println!(
            "node-{name}: encrypted trust store holds {records} record(s), {malicious} malicious, {} quarantined",
            agent.quarantine().map(|q| q.len()).unwrap_or(0)
        );
    }
    println!(
        "\nPIPELINE COMPLETE: scan -> analyze -> quarantine -> report -> consensus\n\
         -> signed update -> real-time + gossip-powered protection"
    );

    drop(root); // clean up temp workspace
    Ok(())
}
