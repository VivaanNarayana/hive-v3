//! hive — Hive v3 CLI: scan locally, run a node, run the Master AI, or run
//! the fully integrated demo pipeline.

mod demo;
mod node;
mod quarantine;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::VerifyingKey;

use hive_ai::analyze;
use hive_core::{HeuristicConfig, ScanResult, Verdict};
use hive_engine::Engine;
use hive_master::{ConsensusPolicy, Master};

#[derive(Parser)]
#[command(
    name = "hive",
    version,
    about = "Hive v3 — security-first, Rust-based AI antivirus with P2P threat intelligence"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a file or directory locally with the default heuristics.
    Scan {
        /// File or directory to scan.
        path: PathBuf,
    },
    /// Run the Master AI: aggregate reports, reach consensus, push updates.
    Master {
        /// Address to listen on.
        #[arg(long, default_value = "127.0.0.1:7100")]
        listen: SocketAddr,
        /// Minimum distinct reporting nodes for consensus.
        #[arg(long, default_value_t = 2)]
        quorum: usize,
        /// Directory for durable master state (signing key, config, ledger).
        #[arg(long, default_value = ".hive-master")]
        data_dir: PathBuf,
    },
    /// Run an agent node: real-time watch + periodic sweeps, report, update.
    Node {
        /// Master AI address.
        #[arg(long)]
        master: SocketAddr,
        /// Directory to watch and scan.
        #[arg(long)]
        watch: PathBuf,
        /// Node identifier.
        #[arg(long, default_value = "node-1")]
        id: String,
        /// Seconds between backstop full sweeps.
        #[arg(long, default_value_t = 300)]
        interval: u64,
        /// Directory for the encrypted trust store, quarantine, and caches.
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Secret protecting the local trust store and quarantine.
        #[arg(long, default_value = "hive-node-secret")]
        secret: String,
        /// Pinned master public key (hex). If omitted, trust-on-first-use.
        #[arg(long)]
        master_key: Option<String>,
        /// Pinned master TLS cert SHA-256 (hex). If omitted, TOFU-persisted.
        #[arg(long)]
        master_cert_hash: Option<String>,
        /// Bootstrap gossip peer addresses (repeatable).
        #[arg(long = "peer")]
        peers: Vec<SocketAddr>,
        /// Disable quarantine (detect and report only).
        #[arg(long)]
        no_quarantine: bool,
    },
    /// Attest that a file is Clean (false-positive recovery). A quorum of
    /// distinct node identities attesting Clean promotes the hash to the
    /// known-good set in the next signed config.
    Trust {
        /// File to attest as clean.
        file: PathBuf,
        /// Master AI address.
        #[arg(long)]
        master: SocketAddr,
        /// Node identifier to attest under.
        #[arg(long, default_value = "node-1")]
        id: String,
        /// Node data dir (identity key lives here).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Secret protecting the local stores.
        #[arg(long, default_value = "hive-node-secret")]
        secret: String,
        /// Pinned master public key (hex).
        #[arg(long)]
        master_key: Option<String>,
    },
    /// Inspect or restore encrypted quarantine entries in a node data dir.
    Quarantine {
        /// Node data dir holding the quarantine.
        #[arg(long)]
        data_dir: PathBuf,
        /// Secret protecting the quarantine.
        #[arg(long, default_value = "hive-node-secret")]
        secret: String,
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Run the integrated end-to-end demo: master + 3 nodes, full pipeline.
    Demo,
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// List quarantined files.
    List,
    /// Restore a quarantined file by sha256 (to its original path or --dest).
    Restore {
        sha256: String,
        #[arg(long)]
        dest: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let default_filter = "info,quinn=warn,rustls=warn";
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| default_filter.into()),
        )
        .with_target(false)
        .compact()
        .init();

    match cli.command {
        Command::Scan { path } => cmd_scan(path),
        Command::Master {
            listen,
            quorum,
            data_dir,
        } => cmd_master(listen, quorum, data_dir).await,
        Command::Node {
            master,
            watch,
            id,
            interval,
            data_dir,
            secret,
            master_key,
            master_cert_hash,
            peers,
            no_quarantine,
        } => {
            cmd_node(
                master,
                watch,
                id,
                interval,
                data_dir,
                secret,
                master_key,
                master_cert_hash,
                peers,
                no_quarantine,
            )
            .await
        }
        Command::Trust {
            file,
            master,
            id,
            data_dir,
            secret,
            master_key,
        } => cmd_trust(file, master, id, data_dir, secret, master_key).await,
        Command::Quarantine {
            data_dir,
            secret,
            action,
        } => cmd_quarantine(data_dir, secret, action),
        Command::Demo => demo::run().await,
    }
}

// ---------------------------------------------------------------------------
// hive scan
// ---------------------------------------------------------------------------

fn cmd_scan(path: PathBuf) -> Result<()> {
    let config = HeuristicConfig::default();
    let engine = Engine::new(config.clone());

    let raws = if path.is_dir() {
        engine.scan_dir(&path)
    } else {
        vec![engine.scan_file(&path)?]
    };

    let mut counts = (0usize, 0usize, 0usize);
    println!("\nHive v3 local scan — config v{}\n", config.version);
    for raw in raws {
        let result = analyze(raw, &config);
        match result.verdict {
            Verdict::Clean => counts.0 += 1,
            Verdict::Suspicious => counts.1 += 1,
            Verdict::Malicious => counts.2 += 1,
        }
        print_result(&result, true);
    }
    println!(
        "\nSummary: {} clean, {} suspicious, {} malicious",
        counts.0, counts.1, counts.2
    );
    Ok(())
}

pub fn print_result(result: &ScanResult, verbose: bool) {
    println!(
        "  [{:<10}] {:<5.3}  {}  ({} bytes)",
        result.verdict.to_string(),
        result.composite,
        result.path,
        result.size
    );
    if verbose || result.verdict > Verdict::Clean {
        for layer in &result.layers {
            println!(
                "      {:<10} {:>5.2}  {}",
                layer.layer.to_string(),
                layer.score,
                layer.detail
            );
        }
    }
}

// ---------------------------------------------------------------------------
// hive master
// ---------------------------------------------------------------------------

async fn cmd_master(listen: SocketAddr, quorum: usize, data_dir: PathBuf) -> Result<()> {
    let master = Master::load_or_create(
        &data_dir,
        HeuristicConfig::default(),
        ConsensusPolicy {
            min_reporters: quorum,
            ..Default::default()
        },
    )?;
    let (cert_der, key_der) = master.cert_material();
    let endpoint = hive_net::server_endpoint_with_cert(listen, cert_der, key_der)?;
    println!(
        "Master AI public key (pin on nodes with --master-key):\n  {}\n\
         TLS cert SHA-256 (pin on nodes with --master-cert-hash):\n  {}",
        hex::encode(master.verifying_key().to_bytes()),
        hex::encode(master.cert_digest()),
    );
    master.serve(endpoint).await;
    Ok(())
}

// ---------------------------------------------------------------------------
// hive node
// ---------------------------------------------------------------------------

fn parse_master_key(master_key: Option<String>) -> Result<Option<VerifyingKey>> {
    match master_key {
        Some(hex_key) => {
            let bytes: [u8; 32] = hex::decode(hex_key.trim())
                .context("decode --master-key hex")?
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("--master-key must be 32 bytes of hex"))?;
            Ok(Some(VerifyingKey::from_bytes(&bytes).context("parse --master-key")?))
        }
        None => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_node(
    master: SocketAddr,
    watch: PathBuf,
    id: String,
    interval: u64,
    data_dir: Option<PathBuf>,
    secret: String,
    master_key: Option<String>,
    master_cert_hash: Option<String>,
    peers: Vec<SocketAddr>,
    no_quarantine: bool,
) -> Result<()> {
    let pinned = parse_master_key(master_key)?;
    let cert_pin = match master_cert_hash {
        Some(hex_hash) => Some(
            hex::decode(hex_hash.trim())
                .context("decode --master-cert-hash hex")?
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("--master-cert-hash must be 32 bytes of hex"))?,
        ),
        None => None,
    };

    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from(format!(".hive-{id}")));

    let agent = node::Agent::start(node::AgentOptions {
        node_id: id.clone(),
        master_addr: master,
        data_dir,
        secret,
        pinned_key: pinned,
        cert_pin,
        peers,
        quarantine_enabled: !no_quarantine,
    })?;

    let online = agent.wait_online(Duration::from_secs(3)).await;
    println!(
        "Node '{id}' {} — watching {} (config v{}, quarantine {}, gossip on {})",
        if online { "online" } else { "OFFLINE (cached config, reports queued)" },
        watch.display(),
        agent.config_version(),
        if no_quarantine { "off" } else { "on" },
        agent.gossip_addr(),
    );

    // Real-time protection runs alongside periodic backstop sweeps.
    let watcher_agent = agent.clone();
    let watch_dir = watch.clone();
    tokio::spawn(async move {
        if let Err(e) = watcher_agent.watch(&watch_dir).await {
            eprintln!("watcher stopped: {e}");
        }
    });

    loop {
        let summary = agent.sweep(&watch).await?;
        let flagged = summary
            .results
            .iter()
            .filter(|r| r.verdict > Verdict::Clean)
            .count();
        println!(
            "[{id}] sweep: {} scanned, {} cached-skip, {flagged} flagged, {} quarantined, config v{}{}",
            summary.results.len(),
            summary.skipped,
            summary.quarantined.len(),
            agent.config_version(),
            if agent.is_online() { "" } else { " [offline]" },
        );
        for result in summary.results.iter().filter(|r| r.verdict > Verdict::Clean) {
            print_result(result, false);
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}

// ---------------------------------------------------------------------------
// hive trust (clean attestation)
// ---------------------------------------------------------------------------

async fn cmd_trust(
    file: PathBuf,
    master: SocketAddr,
    id: String,
    data_dir: Option<PathBuf>,
    secret: String,
    master_key: Option<String>,
) -> Result<()> {
    let pinned = parse_master_key(master_key)?;
    let data_dir = data_dir.unwrap_or_else(|| PathBuf::from(format!(".hive-{id}")));

    let agent = node::Agent::start(node::AgentOptions {
        node_id: id.clone(),
        master_addr: master,
        data_dir,
        secret,
        pinned_key: pinned,
        cert_pin: None,
        peers: Vec::new(),
        quarantine_enabled: false,
    })?;
    if !agent.wait_online(Duration::from_secs(10)).await {
        anyhow::bail!("master unreachable — attestation not delivered");
    }
    let sha256 = agent.attest_clean(&file).await?;
    println!(
        "Clean attestation for {sha256} submitted under identity {}.\n\
         A quorum of distinct identities promotes it to known-good.",
        hex::encode(agent.identity_key().to_bytes())
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// hive quarantine
// ---------------------------------------------------------------------------

fn cmd_quarantine(data_dir: PathBuf, secret: String, action: QuarantineAction) -> Result<()> {
    let q = quarantine::Quarantine::open(&data_dir, &secret)?;
    match action {
        QuarantineAction::List => {
            let entries = q.list()?;
            if entries.is_empty() {
                println!("quarantine is empty");
            }
            for meta in entries {
                println!(
                    "  {}  {} bytes  conf={:.2}  {}",
                    meta.sha256, meta.size, meta.confidence, meta.original_path
                );
            }
        }
        QuarantineAction::Restore { sha256, dest } => {
            let target = q.restore(&sha256, dest.as_deref())?;
            println!("restored to {}", target.display());
        }
    }
    Ok(())
}
