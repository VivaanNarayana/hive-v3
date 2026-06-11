# Hive v3 — Security-First Rust AI Antivirus

A working prototype of a distributed, AI-driven antivirus built as a Rust
workspace. Every node is a resident scanner: it watches the filesystem in
real time, scans with multi-layer heuristics, seals threats into encrypted
quarantine, and keeps its trust decisions in encrypted storage. Nodes share
signed threat intelligence over QUIC/TLS with a Master AI that reaches
consensus across the hive and pushes cryptographically signed heuristic
updates — which nodes also gossip peer-to-peer, so protection keeps
spreading even when the Master is offline.

```
scan -> analyze -> quarantine -> report -> consensus -> signed update -> protection
(L1)     (L2)        (L2)         (L4)      (L3)        (L3 -> L4 -> L2, + gossip)
```

## Principles

1. **Security first, fail closed.** Heuristic updates are ed25519-signed by
   the Master; nodes verify against a pinned key and refuse anything else —
   including cached configs and gossip from peers. Reports are signed by
   per-node identity keys. The trust store and quarantine are AES-256-GCM
   sealed; tampering breaks authentication and the data is rejected rather
   than trusted.
2. **Defense in depth.** No single detector decides. Five independent layers
   vote, an ensemble weighs them, and transport pinning + application-layer
   signing are independent security layers.
3. **Local-first, hive-amplified.** Every node protects fully offline using
   its cached verified config, queues undeliverable reports durably, and
   syncs signed intelligence from gossip peers. The network only makes it
   smarter — never a single point of failure.
4. **Consensus before trust.** A single node's report never changes global
   state. Malicious confirmation requires a quorum of distinct *verified
   identities* (default: ≥2 reporters, ≥66% malicious); clean attestations
   require the same quorum to recover false positives.

## Four-layer architecture

| Layer | Crate | Role |
|---|---|---|
| 1 — Local Engine | `hive-engine` | Multi-layer file scanning, archives, parallel walker |
| 2 — AI Manager | `hive-ai` | Verdict ensemble + encrypted trust storage |
| 3 — Master AI | `hive-master` | Identity-verified aggregation, consensus, weight tuning, signed updates |
| 4 — Network | `hive-net` | QUIC + TLS 1.3 with cert pinning, framing, gossip transport |

Shared types and the wire protocol live in `hive-core`; the `hive` binary
wires everything into a CLI.

### Detection layers (Layer 1)

| Layer | Technique |
|---|---|
| Hash | SHA-256 lookup against known-bad / known-good sets (consensus-fed) |
| Entropy | Shannon entropy, whole-file + 256-byte sliding windows (packed/encrypted payloads) |
| PE / ELF | `goblin` structural heuristics: packer sections, W+X sections/segments, high-entropy regions, process-injection import combos, stripped/packed indicators |
| Patterns | Aho-Corasick byte-signature matching from the versioned config |
| Histogram | 256-bucket byte distribution: chi-square uniformity x printable ratio |

Zip archives are unpacked with zip-bomb guards (bounded entry count and
per-entry decompressed size, no nested recursion) and each entry runs
through the same layers; the archive inherits its worst entry's scores.

### The resident node (Layer 2 + the agent)

- **Real-time protection**: a debounced filesystem watcher (`notify`) feeds
  changed files straight into the scan pipeline; periodic full sweeps act
  as a backstop.
- **Encrypted quarantine**: Malicious files are moved into self-contained
  AES-256-GCM containers (Argon2id-derived keys) so the bytes can never
  execute; `hive quarantine list|restore` manages them, and restore
  verifies content integrity by re-hashing.
- **Incremental scanning**: files whose size+mtime are unchanged since the
  last verdict *under the current config version* are skipped via the
  encrypted trust store; any heuristic update invalidates the cache.
- **Offline-first**: the last verified signed config is cached and reused
  at startup; reports queue in a durable outbox and flush on reconnect.
- **Ensemble**: a known-good hash short-circuits to Clean, known-bad to
  Malicious at confidence 1.0; otherwise applicable layers are combined as
  a weighted average, squashed through a logistic curve, and thresholded.

### Consensus and updates (Layer 3)

The Master verifies every report's ed25519 signature and keys consensus by
identity public key — one rogue peer cannot impersonate a quorum, and a
trust-on-first-use registry rejects identity rebinding of node IDs. On
malicious quorum it stages a new versioned config: the hash joins the
known-bad set, a byte signature is derived when reporters agree on the
leading excerpt, and ensemble weights are nudged toward the layers that
scored decisively (bounded, clamped). On clean-attestation quorum
(`hive trust <file>`) a hash is promoted to known-good, removed from
known-bad, and its derived signature retired — false-positive recovery.
The config is signed and broadcast; the full master state (signing key,
TLS cert, config, ledger, registry) persists across restarts so node pins
stay valid.

### Transport and gossip (Layer 4)

QUIC with TLS 1.3 (`quinn` + `rustls`). The Master's self-signed cert is
persisted and its SHA-256 digest is pinned by nodes (pre-shared via
`--master-cert-hash` or trust-on-first-use, persisted for every later
connection). Independently, every update bundle is ed25519-verified against
the pinned Master key.

Every node also runs a small gossip server: newly applied bundles are
relayed to known peers (learned from the Master plus `--peer` bootstrap),
and peers can pull the newest bundle via `SyncRequest`. Gossip is safe by
construction — relays cannot forge updates, only deliver master-signed
bundles, so a brand-new node can join and protect with the Master offline.

## Running it

```bash
# Build and test
cargo build --workspace
cargo test --workspace

# Fully integrated prototype: master + 4 nodes over localhost QUIC,
# demonstrating the entire pipeline including consensus, signed updates,
# real-time quarantine, spoof rejection, and gossip with the master down
cargo run -- demo

# Local-only multi-layer scan with per-layer breakdown
cargo run -- scan <path>

# Run a persistent master (prints its pubkey + cert digest for pinning)
cargo run -- master --listen 127.0.0.1:7100 --data-dir .hive-master

# Run an agent node (real-time watch + sweeps + gossip)
cargo run -- node --master 127.0.0.1:7100 --watch <dir> --id node-1 \
    --master-key <hex> --master-cert-hash <hex> [--peer <addr>]...

# Inspect / restore encrypted quarantine
cargo run -- quarantine --data-dir .hive-node-1 list
cargo run -- quarantine --data-dir .hive-node-1 restore <sha256> [--dest <path>]

# Attest a false positive as clean (quorum promotes it to known-good)
cargo run -- trust <file> --master 127.0.0.1:7100 --id node-1
```

### What the demo shows

1. Nodes `alpha` and `beta` find an unknown dropper, flag it Malicious with
   **no hash intelligence** (pure heuristics), seal it into encrypted
   quarantine, and send signed reports to the Master.
2. The Master reaches quorum (2 distinct identities), stages config v2
   (known-bad hash + derived byte signature + tuned weights), signs it, and
   broadcasts. All nodes verify and hot-swap.
3. The same dropper lands on `gamma` — its **real-time watcher** catches the
   file within the debounce window and hash-blocks it at confidence 1.00
   using consensus intelligence, then quarantines it.
4. **Incremental sweeps**: a second sweep with nothing changed is served
   entirely from the trust-store cache.
5. **Master restart**: a fresh instance restores the same signing key, cert,
   and config from its data dir, keeping every node's pins valid.
6. **Spoof rejection**: a tampered report is rejected by signature
   verification without touching consensus state.
7. **Gossip survival**: the master goes dark; brand-new node `delta` joins
   with only a peer address, syncs the signed config v2 from `alpha` via
   gossip, blocks + quarantines the dropper at confidence 1.00, and queues
   its report durably for when the master returns.

Note: the demo uses a harmless EICAR-style stand-in sample (inert bytes that
merely *look* malicious to heuristics). The real EICAR string is not used so
the host's resident antivirus doesn't quarantine the demo files.

## Workspace layout

```
crates/
  hive-core/     shared types, wire protocol, signed reports + update bundles
  hive-engine/   Layer 1: five detection layers, zip/ELF support, parallel walker
  hive-ai/       Layer 2: verdict ensemble + encrypted trust store (incremental cache)
  hive-net/      Layer 4: QUIC/TLS transport, cert pinning, framing
  hive-master/   Layer 3: identity-verified consensus, weight tuning, persistence
  hive/          CLI binary: scan | master | node | trust | quarantine | demo
                 (+ the node agent: watcher, quarantine, outbox, gossip)
```

## Prototype boundaries

This is a working architectural prototype, not a production AV: there are
no kernel-level hooks (the watcher is userspace), the signature/weight sets
are deliberately small, the gossip mesh has no peer scoring or rate
limiting, and the master data dir is assumed trusted (it holds the hive's
signing key by design). All scanned "malware" in tests and demos is inert
data.
