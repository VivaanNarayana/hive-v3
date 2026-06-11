//! hive-net — Layer 4: QUIC + TLS 1.3 transport between nodes and the Master.
//!
//! Wire format: each logical message is `u32 (LE) length || bincode bytes`
//! on a QUIC stream. Nodes use bidirectional streams for request/reply
//! (Hello, Report -> Ack); the Master pushes updates on unidirectional
//! streams it opens toward each connected node.
//!
//! Transport trust model: servers use self-signed certs whose SHA-256
//! digest clients can pin (pre-shared or trust-on-first-use, persisted by
//! the agent). On top of that, every `UpdateBundle` carries an ed25519
//! signature verified against the pinned Master key, and every report is
//! signed by the node's identity key — transport pinning and application
//! signing are independent layers.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{Endpoint, RecvStream, SendStream};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use hive_core::{decode_message, encode_message, Message};

pub const ALPN: &[u8] = b"hive/3";
const MAX_MESSAGE_SIZE: u32 = 16 * 1024 * 1024;

/// SHA-256 digest of a server certificate (DER), used for pinning.
pub type CertHash = [u8; 32];

/// Shared cell recording the cert digest observed during the last handshake
/// (for trust-on-first-use persistence by the caller).
pub type CertObserver = Arc<Mutex<Option<CertHash>>>;

pub fn cert_hash(cert_der: &[u8]) -> CertHash {
    Sha256::digest(cert_der).into()
}

/// Install the ring crypto provider once per process. Safe to call repeatedly.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

/// Generate a self-signed certificate: (cert DER, PKCS#8 key DER).
pub fn generate_cert() -> Result<(Vec<u8>, Vec<u8>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .context("generate self-signed certificate")?;
    Ok((cert.cert.der().to_vec(), cert.key_pair.serialize_der()))
}

/// Build a QUIC server endpoint from persisted certificate material, so a
/// restarted server keeps the cert digest its clients pinned.
pub fn server_endpoint_with_cert(
    addr: SocketAddr,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> Result<Endpoint> {
    install_crypto_provider();
    let cert = CertificateDer::from(cert_der);
    let key = PrivatePkcs8KeyDer::from(key_der);

    let mut server_crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .context("build TLS server config")?;
    server_crypto.alpn_protocols = vec![ALPN.to_vec()];

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_crypto).context("QUIC server crypto")?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
    server_config.transport_config(Arc::new(transport));

    Endpoint::server(server_config, addr).context("bind QUIC server endpoint")
}

/// Build a QUIC server endpoint with a freshly generated self-signed cert.
pub fn server_endpoint(addr: SocketAddr) -> Result<Endpoint> {
    let (cert_der, key_der) = generate_cert()?;
    server_endpoint_with_cert(addr, cert_der, key_der)
}

/// Build a QUIC client endpoint. If `pin` is set, connections are refused
/// unless the server certificate's SHA-256 matches; either way the observed
/// digest is recorded in the returned `CertObserver` so callers can
/// implement trust-on-first-use pinning.
pub fn client_endpoint_pinned(pin: Option<CertHash>) -> Result<(Endpoint, CertObserver)> {
    install_crypto_provider();
    let observer: CertObserver = Arc::new(Mutex::new(None));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier {
            provider,
            pin,
            observed: observer.clone(),
        }))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![ALPN.to_vec()];

    let mut client_config = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_crypto).context("QUIC client crypto")?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.max_idle_timeout(Some(Duration::from_secs(120).try_into()?));
    client_config.transport_config(Arc::new(transport));

    let mut endpoint =
        Endpoint::client("0.0.0.0:0".parse().unwrap()).context("bind QUIC client endpoint")?;
    endpoint.set_default_client_config(client_config);
    Ok((endpoint, observer))
}

/// Unpinned client endpoint (used for peer gossip, where authenticity is
/// enforced by the ed25519 signature on the gossiped bundles instead).
pub fn client_endpoint() -> Result<Endpoint> {
    Ok(client_endpoint_pinned(None)?.0)
}

/// Verifies the server certificate against a pinned SHA-256 digest when one
/// is configured, and records the observed digest for TOFU pinning.
#[derive(Debug)]
struct PinnedServerVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    pin: Option<CertHash>,
    observed: CertObserver,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let digest = cert_hash(end_entity.as_ref());
        if let Some(pin) = &self.pin {
            if &digest != pin {
                return Err(rustls::Error::General(
                    "server certificate does not match pinned digest".into(),
                ));
            }
        }
        *self.observed.lock().unwrap() = Some(digest);
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ---------------------------------------------------------------------------
// Message framing
// ---------------------------------------------------------------------------

pub async fn send_msg(stream: &mut SendStream, msg: &Message) -> Result<()> {
    let bytes = encode_message(msg)?;
    let len = u32::try_from(bytes.len()).context("message too large")?;
    stream.write_all(&len.to_le_bytes()).await?;
    stream.write_all(&bytes).await?;
    Ok(())
}

pub async fn recv_msg(stream: &mut RecvStream) -> Result<Message> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.context("read length")?;
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_MESSAGE_SIZE {
        bail!("invalid message length: {len}");
    }
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await.context("read body")?;
    decode_message(&buf)
}

/// Open a bidirectional stream, send one message, and await one reply.
pub async fn request(conn: &quinn::Connection, msg: &Message) -> Result<Message> {
    let (mut send, mut recv) = conn.open_bi().await.context("open_bi")?;
    send_msg(&mut send, msg).await?;
    send.finish().ok();
    recv_msg(&mut recv).await
}
