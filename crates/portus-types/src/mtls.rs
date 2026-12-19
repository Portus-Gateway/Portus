//! Mutual TLS between the controller, the ledger and the data planes.
//!
//! Each data plane presents its own client certificate, issued by the
//! controller from the chart CA, whose URI SAN names its Gateway
//! ([`gateway_uri`]). Servers authorize a call against that name
//! ([`peer_gateway`]), never against what the request body claims.
//!
//! Every component reads its CA bundle, certificate and key from files
//! ([`TlsFiles`]) and re-reads them on a fixed interval ([`TlsMaterial`]), so a
//! renewed certificate or a CA bundle holding two CAs (rotation overlap) takes
//! effect without a restart. Connections already open keep their handshake.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};

/// How often every component re-reads its TLS files. Kubelet refreshes a
/// mounted Secret within about a minute, so this adds little to that.
pub const RELOAD_INTERVAL: Duration = Duration::from_secs(10);
/// A TLS handshake that has not finished by then is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in flight at once; a connection arriving when all are taken is
/// closed at once, so idle connections can never stall the accept loop.
const MAX_HANDSHAKES: usize = 256;
/// Default for handshakes in flight at once from one IP address
/// (`GRPC_MAX_HANDSHAKES_PER_ADDRESS`). Pods behind one SNAT address share it.
pub const DEFAULT_HANDSHAKES_PER_ADDRESS: usize = 16;
/// Open connections one client identity (a Gateway, or the controller) may
/// hold after its handshake: 256 data plane nodes with four channels each.
pub const MAX_CONNECTIONS_PER_IDENTITY: usize = 1024;
/// Concurrent gRPC streams on one connection; with
/// [`MAX_CONNECTIONS_PER_IDENTITY`] it bounds one identity's streams.
pub const MAX_STREAMS_PER_CONNECTION: u32 = 32;

/// `GRPC_MAX_HANDSHAKES_PER_ADDRESS` (1 to 256), or the default when unset.
pub fn handshakes_per_address() -> Result<usize, String> {
    match std::env::var("GRPC_MAX_HANDSHAKES_PER_ADDRESS") {
        Err(_) => Ok(DEFAULT_HANDSHAKES_PER_ADDRESS),
        Ok(raw) => raw.parse::<usize>().ok().filter(|n| (1..=MAX_HANDSHAKES).contains(n)).ok_or_else(|| {
            format!("GRPC_MAX_HANDSHAKES_PER_ADDRESS={raw:?}: give a whole number from 1 to {MAX_HANDSHAKES} (grpcTls.maxHandshakesPerAddress)")
        }),
    }
}

const GATEWAY_URI_PREFIX: &str = "spiffe://portus/ns/";

/// The URI SAN identifying the data plane of Gateway `namespace/name`.
pub fn gateway_uri(namespace: &str, name: &str) -> String {
    format!("{GATEWAY_URI_PREFIX}{namespace}/gateway/{name}")
}

fn parse_gateway_uri(uri: &str) -> Option<(String, String)> {
    let (ns, name) = uri.strip_prefix(GATEWAY_URI_PREFIX)?.split_once("/gateway/")?;
    let valid = |s: &str| !s.is_empty() && !s.contains('/');
    (valid(ns) && valid(name)).then(|| (ns.to_string(), name.to_string()))
}

/// The Gateway (namespace, name) a DER certificate names. None when it is not
/// a certificate or names no Gateway, or more than one.
pub fn gateway_of_cert(der: &[u8]) -> Option<(String, String)> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let san = cert.subject_alternative_name().ok()??;
    let mut found = san.value.general_names.iter().filter_map(|n| match n {
        x509_parser::extensions::GeneralName::URI(uri) => parse_gateway_uri(uri),
        _ => None,
    });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// Who is on the other end of a connection [`incoming`] accepted, read once
/// from its verified client certificate. `tonic` puts it in every request's
/// extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// The Gateway (namespace, name) the certificate names; None when it
    /// names none.
    pub gateway: Option<(String, String)>,
    /// When the certificate expires (seconds since the epoch).
    pub not_after: i64,
}

impl Peer {
    fn of_leaf(leaf: &[u8]) -> Self {
        Self { gateway: gateway_of_cert(leaf), not_after: not_after(leaf).unwrap_or(0) }
    }
}

/// The caller of `request`: the connection's [`Peer`]. Unauthenticated when
/// the request did not come through [`incoming`].
pub fn peer<T>(request: &tonic::Request<T>) -> Result<&Peer, tonic::Status> {
    request
        .extensions()
        .get::<Peer>()
        .ok_or_else(|| tonic::Status::unauthenticated("no client certificate: connect with the data plane certificate the controller issued"))
}

/// The Gateway the caller's client certificate names. The handshake has
/// already checked the certificate against the CA bundle.
pub fn peer_gateway<T>(request: &tonic::Request<T>) -> Result<(String, String), tonic::Status> {
    peer(request)?
        .gateway
        .clone()
        .ok_or_else(|| tonic::Status::permission_denied("the client certificate names no Gateway (URI SAN spiffe://portus/ns/<namespace>/gateway/<name>)"))
}

/// Lets one log line through per `every`, counting the ones it held back, so
/// a client retrying a refused call or a broken handshake cannot flood the
/// log.
#[derive(Debug)]
pub struct LogLimit {
    every_secs: u64,
    next_at: std::sync::atomic::AtomicU64,
    held: std::sync::atomic::AtomicU64,
}

impl LogLimit {
    pub const fn new(every: Duration) -> Self {
        Self { every_secs: every.as_secs(), next_at: std::sync::atomic::AtomicU64::new(0), held: std::sync::atomic::AtomicU64::new(0) }
    }

    /// Some(lines held back since the last one let through) when this line
    /// may be logged; None when it is held back.
    pub fn allow(&self) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let next = self.next_at.load(Ordering::Relaxed);
        if now >= next && self.next_at.compare_exchange(next, now + self.every_secs, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            Some(self.held.swap(0, Ordering::Relaxed))
        } else {
            self.held.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// Seconds since the epoch at which a DER certificate expires.
pub fn not_after(der: &[u8]) -> Option<i64> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(cert.validity().not_after.timestamp())
}

/// Paths of the PEM files a component's TLS reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    /// CA bundle: one or more CA certificates (two during a CA rotation).
    pub ca: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl TlsFiles {
    /// From `GRPC_TLS_CA`, `GRPC_TLS_CERT` and `GRPC_TLS_KEY`, all required:
    /// there is no plaintext gRPC.
    pub fn from_env() -> Result<Self, String> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        match (var("GRPC_TLS_CA"), var("GRPC_TLS_CERT"), var("GRPC_TLS_KEY")) {
            (Some(ca), Some(cert), Some(key)) => Ok(Self { ca: ca.into(), cert: cert.into(), key: key.into() }),
            _ => Err("gRPC needs mutual TLS: set GRPC_TLS_CA, GRPC_TLS_CERT and GRPC_TLS_KEY (the Helm chart sets them)".into()),
        }
    }
}

/// The bytes of the CA bundle, certificate and key files.
type Raw = (Vec<u8>, Vec<u8>, Vec<u8>);

/// One parsed set of files.
struct Loaded {
    raw: Raw,
    key: Arc<CertifiedKey>,
    not_after: i64,
    client_verifier: Arc<dyn ClientCertVerifier>,
    server_verifier: Arc<WebPkiServerVerifier>,
    roots: Arc<RootCertStore>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn parse(raw: Raw, files: &TlsFiles) -> Result<Loaded, String> {
    let (ca, cert, key) = (&raw.0, &raw.1, &raw.2);
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca) {
        let c = c.map_err(|e| format!("{}: {e}", files.ca.display()))?;
        roots.add(c).map_err(|e| format!("{}: {e}", files.ca.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no CA certificate", files.ca.display()));
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", files.cert.display()))?;
    let leaf = chain.first().ok_or_else(|| format!("{}: no certificate", files.cert.display()))?;
    let not_after = not_after(leaf).ok_or_else(|| format!("{}: not an X.509 certificate", files.cert.display()))?;
    // The error names the file only: key material never reaches a log.
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| format!("{}: no usable private key", files.key.display()))?;
    let provider = provider();
    let key = CertifiedKey::from_der(chain, key, &provider).map_err(|e| format!("{} and {}: {e}", files.cert.display(), files.key.display()))?;
    let roots = Arc::new(roots);
    let client_verifier = WebPkiClientVerifier::builder_with_provider(Arc::clone(&roots), Arc::clone(&provider))
        .build()
        .map_err(|e| format!("{}: {e}", files.ca.display()))?;
    let server_verifier = WebPkiServerVerifier::builder_with_provider(Arc::clone(&roots), provider)
        .build()
        .map_err(|e| format!("{}: {e}", files.ca.display()))?;
    Ok(Loaded { raw, key: Arc::new(key), not_after, client_verifier, server_verifier, roots })
}

fn read(files: &TlsFiles) -> Result<Raw, String> {
    let r = |p: &PathBuf| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    Ok((r(&files.ca)?, r(&files.cert)?, r(&files.key)?))
}

/// A component's TLS material, re-read from its files while it runs.
pub struct TlsMaterial {
    files: TlsFiles,
    current: ArcSwap<Loaded>,
}

impl std::fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsMaterial").field("files", &self.files).field("not_after", &self.not_after()).finish()
    }
}

impl TlsMaterial {
    /// Read and parse the files; an error names the file that is wrong.
    pub fn load(files: TlsFiles) -> Result<Arc<Self>, String> {
        let loaded = parse(read(&files)?, &files)?;
        Ok(Arc::new(Self { files, current: ArcSwap::from_pointee(loaded) }))
    }

    /// Re-read the files. Ok(true) when they changed and the new material is
    /// in use; on error the previous material stays.
    pub fn reload(&self) -> Result<bool, String> {
        let raw = read(&self.files)?;
        if raw == self.current.load().raw {
            return Ok(false);
        }
        self.current.store(Arc::new(parse(raw, &self.files)?));
        Ok(true)
    }

    /// Re-read the files every [`RELOAD_INTERVAL`] for the life of the
    /// process, calling `on_load` with the certificate's expiry now and after
    /// each change.
    pub fn spawn_reloader(self: &Arc<Self>, on_load: impl Fn(i64) + Send + 'static) {
        let material = Arc::clone(self);
        on_load(material.not_after());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(RELOAD_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match material.reload() {
                    Ok(true) => {
                        log::info!("TLS material reloaded from {}; certificate valid until {}", material.files.cert.display(), material.not_after());
                        on_load(material.not_after());
                    }
                    Ok(false) => {}
                    Err(e) => log::error!("TLS material not reloaded, keeping the previous one: {e}"),
                }
            }
        });
    }

    /// Expiry of the certificate in use, in seconds since the epoch.
    pub fn not_after(&self) -> i64 {
        self.current.load().not_after
    }

    /// A server config that requires a client certificate from the CA
    /// bundle and always uses the latest material. ALPN h2 (gRPC).
    pub fn server_config(self: &Arc<Self>) -> Arc<rustls::ServerConfig> {
        // TLS 1.3 only: a TLS 1.2 server signs client-chosen bytes
        // (ServerKeyExchange) with this key before checking the client.
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("aws-lc-rs supports TLS 1.3")
            .with_client_cert_verifier(Arc::new(Reloading(Arc::clone(self))))
            .with_cert_resolver(Arc::new(Reloading(Arc::clone(self))));
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }

    /// A client config that presents the latest certificate and verifies the
    /// server against the latest CA bundle. ALPN h2 (gRPC).
    pub fn client_config(self: &Arc<Self>) -> Arc<rustls::ClientConfig> {
        let mut config = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("aws-lc-rs supports TLS 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Reloading(Arc::clone(self))))
            .with_client_cert_resolver(Arc::new(Reloading(Arc::clone(self))));
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }
}

/// The schemes a grant may be signed with (TLS 1.3's).
const GRANT_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ED25519,
    SignatureScheme::RSA_PSS_SHA256,
];

/// `id-kp-serverAuth`: only a server certificate (the controller's) signs grants.
const EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// Prefixed to every grant payload before signing, so no signature this key
/// makes for anything else (a TLS handshake) can pass as a grant.
const GRANT_CONTEXT: &[u8] = b"portus ledger grant v1\0";

fn grant_message(payload: &[u8]) -> Vec<u8> {
    [GRANT_CONTEXT, payload].concat()
}

/// gRPC metadata key a data plane sends its grant under.
pub const GRANT_METADATA: &str = "portus-ledger-grant-bin";

impl TlsMaterial {
    /// A ledger grant for Gateway `gateway` naming `namespaces` and the AI
    /// route `hosts`, valid until `not_after`, signed with this (the
    /// controller's) certificate's key.
    pub fn sign_grant(&self, gateway: (&str, &str), namespaces: Vec<String>, hosts: Vec<String>, not_after: i64) -> Result<Vec<u8>, String> {
        use prost::Message;
        let payload = crate::LedgerGrantPayload {
            gateway_namespace: gateway.0.to_string(),
            gateway_name: gateway.1.to_string(),
            namespaces,
            not_after,
            hosts,
        }
        .encode_to_vec();
        let key = Arc::clone(&self.current.load().key);
        let signer = key.key.choose_scheme(GRANT_SCHEMES).ok_or("the certificate's key supports no TLS 1.3 signature scheme")?;
        let signature = signer.sign(&grant_message(&payload)).map_err(|e| format!("signing a ledger grant: {e}"))?;
        Ok(crate::LedgerGrant {
            payload,
            scheme: u16::from(signer.scheme()).into(),
            signature,
            signer_chain: key.cert.iter().map(|c| c.to_vec()).collect(),
        }
        .encode_to_vec())
    }

    /// What a grant gives Gateway `peer`, after checking that a
    /// server certificate of this CA bundle valid for `signer_name` (the
    /// controller's Service name) signed it, that it names `peer` and that it
    /// has not expired at `now`. The error says which check failed.
    pub fn verify_grant(&self, grant: &[u8], peer: &(String, String), signer_name: &str, now: i64) -> Result<crate::LedgerGrantPayload, String> {
        use prost::Message;
        let grant = crate::LedgerGrant::decode(grant).map_err(|_| "not a ledger grant")?;
        let mut chain = grant.signer_chain.into_iter().map(CertificateDer::from);
        let leaf = chain.next().ok_or("the grant carries no signer certificate")?;
        let intermediates: Vec<CertificateDer<'static>> = chain.collect();
        let signer = webpki::EndEntityCert::try_from(&leaf).map_err(|e| format!("the signer certificate: {e}"))?;
        let algs = provider().signature_verification_algorithms;
        let material = self.current.load();
        signer
            .verify_for_usage(
                algs.all,
                &material.roots.roots,
                &intermediates,
                UnixTime::since_unix_epoch(Duration::from_secs(now.max(0) as u64)),
                webpki::KeyUsage::required(EKU_SERVER_AUTH),
                None,
                None,
            )
            .map_err(|e| format!("the signer is not a server certificate of this CA: {e}"))?;
        let name = ServerName::try_from(signer_name).map_err(|_| format!("{signer_name:?} is not a DNS name"))?;
        signer.verify_is_valid_for_subject_name(&name).map_err(|_| format!("the signer certificate does not name {signer_name}"))?;
        let scheme = SignatureScheme::from(u16::try_from(grant.scheme).map_err(|_| "unknown signature scheme")?);
        let verified = algs
            .mapping
            .iter()
            .filter(|(s, _)| *s == scheme)
            .flat_map(|(_, candidates)| candidates.iter())
            .any(|alg| signer.verify_signature(*alg, &grant_message(&grant.payload), &grant.signature).is_ok());
        if !verified {
            return Err("bad signature".into());
        }
        let payload = crate::LedgerGrantPayload::decode(grant.payload.as_slice()).map_err(|_| "not a ledger grant payload")?;
        if (payload.gateway_namespace.as_str(), payload.gateway_name.as_str()) != (peer.0.as_str(), peer.1.as_str()) {
            return Err(format!("the grant is for Gateway {}/{}", payload.gateway_namespace, payload.gateway_name));
        }
        if payload.not_after <= now {
            return Err("the grant has expired".into());
        }
        Ok(payload)
    }
}

/// Verifiers and resolvers that delegate to whatever material is current.
#[derive(Debug)]
struct Reloading(Arc<TlsMaterial>);

impl ResolvesServerCert for Reloading {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0.current.load().key))
    }
}

impl ResolvesClientCert for Reloading {
    fn resolve(&self, _hints: &[&[u8]], _schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0.current.load().key))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Reloading {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Hints would borrow from material that may be swapped out; clients
        // here hold exactly one certificate, so none are sent.
        &[]
    }

    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        self.0.current.load().client_verifier.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.current.load().client_verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.current.load().client_verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.current.load().client_verifier.supported_verify_schemes()
    }
}

impl ServerCertVerifier for Reloading {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server_name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        self.0.current.load().server_verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.current.load().server_verifier.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.current.load().server_verifier.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.current.load().server_verifier.supported_verify_schemes()
    }
}

/// A TLS connection [`incoming`] accepted, carrying its [`Peer`].
pub struct PeerConn {
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    peer: Peer,
    _open: OpenSlot,
}

type Identity = Option<(String, String)>;

/// Open connections per client identity.
type Open = Arc<std::sync::Mutex<std::collections::HashMap<Identity, usize>>>;

/// One connection's place in [`Open`], given back when it closes.
struct OpenSlot {
    open: Open,
    identity: Identity,
}

impl OpenSlot {
    /// None when `identity` already holds [`MAX_CONNECTIONS_PER_IDENTITY`].
    fn take(open: &Open, identity: Identity, max: usize) -> Option<Self> {
        let mut map = open.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = map.entry(identity.clone()).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(Self { open: Arc::clone(open), identity })
    }
}

impl Drop for OpenSlot {
    fn drop(&mut self) {
        let mut map = self.open.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.identity) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.identity);
            }
        }
    }
}

impl tonic::transport::server::Connected for PeerConn {
    type ConnectInfo = Peer;

    fn connect_info(&self) -> Peer {
        self.peer.clone()
    }
}

impl tokio::io::AsyncRead for PeerConn {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tls).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PeerConn {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tls).poll_write(cx, buf)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tls).poll_flush(cx)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tls).poll_shutdown(cx)
    }

    fn poll_write_vectored(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.tls).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tls.is_write_vectored()
    }
}

/// Handshakes in flight, overall and per IP address.
#[derive(Default)]
struct InFlight {
    total: usize,
    per_peer: std::collections::HashMap<std::net::IpAddr, usize>,
}

/// One handshake's place in [`InFlight`], given back when dropped.
struct HandshakeSlot {
    in_flight: Arc<std::sync::Mutex<InFlight>>,
    ip: std::net::IpAddr,
}

impl HandshakeSlot {
    /// None when the overall or the per-address limit is reached.
    fn take(in_flight: &Arc<std::sync::Mutex<InFlight>>, ip: std::net::IpAddr, per_address: usize) -> Option<Self> {
        let mut f = in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mine = f.per_peer.get(&ip).copied().unwrap_or(0);
        if f.total >= MAX_HANDSHAKES || mine >= per_address {
            return None;
        }
        f.total += 1;
        f.per_peer.insert(ip, mine + 1);
        Some(Self { in_flight: Arc::clone(in_flight), ip })
    }
}

impl Drop for HandshakeSlot {
    fn drop(&mut self) {
        let mut f = self.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        f.total -= 1;
        if let Some(n) = f.per_peer.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                f.per_peer.remove(&self.ip);
            }
        }
    }
}

static HANDSHAKE_LOG: LogLimit = LogLimit::new(Duration::from_secs(10));

fn log_handshake(what: std::fmt::Arguments<'_>) {
    if let Some(held) = HANDSHAKE_LOG.allow() {
        log::warn!("{what} ({held} similar lines held back)");
    }
}

/// TLS connections accepted on `listener`, for `tonic`'s
/// `serve_with_incoming`; each request then carries the connection's
/// [`Peer`]. Every connection is accepted at once and its handshake runs on
/// its own task with a timeout; when [`MAX_HANDSHAKES`] are in flight, or
/// `per_address` from its address, it is closed instead. After the
/// handshake, a connection beyond [`MAX_CONNECTIONS_PER_IDENTITY`] for its
/// client certificate's identity is closed too. Failed handshakes and
/// closed connections are logged at most once per 10 s.
pub fn incoming(
    listener: tokio::net::TcpListener,
    config: Arc<rustls::ServerConfig>,
    per_address: usize,
) -> impl tokio_stream::Stream<Item = Result<PeerConn, std::io::Error>> {
    incoming_with(listener, config, per_address, MAX_CONNECTIONS_PER_IDENTITY)
}

fn incoming_with(
    listener: tokio::net::TcpListener,
    config: Arc<rustls::ServerConfig>,
    per_address: usize,
    per_identity: usize,
) -> impl tokio_stream::Stream<Item = Result<PeerConn, std::io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let in_flight = Arc::new(std::sync::Mutex::new(InFlight::default()));
    let open: Open = Arc::default();
    tokio::spawn(async move {
        loop {
            let (tcp, addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    log_handshake(format_args!("gRPC accept failed: {e}"));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Some(slot) = HandshakeSlot::take(&in_flight, addr.ip(), per_address) else {
                log_handshake(format_args!("closing connection from {addr}: too many TLS handshakes in flight"));
                continue;
            };
            let (acceptor, tx, open) = (acceptor.clone(), tx.clone(), Arc::clone(&open));
            tokio::spawn(async move {
                let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await;
                drop(slot);
                match handshake {
                    Ok(Ok(tls)) => {
                        // The verifier requires a client certificate, so a
                        // finished handshake always has one.
                        let peer = tls.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|leaf| Peer::of_leaf(leaf));
                        let Some(peer) = peer else { return };
                        let Some(_open) = OpenSlot::take(&open, peer.gateway.clone(), per_identity) else {
                            log_handshake(format_args!("closing connection from {addr}: its client certificate already holds {per_identity} connections"));
                            return;
                        };
                        if tx.send(Ok(PeerConn { tls, peer, _open })).await.is_err() {
                            log::debug!("gRPC server gone; dropping connection from {addr}");
                        }
                    }
                    Ok(Err(e)) => log_handshake(format_args!("TLS handshake from {addr} failed: {e}")),
                    Err(_) => log_handshake(format_args!("TLS handshake from {addr} timed out")),
                }
            });
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

/// A `tonic` connector (`Endpoint::connect_with_connector`, `http://`
/// scheme) that dials TCP and runs the TLS handshake with `config`, checking
/// the server certificate for `server_name`. Each new connection uses the
/// material current at that moment.
#[derive(Clone)]
pub struct Connector {
    config: Arc<rustls::ClientConfig>,
    server_name: ServerName<'static>,
}

impl Connector {
    pub fn new(config: Arc<rustls::ClientConfig>, server_name: &str) -> Result<Self, String> {
        let server_name = ServerName::try_from(server_name.to_string()).map_err(|e| format!("{server_name:?} is not a valid TLS server name: {e}"))?;
        Ok(Self { config, server_name })
    }
}

type TlsIo = hyper_util::rt::TokioIo<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

impl tonic::codegen::Service<tonic::codegen::http::Uri> for Connector {
    type Response = TlsIo;
    type Error = std::io::Error;
    type Future = std::pin::Pin<Box<dyn std::future::Future<Output = Result<TlsIo, std::io::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: tonic::codegen::http::Uri) -> Self::Future {
        let connector = tokio_rustls::TlsConnector::from(Arc::clone(&self.config));
        let server_name = self.server_name.clone();
        Box::pin(async move {
            let host = uri.host().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string());
            let host = host.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{uri} names no host")))?;
            let tcp = tokio::net::TcpStream::connect((host.as_str(), uri.port_u16().unwrap_or(443))).await?;
            tcp.set_nodelay(true)?;
            let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, format!("TLS handshake with {uri} timed out")))??;
            Ok(hyper_util::rt::TokioIo::new(tls))
        })
    }
}

/// Certificates for tests: a CA and leaves it signs.
#[cfg(feature = "mtls-testing")]
pub mod testing {
    use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType};

    pub struct TestCa {
        pub pem: String,
        pub key_pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TestCa {
        pub fn new(name: &str) -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(rcgen::DnType::CommonName, name);
            let key = KeyPair::generate().expect("key");
            let cert = params.self_signed(&key).expect("self-signed CA");
            Self { pem: cert.pem(), key_pem: key.serialize_pem(), issuer: Issuer::new(params, key) }
        }

        /// (cert PEM, key PEM) for `dns` names and `uris`, usable as a TLS
        /// server and client certificate.
        pub fn leaf(&self, dns: &[&str], uris: &[&str]) -> (String, String) {
            let mut params = CertificateParams::new(dns.iter().map(|d| d.to_string()).collect::<Vec<_>>()).expect("params");
            for uri in uris {
                params.subject_alt_names.push(SanType::URI((*uri).try_into().expect("uri")));
            }
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
            let key = KeyPair::generate().expect("key");
            let cert = params.signed_by(&key, &self.issuer).expect("signed");
            (cert.pem(), key.serialize_pem())
        }
    }

    impl TestCa {
        /// (cert PEM, key PEM) for a client-only certificate naming `uri`,
        /// like the data plane certificates the controller issues.
        pub fn client_leaf(&self, uri: &str) -> (String, String) {
            let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
            params.subject_alt_names.push(SanType::URI(uri.try_into().expect("uri")));
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let key = KeyPair::generate().expect("key");
            let cert = params.signed_by(&key, &self.issuer).expect("signed");
            (cert.pem(), key.serialize_pem())
        }
    }

    /// Write `files` (name, contents) into a fresh directory; returns its path.
    pub fn write_dir(tag: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("portus-mtls-{tag}-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&dir).expect("temp dir");
        for (name, contents) in files {
            std::fs::write(dir.join(name), contents).expect("write");
        }
        dir
    }

    /// `TlsFiles` for `ca.crt`, `tls.crt`, `tls.key` in `dir`.
    pub fn files(dir: &std::path::Path) -> super::TlsFiles {
        super::TlsFiles { ca: dir.join("ca.crt"), cert: dir.join("tls.crt"), key: dir.join("tls.key") }
    }
}

#[cfg(all(test, feature = "mtls-testing"))]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn reload_picks_up_new_files_and_keeps_the_last_good_on_error() {
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["a"], &[]);
        let dir = write_dir("reload", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]);
        let material = TlsMaterial::load(files(&dir)).unwrap();
        let before = material.not_after();
        assert!(!material.reload().unwrap(), "unchanged files are not re-parsed");

        let (cert2, key2) = ca.leaf(&["b"], &[]);
        std::fs::write(dir.join("tls.crt"), &cert2).unwrap();
        std::fs::write(dir.join("tls.key"), &key2).unwrap();
        assert!(material.reload().unwrap());
        assert_eq!(material.current.load().key.cert[0].as_ref(), CertificateDer::from_pem_slice(cert2.as_bytes()).unwrap().as_ref());

        std::fs::write(dir.join("tls.key"), "garbage").unwrap();
        let err = material.reload().unwrap_err();
        assert!(err.contains("tls.key") && !err.contains("garbage"), "{err}");
        assert_eq!(material.current.load().key.cert[0].as_ref(), CertificateDer::from_pem_slice(cert2.as_bytes()).unwrap().as_ref(), "last good material kept");
        assert!(material.not_after() >= before);
    }

    /// Idle connections past the per-address limit are closed at once, so a
    /// client elsewhere still completes its handshake and gets its Peer.
    #[tokio::test]
    async fn idle_connections_cannot_stall_the_listener() {
        use tokio_stream::StreamExt;
        let ca = TestCa::new("ca");
        let (cert, key) = ca.leaf(&["server"], &[]);
        let server = TlsMaterial::load(files(&write_dir("idle-srv", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();
        let (cert, key) = ca.leaf(&[], &[&gateway_uri("ns", "gw")]);
        let client = TlsMaterial::load(files(&write_dir("idle-cli", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut accepted = Box::pin(incoming(listener, server.server_config(), DEFAULT_HANDSHAKES_PER_ADDRESS));

        let mut idle = Vec::new();
        for _ in 0..MAX_HANDSHAKES + 44 {
            idle.push(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        let handshake = |from: &'static str| {
            let config = client.client_config();
            async move {
                let socket = tokio::net::TcpSocket::new_v4().unwrap();
                socket.bind(format!("{from}:0").parse().unwrap()).unwrap();
                let tcp = socket.connect(format!("127.0.0.1:{port}").parse().unwrap()).await.unwrap();
                let name = ServerName::try_from("server").unwrap();
                tokio::time::timeout(Duration::from_secs(5), tokio_rustls::TlsConnector::from(config).connect(name, tcp)).await
            }
        };
        let elsewhere = handshake("127.0.0.2").await;
        assert!(matches!(elsewhere, Ok(Ok(_))), "a client on another address is served");
        let conn = tokio::time::timeout(Duration::from_secs(5), accepted.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(conn.peer.gateway, Some(("ns".into(), "gw".into())));
        let same_address = handshake("127.0.0.1").await;
        assert!(!matches!(same_address, Ok(Ok(_))), "one more handshake from the address holding the idle connections is closed");
    }

    #[test]
    fn log_limit_lets_one_line_through_and_counts_the_rest() {
        let limit = LogLimit::new(Duration::from_secs(3600));
        assert_eq!(limit.allow(), Some(0));
        assert_eq!((limit.allow(), limit.allow()), (None, None));
        limit.next_at.store(0, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(limit.allow(), Some(2), "the next line says how many were held back");
    }

    fn material(ca: &TestCa, dns: &[&str], uris: &[&str]) -> Arc<TlsMaterial> {
        let (cert, key) = ca.leaf(dns, uris);
        TlsMaterial::load(files(&write_dir("grant", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap()
    }

    fn client_only(ca: &TestCa, uri: &str) -> Arc<TlsMaterial> {
        let (cert, key) = ca.client_leaf(uri);
        TlsMaterial::load(files(&write_dir("grant-dp", &[("ca.crt", &ca.pem), ("tls.crt", &cert), ("tls.key", &key)]))).unwrap()
    }

    #[test]
    fn a_grant_counts_only_when_the_controller_signed_it_for_this_gateway_and_it_is_current() {
        let ca = TestCa::new("ca");
        let controller = material(&ca, &["controller"], &[]);
        let ledger = material(&ca, &["ledger"], &[]);
        let peer = ("team-a".to_string(), "gw".to_string());
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let ok = controller.sign_grant(("team-a", "gw"), vec!["apps".into()], vec![], now + 3600).unwrap();
        assert_eq!(ledger.verify_grant(&ok, &peer, "controller", now).map(|g| g.namespaces), Ok(vec!["apps".to_string()]));

        let forger = material(&TestCa::new("other"), &["controller"], &[]);
        let dataplane = client_only(&ca, &gateway_uri("team-a", "gw"));
        let mut tampered = <crate::LedgerGrant as prost::Message>::decode(ok.as_slice()).unwrap();
        tampered.payload = prost::Message::encode_to_vec(&crate::LedgerGrantPayload {
            gateway_namespace: "team-a".into(),
            gateway_name: "gw".into(),
            namespaces: vec!["apps".into(), "victim".into()],
            not_after: now + 3600,
            hosts: vec![],
        });
        // What a TLS handshake signature over the bare payload would give.
        let unprefixed = {
            let key = Arc::clone(&controller.current.load().key);
            let signer = key.key.choose_scheme(GRANT_SCHEMES).unwrap();
            let mut grant = <crate::LedgerGrant as prost::Message>::decode(ok.as_slice()).unwrap();
            grant.signature = signer.sign(&grant.payload).unwrap();
            prost::Message::encode_to_vec(&grant)
        };
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("payload signed without the grant prefix", unprefixed, "bad signature"),
            ("signed by another server certificate of this CA", ledger.sign_grant(("team-a", "gw"), vec!["victim".into()], vec![], now + 3600).unwrap(), "does not name controller"),
            ("signed by another CA", forger.sign_grant(("team-a", "gw"), vec!["victim".into()], vec![], now + 3600).unwrap(), "not a server certificate of this CA"),
            ("signed by a data plane certificate", dataplane.sign_grant(("team-a", "gw"), vec!["victim".into()], vec![], now + 3600).unwrap(), "not a server certificate of this CA"),
            ("payload changed after signing", prost::Message::encode_to_vec(&tampered), "bad signature"),
            ("for another Gateway", controller.sign_grant(("team-b", "gw"), vec!["victim".into()], vec![], now + 3600).unwrap(), "for Gateway team-b/gw"),
            ("expired", controller.sign_grant(("team-a", "gw"), vec!["apps".into()], vec![], now).unwrap(), "expired"),
            ("not a grant", b"garbage".to_vec(), "not a ledger grant"),
        ];
        for (what, grant, why) in cases {
            let err = ledger.verify_grant(&grant, &peer, "controller", now).expect_err(what);
            assert!(err.contains(why), "{what}: {err}");
        }
    }

    /// The gRPC servers speak TLS 1.3 only: a TLS 1.2 server would sign
    /// client-chosen bytes with the key that signs grants.
    #[tokio::test]
    async fn a_tls_1_2_client_is_refused() {
        let ca = TestCa::new("ca");
        let server = material(&ca, &["server"], &[]);
        let client = material(&ca, &[], &[&gateway_uri("ns", "gw")]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _accepted = Box::pin(incoming(listener, server.server_config(), DEFAULT_HANDSHAKES_PER_ADDRESS));
        let connect = |config: rustls::ClientConfig| async move {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("server").unwrap(), tcp).await
        };
        let with = |version: &'static rustls::SupportedProtocolVersion| {
            let mut config = rustls::ClientConfig::builder_with_provider(provider())
                .with_protocol_versions(&[version])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Reloading(Arc::clone(&client))))
                .with_client_cert_resolver(Arc::new(Reloading(Arc::clone(&client))));
            config.alpn_protocols = vec![b"h2".to_vec()];
            config
        };
        assert!(connect(with(&rustls::version::TLS13)).await.is_ok(), "TLS 1.3 is served");
        let err = connect(with(&rustls::version::TLS12)).await.expect_err("TLS 1.2 must be refused");
        assert!(err.to_string().contains("ProtocolVersion") || err.to_string().contains("protocol version"), "{err}");
    }

    /// After the handshake, one identity may hold only so many connections;
    /// another identity is still served.
    #[tokio::test]
    async fn one_identity_cannot_hold_more_than_its_connections() {
        use tokio_stream::StreamExt;
        let ca = TestCa::new("ca");
        let server = material(&ca, &["server"], &[]);
        let (a, b) = (material(&ca, &[], &[&gateway_uri("ns", "a")]), material(&ca, &[], &[&gateway_uri("ns", "b")]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut accepted = Box::pin(incoming_with(listener, server.server_config(), DEFAULT_HANDSHAKES_PER_ADDRESS, 2));
        // Client and server ends both stay open, as a live connection would.
        let (mut clients, mut servers) = (Vec::new(), Vec::new());
        let mut next = async |who: &Arc<TlsMaterial>| {
            let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            clients.push(tokio_rustls::TlsConnector::from(who.client_config()).connect(ServerName::try_from("server").unwrap(), tcp).await);
            let conn = tokio::time::timeout(Duration::from_secs(2), accepted.next()).await.ok().flatten().map(Result::unwrap);
            let gateway = conn.as_ref().map(|c| c.peer.gateway.clone());
            servers.extend(conn);
            gateway
        };
        let gw = |n: &str| Some(Some(("ns".to_string(), n.to_string())));
        assert_eq!(next(&a).await, gw("a"));
        assert_eq!(next(&a).await, gw("a"));
        assert_eq!(next(&a).await, None, "a third connection for ns/a is closed");
        assert_eq!(next(&b).await, gw("b"), "ns/b is still served");
    }
}
