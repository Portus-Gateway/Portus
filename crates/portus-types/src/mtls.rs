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
/// Handshakes in flight at once; more wait for a slot.
const MAX_HANDSHAKES: usize = 256;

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

/// The Gateway the caller's client certificate names. The handshake has
/// already checked the certificate against the CA bundle.
pub fn peer_gateway<T>(request: &tonic::Request<T>) -> Result<(String, String), tonic::Status> {
    let certs = request
        .peer_certs()
        .ok_or_else(|| tonic::Status::unauthenticated("no client certificate: connect with the data plane certificate the controller issued"))?;
    let leaf = certs.first().ok_or_else(|| tonic::Status::unauthenticated("empty client certificate chain"))?;
    gateway_of_cert(leaf).ok_or_else(|| tonic::Status::permission_denied("the client certificate names no Gateway (URI SAN spiffe://portus/ns/<namespace>/gateway/<name>)"))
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
    /// From `GRPC_TLS_CA`, `GRPC_TLS_CERT` and `GRPC_TLS_KEY`. None when none
    /// is set (plaintext); an error when only some are.
    pub fn from_env() -> Result<Option<Self>, String> {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        match (var("GRPC_TLS_CA"), var("GRPC_TLS_CERT"), var("GRPC_TLS_KEY")) {
            (None, None, None) => Ok(None),
            (Some(ca), Some(cert), Some(key)) => Ok(Some(Self { ca: ca.into(), cert: cert.into(), key: key.into() })),
            _ => Err("set all of GRPC_TLS_CA, GRPC_TLS_CERT and GRPC_TLS_KEY for mutual TLS, or none of them for plaintext".into()),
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
    let server_verifier = WebPkiServerVerifier::builder_with_provider(roots, provider)
        .build()
        .map_err(|e| format!("{}: {e}", files.ca.display()))?;
    Ok(Loaded { raw, key: Arc::new(key), not_after, client_verifier, server_verifier })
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
        let mut config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default protocol versions")
            .with_client_cert_verifier(Arc::new(Reloading(Arc::clone(self))))
            .with_cert_resolver(Arc::new(Reloading(Arc::clone(self))));
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
    }

    /// A client config that presents the latest certificate and verifies the
    /// server against the latest CA bundle. ALPN h2 (gRPC).
    pub fn client_config(self: &Arc<Self>) -> Arc<rustls::ClientConfig> {
        let mut config = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Reloading(Arc::clone(self))))
            .with_client_cert_resolver(Arc::new(Reloading(Arc::clone(self))));
        config.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(config)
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

/// TLS connections accepted on `listener`, for `tonic`'s
/// `serve_with_incoming` (requests then carry the peer's certificates).
/// Handshakes run concurrently, at most [`MAX_HANDSHAKES`] at once, each
/// bounded by a timeout; a failed handshake is logged and dropped.
pub fn incoming(
    listener: tokio::net::TcpListener,
    config: Arc<rustls::ServerConfig>,
) -> impl tokio_stream::Stream<Item = Result<tokio_rustls::server::TlsStream<tokio::net::TcpStream>, std::io::Error>> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_HANDSHAKES));
    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    log::warn!("gRPC accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(slot) = Arc::clone(&slots).acquire_owned().await else { return };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let _slot = slot;
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(tls)) => {
                        if tx.send(Ok(tls)).await.is_err() {
                            log::debug!("gRPC server gone; dropping connection from {peer}");
                        }
                    }
                    Ok(Err(e)) => log::warn!("TLS handshake from {peer} failed: {e}"),
                    Err(_) => log::warn!("TLS handshake from {peer} timed out"),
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
}
