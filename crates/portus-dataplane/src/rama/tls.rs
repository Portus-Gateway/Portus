//! Rama's view of the core's TLS material: the per-port frontend
//! `ServerConfig` chooser, and the upstream trust, identity and SAN verifier a
//! BackendTLSPolicy asks for.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use rama::crypto::pki_types::{CertificateDer, PrivateKeyDer};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::net::stream::SocketInfo;
use rama::tcp::TcpStream;
use rama::tls::client::{ClientAuth, ClientAuthData, TlsServerTrust, TlsServerTrustAnchors};
use rama::tls::rustls::server::{DynamicConfigProvider, RustlsServerConfigExt, RustlsTlsStream, TlsAcceptorService, TlsStream};
use rama::tls::server::TlsServerConfig;
use rama::Service;
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::{RootCertStore, ServerConfig};

use portus_dataplane_core::bootstrap::FrontendTls;
use portus_dataplane_core::router::{BackendTlsInfo, ClientIdentity};
use portus_dataplane_core::tls::SanCheckingVerifier;

/// Terminates TLS with the `ServerConfig` the core holds for the port the
/// connection arrived on (frontend client-certificate validation is per
/// port), else the default hot-reloaded config. Stores the ClientHello so the
/// request path can read the SNI.
#[derive(Clone)]
pub struct PortTlsAcceptor<S> {
    tls: Arc<FrontendTls>,
    inner: S,
}

impl<S> PortTlsAcceptor<S> {
    pub fn new(tls: Arc<FrontendTls>, inner: S) -> Self {
        Self { tls, inner }
    }
}

impl<S> Service<TcpStream> for PortTlsAcceptor<S>
where
    S: Service<TlsStream<TcpStream>, Error: Into<BoxError>> + Clone,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, stream: TcpStream) -> Result<Self::Output, Self::Error> {
        let port = stream.extensions().get_ref::<SocketInfo>().and_then(|s| s.local_addr()).map(|a| a.port);
        let config = port
            .and_then(|p| self.tls.port_configs.config_for_port(p))
            .unwrap_or_else(|| self.tls.server_config.clone());
        let tls_config = TlsServerConfig::new().with_dynamic_config(Arc::new(Fixed(config)));
        TlsAcceptorService::new(tls_config, RecordClientCert::new(self.inner.clone()), true).serve(stream).await
    }
}

/// The client certificate a TLS connection presented, on the connection's
/// extensions for every request it carries. Rama's acceptor does not keep
/// the peer chain, so this reads it from rustls after the handshake.
#[derive(Debug, Clone)]
pub struct ClientCert {
    /// SHA-256 of the leaf, as a token's `cnf.x5t#S256` names it.
    pub thumbprint: Arc<str>,
    /// The chain as the backend is told it (`x-portus-client-cert`).
    pub header: Arc<str>,
}

impl rama::extensions::Extension for ClientCert {}
impl rama::extensions::TlsExtension for ClientCert {}

/// Records the peer chain as a [`ClientCert`]; a panic doing so fails that
/// handshake only (the data plane catches it, see [`portus_types::panic`]).
#[derive(Clone)]
struct RecordClientCert<S> {
    inner: S,
    record: fn(&[CertificateDer<'_>]) -> ClientCert,
}

impl<S> RecordClientCert<S> {
    fn new(inner: S) -> Self {
        Self { inner, record: client_cert }
    }
}

fn client_cert(chain: &[CertificateDer<'_>]) -> ClientCert {
    use portus_dataplane_core::jwt::{cert_thumbprint, client_cert_header};
    ClientCert {
        thumbprint: Arc::from(cert_thumbprint(chain[0].as_ref())),
        header: Arc::from(client_cert_header(chain.iter().map(|c| c.as_ref()))),
    }
}

impl<S> Service<TlsStream<TcpStream>> for RecordClientCert<S>
where
    S: Service<TlsStream<TcpStream>, Error: Into<BoxError>>,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, stream: TlsStream<TcpStream>) -> Result<Self::Output, Self::Error> {
        let raw: RustlsTlsStream<TcpStream> = stream.into();
        let (io, connection) = raw.get_ref();
        if let Some(chain) = connection.peer_certificates().filter(|chain| !chain.is_empty()) {
            match portus_types::panic::catch(|| (self.record)(chain)) {
                Ok(cert) => io.extensions().insert(cert),
                Err(e) => {
                    let why = portus_types::panic::message(&*e);
                    log::error!("rama: recording the client certificate panicked ({why}); the connection is closed");
                    return Err(format!("recording the client certificate panicked: {why}").into());
                }
            };
        }
        self.inner.serve(TlsStream::new(raw)).await.map_err(Into::into)
    }
}

/// A "dynamic" provider that always answers with the config chosen from the
/// local port. Rama resolves it after reading the ClientHello, which also
/// gives the request path the SNI.
struct Fixed(Arc<ServerConfig>);

impl DynamicConfigProvider for Fixed {
    async fn get_config(&self, _client_hello: rustls::server::ClientHello<'_>) -> Result<Arc<ServerConfig>, BoxError> {
        Ok(Arc::clone(&self.0))
    }
}

/// What a BackendTLSPolicy becomes for Rama's client: trust anchors, an
/// optional required-SANs verifier and a key that keeps pooled connections
/// verified under one policy from serving another. Built once per policy
/// object and cached on it.
pub struct UpstreamTls {
    pub trust: TlsServerTrust,
    pub verifier: Option<Arc<dyn ServerCertVerifier>>,
    pub key: u64,
}

pub fn upstream_tls_for(info: &BackendTlsInfo) -> Arc<UpstreamTls> {
    info.stack.get_or_init(|| build_upstream_tls(info))
}

fn build_upstream_tls(info: &BackendTlsInfo) -> UpstreamTls {
    let certs: Vec<CertificateDer<'static>> =
        info.ca_certs_der.iter().map(|der| CertificateDer::from(der.clone())).collect();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for der in info.ca_certs_der.iter() {
        der.hash(&mut hasher);
    }
    info.subject_alt_names.hash(&mut hasher);
    let key = hasher.finish();

    let verifier = if info.subject_alt_names.is_empty() {
        None
    } else {
        let mut roots = RootCertStore::empty();
        for cert in &certs {
            if let Err(e) = roots.add(cert.clone()) {
                log::warn!("backend TLS: CA certificate refused for {:?}: {e}", info.subject_alt_names);
            }
        }
        match WebPkiServerVerifier::builder(Arc::new(roots)).build() {
            Ok(delegate) => Some(Arc::new(SanCheckingVerifier::new(delegate, Arc::clone(&info.subject_alt_names))) as Arc<dyn ServerCertVerifier>),
            Err(e) => {
                // Without a verifier the SAN requirement would go unchecked:
                // refuse the backend instead.
                log::error!("backend TLS: no verifier for {:?} ({e}); every connection is refused", info.subject_alt_names);
                Some(Arc::new(RefuseAll(format!("no usable CA certificate for the required subjectAltNames: {e}"))) as Arc<dyn ServerCertVerifier>)
            }
        }
    };
    let trust = match TlsServerTrustAnchors::try_new(certs) {
        Ok(anchors) => TlsServerTrust::custom(anchors),
        // An empty bundle never reaches here (the config receiver drops it),
        // but if it did the default roots are the safe answer.
        Err(_) => TlsServerTrust::default_roots(),
    };
    UpstreamTls { trust, verifier, key }
}

/// Rejects every server certificate: a BackendTLSPolicy whose verifier could
/// not be built.
#[derive(Debug)]
struct RefuseAll(String);

impl ServerCertVerifier for RefuseAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Err(rustls::Error::General(self.0.clone()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(self.0.clone()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(self.0.clone()))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// The Gateway's backend client certificate as Rama's `ClientAuth`, built
/// once and cached on the identity.
pub fn client_auth_for(identity: &ClientIdentity) -> Arc<Option<ClientAuth>> {
    identity.stack.get_or_init(|| {
        PrivateKeyDer::try_from(identity.key_der.clone()).ok().map(|private_key| {
            ClientAuth::Single(ClientAuthData {
                private_key,
                cert_chain: identity.cert_chain_der.iter().map(|d| CertificateDer::from(d.clone())).collect(),
            })
        })
    })
}


#[cfg(test)]
mod tests {
    use super::*;
    use portus_dataplane_core::tls::generate_self_signed_cert;
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    fn self_signed_der() -> (Vec<Vec<u8>>, Vec<u8>) {
        let (cert_pem, key_pem) = generate_self_signed_cert().unwrap();
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes()).map(|c| c.unwrap().to_vec()).collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap().secret_der().to_vec();
        (chain, key)
    }

    #[test]
    fn upstream_tls_views_are_cached_and_keyed_by_policy_content() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (chain, key) = self_signed_der();
        let a = BackendTlsInfo {
            ca_certs_der: Arc::new(chain.clone()),
            hostname: Arc::from("svc"),
            subject_alt_names: Arc::new(vec![("Hostname".into(), "svc".into())]),
            stack: Default::default(),
        };
        let b = BackendTlsInfo {
            ca_certs_der: Arc::new(chain.clone()),
            hostname: Arc::from("svc"),
            subject_alt_names: Arc::new(vec![]),
            stack: Default::default(),
        };
        let va = upstream_tls_for(&a);
        assert!(Arc::ptr_eq(&va, &upstream_tls_for(&a)));
        assert!(va.verifier.is_some(), "required SANs install the verifier");
        let vb = upstream_tls_for(&b);
        assert!(vb.verifier.is_none());
        assert_ne!(va.key, vb.key, "different SAN requirements never share a pooled connection");

        let id = ClientIdentity::new(chain, key);
        let auth = client_auth_for(&id);
        assert!(auth.is_some());
        assert!(Arc::ptr_eq(&auth, &client_auth_for(&id)));
    }

    /// A certificate and its key, as DER.
    type Leaf = (Vec<u8>, Vec<u8>);

    /// A CA (DER), a server leaf for `localhost` and a client leaf it signed.
    type Pki = (Vec<u8>, Leaf, Leaf);

    fn pki() -> Pki {
        use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_der = ca.self_signed(&ca_key).unwrap().der().to_vec();
        let issuer = Issuer::new(ca, ca_key);
        let leaf = |name: &str, usage: ExtendedKeyUsagePurpose| {
            let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
            params.extended_key_usages = vec![usage];
            let key = KeyPair::generate().unwrap();
            (params.signed_by(&key, &issuer).unwrap().der().to_vec(), key.serialize_der())
        };
        (ca_der, leaf("localhost", ExtendedKeyUsagePurpose::ServerAuth), leaf("agent", ExtendedKeyUsagePurpose::ClientAuth))
    }

    /// One handshake through Rama's acceptor and [`RecordClientCert`]: the
    /// client certificate the connection's extensions carry afterwards.
    async fn recorded_cert(client_cert: Option<&Leaf>, pki: &Pki) -> Option<ClientCert> {
        let (seen, served) = handshake(client_cert, pki, super::client_cert).await;
        served.expect("the acceptor serves the connection");
        seen.expect("the connection reached the inner service")
    }

    /// The handshake behind [`recorded_cert`], with `record` building the
    /// certificate: what the inner service saw (None: never reached) and how
    /// the acceptor ended.
    async fn handshake(
        client_cert: Option<&Leaf>,
        pki: &Pki,
        record: fn(&[CertificateDer<'_>]) -> ClientCert,
    ) -> (Option<Option<ClientCert>>, Result<(), BoxError>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (ca, (server_cert, server_key), _) = pki;
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(ca.clone())).unwrap();
        let roots = Arc::new(roots);
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::clone(&roots)).allow_unauthenticated().build().unwrap();
        let server = ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![CertificateDer::from(server_cert.clone())], PrivateKeyDer::try_from(server_key.clone()).unwrap())
            .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let inner = rama::service::service_fn(move |stream: TlsStream<TcpStream>| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(stream.extensions().get_ref::<ClientCert>().cloned());
                Ok::<_, std::convert::Infallible>(())
            }
        });
        let acceptor = TlsAcceptorService::new(
            TlsServerConfig::new().with_dynamic_config(Arc::new(Fixed(Arc::new(server)))),
            RecordClientCert { inner, record },
            true,
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            acceptor.serve(TcpStream::new(socket)).await
        });
        let builder = rustls::ClientConfig::builder().with_root_certificates(Arc::clone(&roots));
        let client = match client_cert {
            Some((cert, key)) => builder.with_client_auth_cert(vec![CertificateDer::from(cert.clone())], PrivateKeyDer::try_from(key.clone()).unwrap()).unwrap(),
            None => builder.with_no_client_auth(),
        };
        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(client)).connect(name, socket).await.unwrap();
        // TLS 1.3: the server checks the client's certificate after the
        // client's side completes; writing drives it there.
        let _ = tokio::io::AsyncWriteExt::write_all(&mut tls, b"x").await;
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.unwrap();
        (seen, serving.await.expect("the acceptor task did not panic"))
    }

    #[tokio::test]
    async fn a_panic_recording_the_client_certificate_fails_that_handshake_only() {
        let pki = pki();
        let client = pki.2.clone();
        let (seen, served) = handshake(Some(&client), &pki, |_| panic!("injected record panic")).await;
        assert!(seen.is_none(), "the request path never sees the connection");
        assert!(served.expect_err("the handshake fails").to_string().contains("injected record panic"));
        assert!(recorded_cert(Some(&client), &pki).await.is_some(), "the next handshake is recorded");
    }

    #[tokio::test]
    async fn the_client_certificate_reaches_the_connection_extensions() {
        let pki = pki();
        let client = pki.2.clone();
        let seen = recorded_cert(Some(&client), &pki).await.expect("recorded");
        assert_eq!(seen.thumbprint.as_ref(), portus_dataplane_core::jwt::cert_thumbprint(&client.0));
        assert_eq!(seen.header.as_ref(), portus_dataplane_core::jwt::client_cert_header([client.0.as_slice()]), "the chain the client sent: here its leaf alone");
        assert!(recorded_cert(None, &pki).await.is_none(), "no certificate, nothing recorded");
    }

    #[test]
    fn a_san_requirement_without_a_usable_ca_refuses_every_certificate() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (ca, (server_cert, _), _) = pki();
        let verify = |ca_der: Vec<u8>| {
            let info = BackendTlsInfo {
                ca_certs_der: Arc::new(vec![ca_der]),
                hostname: Arc::from("localhost"),
                subject_alt_names: Arc::new(vec![("Hostname".into(), "localhost".into())]),
                stack: Default::default(),
            };
            let verifier = upstream_tls_for(&info).verifier.clone().expect("required SANs always install a verifier");
            verifier.verify_server_cert(
                &CertificateDer::from(server_cert.clone()),
                &[],
                &rustls_pki_types::ServerName::try_from("localhost").unwrap(),
                &[],
                rustls_pki_types::UnixTime::now(),
            )
        };
        assert!(verify(ca).is_ok(), "the CA that signed the server certificate");
        assert!(verify(b"not a certificate".to_vec()).is_err(), "no usable CA: the SAN check must not be skipped");
    }
}
