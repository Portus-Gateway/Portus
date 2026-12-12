//! Client certificates the data plane in front saw. It reports the chain a
//! TLS connection presented in [`CLIENT_CERT_HEADER`] (standard base64 DER,
//! comma-separated, leaf first), set from the connection and never passed on
//! from a client.
//!
//! What the header is used for keeps it safe when a caller reaches this
//! service directly and writes it itself:
//!
//! - A token is bound to the leaf (RFC 8705 `cnf.x5t#S256`), and the data
//!   planes accept it only from a connection whose handshake proved
//!   possession of that leaf's key. Naming another workload's (public)
//!   certificate gets a token only that workload can use.
//! - A SPIFFE login is decided here: the chain must verify against the
//!   IdentityProvider's workload CAs, and the SPIFFE id is read from the
//!   verified leaf. The token is always bound to that leaf, so the same
//!   holds.

use std::sync::Arc;

use axum::http::HeaderMap;
use base64::Engine as _;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use sha2::{Digest, Sha256};

/// Set by the data plane (`portus_dataplane_core::jwt::CLIENT_CERT_HEADER`).
pub const CLIENT_CERT_HEADER: &str = "x-portus-client-cert";

/// Longest chain read from the header.
const MAX_CHAIN: usize = 8;

/// The chain a connection presented, as the data plane reported it.
pub struct Presented {
    pub chain: Vec<CertificateDer<'static>>,
    /// RFC 8705 `x5t#S256` of the leaf.
    pub thumbprint: String,
}

/// The chain in [`CLIENT_CERT_HEADER`]: exactly one header value of at most
/// [`MAX_CHAIN`] base64 certificates, else none.
pub fn presented(headers: &HeaderMap) -> Option<Presented> {
    let mut values = headers.get_all(CLIENT_CERT_HEADER).iter();
    let (Some(v), None) = (values.next(), values.next()) else { return None };
    let parts: Vec<&str> = v.to_str().ok()?.split(',').map(str::trim).collect();
    if parts.is_empty() || parts.len() > MAX_CHAIN {
        return None;
    }
    let chain = parts
        .iter()
        .map(|p| base64::engine::general_purpose::STANDARD.decode(p).ok().filter(|d| !d.is_empty()).map(CertificateDer::from))
        .collect::<Option<Vec<_>>>()?;
    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(chain[0].as_ref()));
    Some(Presented { chain, thumbprint })
}

/// A verifier for workload certificates issued under `pems` (CA
/// certificates). Certificates that do not parse are skipped and named in
/// the returned warnings; None when no CA is usable.
pub fn workload_roots(pems: &[String]) -> (Option<Arc<dyn ClientCertVerifier>>, Vec<String>) {
    use rustls::pki_types::pem::PemObject as _;
    let mut roots = rustls::RootCertStore::empty();
    let mut warnings = Vec::new();
    for (i, pem) in pems.iter().enumerate() {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            match cert.map_err(|e| e.to_string()).and_then(|c| roots.add(c).map_err(|e| e.to_string())) {
                Ok(()) => {}
                Err(e) => warnings.push(format!("workload CA {i}: {e}")),
            }
        }
    }
    if roots.is_empty() {
        return (None, warnings);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    match rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build() {
        Ok(v) => (Some(v), warnings),
        Err(e) => {
            warnings.push(format!("workload CAs: {e}"));
            (None, warnings)
        }
    }
}

/// What a verified workload certificate says.
pub struct Leaf {
    pub spiffe_ids: Vec<String>,
    /// Its NotBefore, unix seconds.
    pub not_before: i64,
}

/// The SPIFFE ids and NotBefore of `cert`'s leaf, once its chain verifies
/// under `roots` for client authentication now.
pub fn leaf(roots: &dyn ClientCertVerifier, cert: &Presented) -> Result<Leaf, String> {
    let (leaf, intermediates) = cert.chain.split_first().ok_or("no certificate")?;
    roots.verify_client_cert(leaf, intermediates, UnixTime::now()).map_err(|e| format!("certificate does not verify: {e}"))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|e| format!("certificate does not parse: {e}"))?;
    let not_before = parsed.validity().not_before.timestamp();
    let san = parsed.subject_alternative_name().map_err(|e| format!("subjectAltName: {e}"))?;
    let spiffe_ids = san
        .map(|s| {
            s.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    x509_parser::prelude::GeneralName::URI(u) if u.starts_with("spiffe://") => Some(u.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Leaf { spiffe_ids, not_before })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, SanType};

    /// A workload CA: its PEM, and a function issuing a client leaf for a
    /// SPIFFE id, returned as the header value a data plane would send.
    pub(crate) struct Ca {
        pub pem: String,
        issuer: Issuer<'static, KeyPair>,
    }

    impl Ca {
        pub(crate) fn new() -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let key = KeyPair::generate().unwrap();
            let pem = params.self_signed(&key).unwrap().pem();
            Self { pem, issuer: Issuer::new(params, key) }
        }

        /// A client certificate for `spiffe_id`, as [`CLIENT_CERT_HEADER`]
        /// carries it.
        pub(crate) fn header_for(&self, spiffe_id: &str) -> String {
            self.header_issued(spiffe_id, (2020, 1, 1))
        }

        /// As [`Self::header_for`], issued (NotBefore) on this date.
        pub(crate) fn header_issued(&self, spiffe_id: &str, (y, m, d): (i32, u8, u8)) -> String {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.not_before = rcgen::date_time_ymd(y, m, d);
            params.subject_alt_names = vec![SanType::URI(spiffe_id.try_into().unwrap())];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            let key = KeyPair::generate().unwrap();
            base64::engine::general_purpose::STANDARD.encode(params.signed_by(&key, &self.issuer).unwrap().der())
        }
    }

    fn headers(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CLIENT_CERT_HEADER, v.parse().unwrap());
        h
    }

    #[test]
    fn the_spiffe_id_is_read_only_from_a_chain_that_verifies() {
        let ca = Ca::new();
        let (roots, warnings) = workload_roots(std::slice::from_ref(&ca.pem));
        assert!(warnings.is_empty(), "{warnings:?}");
        let roots = roots.unwrap();
        let cert = presented(&headers(&ca.header_for("spiffe://example.org/ns/apps/sa/helper"))).unwrap();
        assert_eq!(cert.thumbprint.len(), 43);
        assert_eq!(leaf(roots.as_ref(), &cert).unwrap().spiffe_ids, ["spiffe://example.org/ns/apps/sa/helper"]);
        let stranger = Ca::new();
        let other = presented(&headers(&stranger.header_for("spiffe://example.org/ns/apps/sa/helper"))).unwrap();
        assert!(leaf(roots.as_ref(), &other).is_err(), "issued by a CA this provider does not trust");
    }

    #[test]
    fn a_malformed_header_presents_no_certificate() {
        assert!(presented(&HeaderMap::new()).is_none());
        assert!(presented(&headers("not base64!")).is_none());
        assert!(presented(&headers(&["AAAA"; MAX_CHAIN + 1].join(","))).is_none());
        let mut twice = headers("AAAA");
        twice.append(CLIENT_CERT_HEADER, "AAAA".parse().unwrap());
        assert!(presented(&twice).is_none(), "two values: which one the data plane set is unknown");
        assert!(workload_roots(&["junk".into()]).0.is_none());
    }
}
