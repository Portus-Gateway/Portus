//! Postgres connections for portus-ledger and portus-idp: the URL and
//! password checks, verified TLS, a bounded pool, and errors that carry
//! their causes and say whether a retry may help.

use std::time::Duration;

pub use deadpool_postgres;
use deadpool_postgres::tokio_postgres::config::SslMode;
use deadpool_postgres::tokio_postgres::{self, NoTls};
use deadpool_postgres::{Manager, ManagerConfig, Pool, PoolError, RecyclingMethod, Runtime};

/// How the connection to Postgres is protected.
pub enum Transport {
    /// TLS, required, with the server's certificate verified (chain and host
    /// name) against these PEM CA certificates only.
    Tls { ca_pem: Vec<u8> },
    /// Plain TCP: only when the operator asks for it (in-cluster test databases).
    Plaintext,
}

/// Where the settings come from, for error messages that say what to change.
pub struct Names<'a> {
    /// The environment variable holding the URL, e.g. `LEDGER_POSTGRES_URL`.
    pub url_env: &'a str,
    /// The chart value naming the password Secret.
    pub password_value: &'a str,
    /// The chart value naming the CA Secret.
    pub ca_value: &'a str,
}

/// `count` connection managers for `url` (`postgres://user@host:5432/db`)
/// with `password`: one per pool the caller builds. The password never
/// comes in the URL, which sits in the Deployment for anyone who can read
/// it. Every statement is bounded by `statement_timeout` on the server.
pub fn managers(url: &str, password: &str, transport: Transport, statement_timeout: &str, connect_timeout: Duration, names: &Names, count: usize) -> Result<Vec<Manager>, String> {
    let mut cfg: tokio_postgres::Config = url
        .parse()
        .map_err(|err| format!("{} is not a Postgres URL ({err}); expected postgres://user@host:5432/database", names.url_env))?;
    if cfg.get_password().is_some() {
        return Err(format!("{} carries a password; put it in the Secret named by {} instead", names.url_env, names.password_value));
    }
    cfg.password(password)
        .connect_timeout(connect_timeout)
        .keepalives_idle(Duration::from_secs(30))
        .options(format!("-c statement_timeout={statement_timeout}"));
    Ok(match transport {
        Transport::Tls { ca_pem } => {
            // Require, whatever sslmode the URL names: a server that declines
            // TLS is refused rather than spoken to in plain text.
            cfg.ssl_mode(SslMode::Require);
            let tls = tls_connector(&ca_pem, names)?;
            (0..count).map(|_| manager(&cfg, tls.clone())).collect()
        }
        Transport::Plaintext => {
            cfg.ssl_mode(SslMode::Disable);
            (0..count).map(|_| manager(&cfg, NoTls)).collect()
        }
    })
}

/// A plain-text manager for `cfg` (tests against a local database).
pub fn plaintext_manager(cfg: &tokio_postgres::Config) -> Manager {
    manager(cfg, NoTls)
}

fn manager<T>(cfg: &tokio_postgres::Config, tls: T) -> Manager
where
    T: tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket> + Clone + Sync + Send + 'static,
    T::Stream: Sync + Send,
    T::TlsConnect: Sync + Send,
    <T::TlsConnect as tokio_postgres::tls::TlsConnect<tokio_postgres::Socket>>::Future: Send,
{
    Manager::from_config(cfg.clone(), tls, ManagerConfig { recycling_method: RecyclingMethod::Fast })
}

/// A pool of at most `size` connections; getting, opening and recycling one
/// each wait at most `wait`.
pub fn pool(manager: Manager, size: usize, wait: Duration) -> Result<Pool, String> {
    Pool::builder(manager)
        .max_size(size)
        .wait_timeout(Some(wait))
        .create_timeout(Some(wait))
        .recycle_timeout(Some(wait))
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|e| describe(&e))
}

/// A TLS connector that trusts only the CA certificates in `ca_pem`.
fn tls_connector(ca_pem: &[u8], names: &Names) -> Result<tokio_postgres_rustls::MakeRustlsConnect, String> {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert.map_err(|err| format!("the Postgres CA file is not PEM ({err})"))?;
        roots.add(cert).map_err(|err| format!("the Postgres CA file holds a certificate rustls cannot use ({err})"))?;
    }
    if roots.is_empty() {
        return Err(format!("the Postgres CA file holds no certificate; check {}", names.ca_value));
    }
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_postgres_rustls::MakeRustlsConnect::new(config))
}

/// An error with every cause under it: a Postgres error's Display alone is
/// "db error" or "error performing TLS handshake", which says nothing of why.
pub fn describe(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut cause = err.source();
    while let Some(c) = cause {
        let msg = c.to_string();
        if !out.ends_with(&msg) {
            out = format!("{out}: {msg}");
        }
        cause = c.source();
    }
    out
}

/// No connection within its bound, the server unreachable or going away, or
/// a statement (a lock wait included) cancelled by its timeout: retrying
/// later may work. Anything else is a fault in the request or the caller.
pub fn is_unavailable(err: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(p) = err.downcast_ref::<PoolError>() {
        return matches!(p, PoolError::Timeout(_) | PoolError::Backend(_) | PoolError::Closed);
    }
    let Some(pg) = err.downcast_ref::<tokio_postgres::Error>() else { return false };
    match pg.code() {
        // Classes 08 connection exception, 53 insufficient resources, 57
        // operator intervention (57014: statement or lock timeout).
        Some(state) => ["08", "53", "57"].iter().any(|class| state.code().starts_with(class)),
        None => pg.is_closed() || std::error::Error::source(pg).is_some_and(|s| s.is::<std::io::Error>()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: Names = Names { url_env: "X_POSTGRES_URL", password_value: "x.passwordSecret", ca_value: "x.caSecret" };

    #[test]
    fn bad_settings_name_what_to_change_and_never_echo_the_password() {
        let err = |url: &str, transport| managers(url, "hunter2", transport, "10s", Duration::from_secs(1), &NAMES, 1).err().unwrap();
        let cases = [
            ("not a url", Transport::Plaintext, "X_POSTGRES_URL is not a Postgres URL"),
            ("postgres://u:secret@h:notaport/db", Transport::Plaintext, "X_POSTGRES_URL is not a Postgres URL"),
            ("postgres://u:secret@h/db", Transport::Plaintext, "carries a password; put it in the Secret named by x.passwordSecret"),
            ("postgres://u@h/db", Transport::Tls { ca_pem: Vec::new() }, "holds no certificate; check x.caSecret"),
        ];
        for (url, transport, want) in cases {
            let got = err(url, transport);
            assert!(got.contains(want), "{url}: {got}");
            assert!(!got.contains("hunter2") && !got.contains("secret@"), "{url}: {got}");
        }
        assert_eq!(managers("postgres://u@h/db", "pw", Transport::Plaintext, "10s", Duration::from_secs(1), &NAMES, 2).unwrap().len(), 2);
    }

    #[test]
    fn a_pool_timeout_is_worth_a_retry_and_other_errors_are_not() {
        assert!(is_unavailable(&PoolError::Timeout(deadpool_postgres::TimeoutType::Wait)));
        assert!(is_unavailable(&PoolError::Closed));
        assert!(!is_unavailable(&std::io::Error::other("not a database error")));
    }
}
