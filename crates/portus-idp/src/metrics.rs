//! Prometheus metrics, on the default registry (served on the ops port).

use std::sync::LazyLock;

use prometheus::{IntCounter, IntCounterVec, Opts};

pub struct Metrics {
    /// Upstream logins by result: ok, failed (code exchange or ID token
    /// refused), upstream_denied, unbound (callback in another browser).
    pub logins: IntCounterVec,
    pub tokens: IntCounter,
    /// Authorization codes presented twice; each revokes what it produced.
    /// A likely stolen code: worth an alert.
    pub code_replays: IntCounter,
    /// Refused requests by OAuth error code.
    pub denials: IntCounterVec,
    /// Refresh-token grants by result: ok, reused (a rotated-away token came
    /// back: its family is revoked, worth an alert), upstream_refused (the
    /// user may no longer log in), upstream_unavailable, denied (groups).
    pub refreshes: IntCounterVec,
    /// Logouts at the end-session endpoint by result: ok, redirected, refused.
    pub logouts: IntCounterVec,
    /// Tokens revoked at the revocation endpoint, by kind.
    pub revocations: IntCounterVec,
    /// Answers on the consent page for metadata-document clients.
    pub consents: IntCounterVec,
    /// Tokens for services and Agents by grant: client_credentials,
    /// token_exchange (acting for a user), id_jag.
    pub agent_tokens: IntCounterVec,
    /// Back-channel logout deliveries by result: ok, failed (refused, or no
    /// answer after the last retry), dropped (the queue, or the receiver's
    /// share of it, was full).
    pub backchannel_logouts: IntCounterVec,
}

pub static METRICS: LazyLock<Metrics> = LazyLock::new(|| {
    let r = prometheus::default_registry();
    let logins = IntCounterVec::new(Opts::new("portus_idp_logins_total", "Upstream logins by result"), &["result"]).expect("metric");
    let tokens = IntCounter::new("portus_idp_tokens_issued_total", "Token responses issued").expect("metric");
    let code_replays = IntCounter::new("portus_idp_code_replays_total", "Authorization codes presented more than once").expect("metric");
    let denials = IntCounterVec::new(Opts::new("portus_idp_denials_total", "Refused requests by error code"), &["error"]).expect("metric");
    let refreshes = IntCounterVec::new(Opts::new("portus_idp_refreshes_total", "Refresh-token grants by result"), &["result"]).expect("metric");
    let logouts = IntCounterVec::new(Opts::new("portus_idp_logouts_total", "Logouts by result"), &["result"]).expect("metric");
    let consents = IntCounterVec::new(Opts::new("portus_idp_consents_total", "Consent page answers"), &["decision"]).expect("metric");
    let agent_tokens = IntCounterVec::new(Opts::new("portus_idp_agent_tokens_total", "Tokens issued without a browser, by grant"), &["grant"]).expect("metric");
    let backchannel_logouts =
        IntCounterVec::new(Opts::new("portus_idp_backchannel_logout_total", "Back-channel logout token deliveries by result"), &["result"]).expect("metric");
    let revocations = IntCounterVec::new(Opts::new("portus_idp_revocations_total", "Tokens revoked at the revocation endpoint by kind"), &["kind"]).expect("metric");
    for c in [
        Box::new(logins.clone()) as Box<dyn prometheus::core::Collector>,
        Box::new(tokens.clone()),
        Box::new(code_replays.clone()),
        Box::new(denials.clone()),
        Box::new(refreshes.clone()),
        Box::new(logouts.clone()),
        Box::new(revocations.clone()),
        Box::new(consents.clone()),
        Box::new(agent_tokens.clone()),
        Box::new(backchannel_logouts.clone()),
    ] {
        let name = c.desc().iter().map(|d| d.fq_name.as_str()).collect::<Vec<_>>().join(",");
        if let Err(e) = r.register(c) {
            log::error!("metrics: registering {name} failed: {e}");
        }
    }
    Metrics { logins, tokens, code_replays, denials, refreshes, logouts, revocations, consents, agent_tokens, backchannel_logouts }
});
