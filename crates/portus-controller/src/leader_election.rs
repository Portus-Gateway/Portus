use std::time::Duration;

use k8s_openapi::api::coordination::v1::{Lease, LeaseSpec};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use kube::api::{Api, Patch, PatchParams, PostParams};
use tokio::time::Instant;

use crate::status::with_write_timeout;

const DEFAULT_LEASE_NAME: &str = "portus-gateway-controller";
const LEASE_DURATION_SECONDS: i32 = 15;
const RENEWAL_INTERVAL: Duration = Duration::from_secs(5); // leaseDuration / 3

/// Configuration for leader election.
pub struct LeaderElectionConfig {
    pub lease_name: String,
    pub namespace: String,
    pub identity: String,
}

impl LeaderElectionConfig {
    /// Build config from environment variables with sensible defaults.
    ///
    /// - `LEASE_NAME` overrides the lease resource name (default: `portus-gateway-controller`)
    /// - `LEASE_NAMESPACE` overrides the namespace (default: read from service account token)
    /// - `HOSTNAME` provides the holder identity (default: `unknown`)
    pub fn from_env() -> Result<Self, Box<dyn std::error::Error>> {
        let lease_name = std::env::var("LEASE_NAME").unwrap_or_else(|_| DEFAULT_LEASE_NAME.to_string());

        let namespace = std::env::var("LEASE_NAMESPACE").or_else(|_| {
            std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
                .map(|s| s.trim().to_string())
        }).unwrap_or_else(|_| "default".to_string());

        let identity = std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".to_string());

        Ok(Self {
            lease_name,
            namespace,
            identity,
        })
    }
}

fn now_micro_time() -> MicroTime {
    MicroTime(k8s_openapi::jiff::Timestamp::now())
}

const FIELD_MANAGER: &str = "portus-leader-election";

/// The whole spec of a Lease `identity` holds. Every apply carries every
/// field: server-side apply deletes a field this manager set before and now
/// omits, so a renew without `holderIdentity` freed the Lease for a standby.
fn held_spec(identity: &str, acquire_time: Option<MicroTime>, transitions: i32) -> LeaseSpec {
    LeaseSpec {
        holder_identity: Some(identity.to_string()),
        acquire_time,
        renew_time: Some(now_micro_time()),
        lease_duration_seconds: Some(LEASE_DURATION_SECONDS),
        lease_transitions: Some(transitions),
        ..Default::default()
    }
}

/// `resource_version` is the Lease as read: the write is refused (409) if
/// another replica wrote it since, so two replicas cannot both take it over.
fn apply_body(name: &str, resource_version: Option<String>, spec: LeaseSpec) -> Lease {
    Lease {
        metadata: ObjectMeta { name: Some(name.to_string()), resource_version, ..Default::default() },
        spec: Some(spec),
    }
}

async fn apply(leases: &Api<Lease>, read: &Lease, spec: LeaseSpec, what: &'static str) -> Result<Lease, kube::Error> {
    let name = read.metadata.name.as_deref().unwrap_or_default();
    let body = apply_body(name, read.metadata.resource_version.clone(), spec);
    with_write_timeout(what, leases.patch(name, &PatchParams::apply(FIELD_MANAGER).force(), &Patch::Apply(body))).await
}

/// A takeover or create refused with 409 lost to another replica's write.
fn won(write: Result<Lease, kube::Error>) -> Result<bool, Box<dyn std::error::Error>> {
    match write {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(ae)) if ae.code == 409 => Ok(false),
        Err(e) => Err(Box::new(e)),
    }
}

/// The Lease version a standby last saw, and when on its own clock.
struct Observed {
    version: String,
    since: Instant,
}

/// Whether a Lease held by another has expired. Judged on this replica's
/// monotonic clock from when it last saw the Lease change (as client-go does),
/// never by comparing the holder's `renewTime` with this node's wall clock:
/// clock skew between nodes would let a standby take a live Lease.
fn expired(observed: &mut Option<Observed>, holder: &str, version: &str, duration: Duration, now: Instant) -> bool {
    if holder.is_empty() {
        return true; // released
    }
    match observed {
        Some(seen) if seen.version == version => now.duration_since(seen.since) >= duration,
        _ => {
            *observed = Some(Observed { version: version.to_string(), since: now });
            false
        }
    }
}

/// One attempt to take the Lease: create it, or take it over once free.
async fn try_acquire(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
    observed: &mut Option<Observed>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let read = match with_write_timeout("lease get", leases.get(lease_name)).await {
        Ok(read) => read,
        Err(kube::Error::Api(ae)) if ae.code == 404 => {
            let lease = apply_body(lease_name, None, held_spec(identity, Some(now_micro_time()), 0));
            return won(with_write_timeout("lease create", leases.create(&PostParams::default(), &lease)).await);
        }
        Err(e) => return Err(Box::new(e)),
    };
    let spec = read.spec.clone().unwrap_or_default();
    let holder = spec.holder_identity.as_deref().unwrap_or_default();
    // A restarted container of the holding pod keeps its term.
    if holder != identity {
        let duration = Duration::from_secs(spec.lease_duration_seconds.unwrap_or(LEASE_DURATION_SECONDS).max(0) as u64);
        let version = read.metadata.resource_version.as_deref().unwrap_or_default();
        if !expired(observed, holder, version, duration, Instant::now()) {
            return Ok(false);
        }
    }
    let transitions = spec.lease_transitions.unwrap_or(0) + i32::from(holder != identity);
    won(apply(leases, &read, held_spec(identity, Some(now_micro_time()), transitions), "lease takeover").await)
}

/// One renewal: `Ok(false)` once another replica holds the Lease. A refused
/// write (409 included) is an error to retry: the next read says who holds it.
async fn try_renew(leases: &Api<Lease>, lease_name: &str, identity: &str) -> Result<bool, String> {
    let read = with_write_timeout("lease get", leases.get(lease_name)).await.map_err(|e| e.to_string())?;
    let spec = read.spec.clone().unwrap_or_default();
    if spec.holder_identity.as_deref() != Some(identity) {
        return Ok(false);
    }
    apply(leases, &read, held_spec(identity, spec.acquire_time, spec.lease_transitions.unwrap_or(0)), "lease renew")
        .await
        .map(|_| true)
        .map_err(|e| e.to_string())
}

/// Release the lease on graceful shutdown so a successor can take over at
/// once instead of waiting out the lease duration (client-go's
/// `ReleaseOnCancel`). Only clears the lease if we still hold it.
pub async fn release_lease(client: kube::Client, config: &LeaderElectionConfig) {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);
    let read = match with_write_timeout("lease get", leases.get(&config.lease_name)).await {
        Ok(read) => read,
        Err(e) => {
            log::warn!("leader election: could not read lease before release: {e}");
            return;
        }
    };
    let spec = read.spec.clone().unwrap_or_default();
    if spec.holder_identity.as_deref() != Some(config.identity.as_str()) {
        return;
    }
    let released = LeaseSpec {
        holder_identity: Some(String::new()),
        acquire_time: spec.acquire_time,
        renew_time: Some(now_micro_time()),
        lease_duration_seconds: Some(1),
        lease_transitions: spec.lease_transitions,
        ..Default::default()
    };
    match apply(&leases, &read, released, "lease release").await {
        Ok(_) => log::info!("leader election: released lease {}/{}", config.namespace, config.lease_name),
        Err(e) => log::warn!("leader election: failed to release lease: {e}"),
    }
}

/// Block until this instance holds the lease.
pub async fn acquire_lease(
    client: kube::Client,
    config: &LeaderElectionConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);
    let mut observed = None;
    loop {
        match try_acquire(&leases, &config.lease_name, &config.identity, &mut observed).await {
            Ok(true) => {
                log::info!(
                    "leader election: acquired lease {}/{} (identity={})",
                    config.namespace,
                    config.lease_name,
                    config.identity
                );
                return Ok(());
            }
            Ok(false) => log::debug!("leader election: another instance holds lease {}/{}, waiting", config.namespace, config.lease_name),
            Err(e) => log::warn!("leader election: lease acquisition error: {e}, retrying"),
        }
        tokio::time::sleep(RENEWAL_INTERVAL).await;
    }
}

/// Spawn a background task that renews the lease periodically.
///
/// Returns a `tokio::sync::watch::Receiver<bool>` that flips to `false` when
/// leadership is lost: another instance holds the Lease, or no renewal has
/// succeeded for [`RENEW_DEADLINE`]. Await it with [`lost`] and exit. Call it
/// as soon as the Lease is acquired: the deadline counts from then.
pub fn spawn_renewal_task(
    client: kube::Client,
    config: &LeaderElectionConfig,
) -> tokio::sync::watch::Receiver<bool> {
    let (leader_tx, leader_rx) = tokio::sync::watch::channel(true);
    let namespace = config.namespace.clone();
    let lease_name = config.lease_name.clone();
    let identity = config.identity.clone();

    tokio::spawn(async move {
        let leases: Api<Lease> = Api::namespaced(client, &namespace);
        let mut renewed_at = Instant::now();
        loop {
            tokio::time::sleep(RENEWAL_INTERVAL).await;
            // Stamped before the write: the Lease runs from when the renewal
            // was sent, not from when its answer arrived.
            let sent_at = Instant::now();
            let attempt = tokio::time::timeout_at(renewed_at + RENEW_DEADLINE, try_renew(&leases, &lease_name, &identity)).await.ok();
            match renewal_outcome(attempt, renewed_at.elapsed()) {
                Renewal::Renewed => {
                    renewed_at = sent_at;
                    log::debug!("leader election: renewed lease {}/{}", namespace, lease_name);
                }
                Renewal::Retry => log::warn!("leader election: renewal of {}/{} failed, retrying", namespace, lease_name),
                Renewal::Lost => {
                    log::error!("leader election: lost lease {}/{}, shutting down", namespace, lease_name);
                    let _ = leader_tx.send(false);
                    return;
                }
            }
        }
    });

    leader_rx
}

/// No renewal for this long means the Lease is lost. Shorter than the Lease
/// duration, so a replica stops serving before a standby can take the Lease
/// over and both would carry the leader label.
const RENEW_DEADLINE: Duration = Duration::from_secs(LEASE_DURATION_SECONDS as u64).saturating_sub(RENEWAL_INTERVAL);

#[derive(Debug, PartialEq)]
enum Renewal {
    Renewed,
    Retry,
    Lost,
}

/// What one renewal attempt means: `None` when it ran out of time,
/// `Some(Ok(held))` from the API.
fn renewal_outcome(attempt: Option<Result<bool, String>>, since_renewed: Duration) -> Renewal {
    match attempt {
        Some(Ok(true)) => Renewal::Renewed,
        Some(Ok(false)) | None => Renewal::Lost,
        Some(Err(e)) => {
            log::warn!("leader election: renewal error: {e}");
            if since_renewed >= RENEW_DEADLINE { Renewal::Lost } else { Renewal::Retry }
        }
    }
}

/// Resolves when the renewal task reports the Lease lost, or is gone.
pub async fn lost(mut leader: tokio::sync::watch::Receiver<bool>) {
    while *leader.borrow_and_update() {
        if leader.changed().await.is_err() {
            return;
        }
    }
}

/// Label on the leader's pod; the controller Service selects it, so data
/// planes reach only the leader.
pub const LEADER_LABEL: &str = "portus-gateway.dev/controller-leader";

fn leader_label_patch(leader: bool) -> serde_json::Value {
    let value = if leader { serde_json::Value::from("true") } else { serde_json::Value::Null };
    serde_json::json!({ "metadata": { "labels": { LEADER_LABEL: value } } })
}

/// Set (`leader`) or remove the [`LEADER_LABEL`] on this replica's own pod.
/// Tries 5 times, 2 s apart; the last error is returned.
pub async fn label_own_pod(client: kube::Client, namespace: &str, pod: &str, leader: bool) -> Result<(), kube::Error> {
    let pods: Api<k8s_openapi::api::core::v1::Pod> = Api::namespaced(client, namespace);
    let patch = Patch::Merge(leader_label_patch(leader));
    let mut attempt = 1;
    loop {
        match with_write_timeout("pod leader label", pods.patch(pod, &PatchParams::default(), &patch)).await {
            Ok(_) => return Ok(()),
            Err(e) if attempt == 5 => return Err(e),
            Err(e) => log::warn!("leader election: labelling pod {namespace}/{pod} failed (attempt {attempt}/5): {e}"),
        }
        attempt += 1;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api_error(code: u16) -> kube::Error {
        kube::Error::Api(serde_json::from_value(serde_json::json!({"status": "Failure", "message": "", "reason": "", "code": code})).unwrap())
    }

    #[test]
    fn a_held_lease_expires_only_after_it_stops_changing_for_its_duration_on_our_clock() {
        let start = Instant::now();
        let d = Duration::from_secs(15);
        let mut seen = None;
        assert!(expired(&mut seen, "", "1", d, start), "released");
        assert!(!expired(&mut seen, "other", "7", d, start), "first sight starts our clock, whatever its renewTime says");
        assert!(!expired(&mut seen, "other", "7", d, start + d - Duration::from_secs(1)));
        assert!(!expired(&mut seen, "other", "8", d, start + d), "renewed: the clock restarts");
        assert!(!expired(&mut seen, "other", "8", d, start + d + d - Duration::from_secs(1)));
        assert!(expired(&mut seen, "other", "8", d, start + d + d), "unchanged for a full duration");
    }

    #[test]
    fn a_held_spec_names_the_holder_and_keeps_its_history_and_writes_are_conditional() {
        let acquired = MicroTime("2026-12-19T10:00:00.123456Z".parse().unwrap());
        let lease = apply_body("l", Some("42".to_string()), held_spec("pod-a", Some(acquired.clone()), 3));
        assert_eq!(lease.metadata.name.as_deref(), Some("l"));
        assert_eq!(lease.metadata.resource_version.as_deref(), Some("42"), "the write must be conditional on the Lease as read");
        let spec = lease.spec.unwrap();
        assert_eq!(spec.holder_identity.as_deref(), Some("pod-a"), "an apply without the holder deletes it");
        assert_eq!(spec.acquire_time, Some(acquired));
        assert_eq!(spec.lease_transitions, Some(3));
        assert_eq!(spec.lease_duration_seconds, Some(LEASE_DURATION_SECONDS));
    }

    #[test]
    fn a_conflict_loses_a_takeover_but_only_retries_a_renewal() {
        assert!(won(Ok(Lease::default())).unwrap());
        assert!(!won(Err(api_error(409))).unwrap(), "another replica wrote the Lease first");
        assert!(won(Err(api_error(500))).is_err());
        let renew_conflict: Result<bool, String> = Err(api_error(409).to_string());
        assert_eq!(renewal_outcome(Some(renew_conflict), Duration::from_secs(5)), Renewal::Retry, "the next read says who holds it");
    }

    #[test]
    fn a_lease_held_elsewhere_or_unrenewed_past_the_deadline_is_lost() {
        assert!(RENEW_DEADLINE < Duration::from_secs(LEASE_DURATION_SECONDS as u64), "give up before a standby can take over");
        let secs = Duration::from_secs;
        for (attempt, since, want) in [
            (Some(Ok(true)), secs(30), Renewal::Renewed),
            (Some(Ok(false)), secs(0), Renewal::Lost),
            (None, secs(10), Renewal::Lost),
            (Some(Err("timeout".to_string())), secs(5), Renewal::Retry),
            (Some(Err("timeout".to_string())), RENEW_DEADLINE, Renewal::Lost),
        ] {
            assert_eq!(renewal_outcome(attempt.clone(), since), want, "{attempt:?} after {since:?}");
        }
    }

    #[tokio::test]
    async fn lost_resolves_when_leadership_flips_or_the_renewal_task_is_gone() {
        let wait = Duration::from_millis(50);
        let (tx, rx) = tokio::sync::watch::channel(true);
        let pending = tokio::spawn(lost(rx));
        assert!(tokio::time::timeout(wait, async { while !pending.is_finished() { tokio::task::yield_now().await } }).await.is_err(), "still leader");
        tx.send(false).unwrap();
        tokio::time::timeout(wait, pending).await.expect("lost").unwrap();

        let (tx, rx) = tokio::sync::watch::channel(true);
        drop(tx);
        tokio::time::timeout(wait, lost(rx)).await.expect("a dead renewal task counts as lost");
    }

    #[test]
    fn the_leader_label_is_set_to_true_and_removed_with_null() {
        assert_eq!(leader_label_patch(true)["metadata"]["labels"][LEADER_LABEL], "true");
        assert!(leader_label_patch(false)["metadata"]["labels"][LEADER_LABEL].is_null());
        assert!(leader_label_patch(false)["metadata"]["labels"].as_object().unwrap().contains_key(LEADER_LABEL), "merge patch needs the key to delete it");
    }
}
