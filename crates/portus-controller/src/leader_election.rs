use k8s_openapi::api::coordination::v1::Lease;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta};
use kube::api::{Api, Patch, PatchParams, PostParams};

use crate::status::with_write_timeout;

const DEFAULT_LEASE_NAME: &str = "portus-gateway-controller";
const LEASE_DURATION_SECONDS: i32 = 15;
const RENEWAL_INTERVAL_SECS: u64 = 5; // leaseDuration / 3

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

/// The whole spec of a Lease `identity` holds. Every apply carries every
/// field: server-side apply deletes a field this manager set before and now
/// omits, so a renew without `holderIdentity` freed the Lease for a standby.
fn held_lease_spec(identity: &str, acquire_time: Option<MicroTime>, transitions: i32) -> serde_json::Value {
    serde_json::json!({
        "spec": {
            "holderIdentity": identity,
            "acquireTime": acquire_time,
            "renewTime": now_micro_time(),
            "leaseDurationSeconds": LEASE_DURATION_SECONDS,
            "leaseTransitions": transitions,
        }
    })
}

/// Attempt to acquire or renew the lease.
///
/// Returns:
/// - `Ok(true)` if we are the leader (acquired or renewed)
/// - `Ok(false)` if another instance holds a valid (non-expired) lease
/// - `Err(...)` on API errors
async fn try_acquire_or_renew(
    leases: &Api<Lease>,
    lease_name: &str,
    identity: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    match with_write_timeout("lease get", leases.get(lease_name)).await {
        Ok(existing) => {
            let spec = existing.spec.as_ref();
            let holder = spec.and_then(|s| s.holder_identity.as_deref()).unwrap_or("");

            if holder == identity {
                // We already hold it -- renew.
                let patch = held_lease_spec(
                    identity,
                    spec.and_then(|s| s.acquire_time.clone()),
                    spec.and_then(|s| s.lease_transitions).unwrap_or(0),
                );
                let renewed = with_write_timeout(
                    "lease renew",
                    leases.patch(
                        lease_name,
                        &PatchParams::apply("portus-leader-election").force(),
                        &Patch::Apply(lease_from_json(&patch, lease_name, existing.metadata.resource_version.clone())),
                    ),
                )
                .await;
                return won(renewed);
            }

            // Someone else holds it (or it was released). Check whether it is free.
            let renew_time = spec.and_then(|s| s.renew_time.as_ref()).map(|t| t.0);
            let duration = spec.and_then(|s| s.lease_duration_seconds).unwrap_or(LEASE_DURATION_SECONDS);
            let now = k8s_openapi::jiff::Timestamp::now();
            if !lease_is_free(holder, renew_time, duration, now) {
                return Ok(false);
            }

            // Lease released, expired, or never renewed -- take it over.
            let transitions = spec.and_then(|s| s.lease_transitions).unwrap_or(0);
            let patch = held_lease_spec(identity, Some(now_micro_time()), transitions + 1);
            let taken = with_write_timeout(
                "lease takeover",
                leases.patch(
                    lease_name,
                    &PatchParams::apply("portus-leader-election").force(),
                    &Patch::Apply(lease_from_json(&patch, lease_name, existing.metadata.resource_version.clone())),
                ),
            )
            .await;
            won(taken)
        }
        Err(kube::Error::Api(ae)) if ae.code == 404 => {
            // Lease does not exist yet -- create it.
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(lease_name.to_string()),
                    ..Default::default()
                },
                spec: Some(k8s_openapi::api::coordination::v1::LeaseSpec {
                    holder_identity: Some(identity.to_string()),
                    acquire_time: Some(now_micro_time()),
                    renew_time: Some(now_micro_time()),
                    lease_duration_seconds: Some(LEASE_DURATION_SECONDS),
                    lease_transitions: Some(0),
                    ..Default::default()
                }),
            };
            won(with_write_timeout("lease create", leases.create(&PostParams::default(), &lease)).await)
        }
        Err(e) => Err(Box::new(e)),
    }
}

/// Whether a lease held by someone else can be taken over: released (empty
/// holder), never renewed, or renewed longer ago than its duration.
fn lease_is_free(
    holder: &str,
    renew_time: Option<k8s_openapi::jiff::Timestamp>,
    duration_secs: i32,
    now: k8s_openapi::jiff::Timestamp,
) -> bool {
    if holder.is_empty() {
        return true;
    }
    match renew_time {
        None => true,
        Some(renewed_at) => {
            let expires_at =
                renewed_at + std::time::Duration::from_secs(duration_secs.max(0) as u64);
            now >= expires_at
        }
    }
}

/// Release the lease on graceful shutdown so the successor can acquire it
/// immediately instead of waiting up to `LEASE_DURATION_SECONDS` for expiry.
/// Mirrors client-go: clear the holder and shorten the duration to 1s. Only
/// touches the lease if we still hold it.
pub async fn release_lease(client: kube::Client, config: &LeaderElectionConfig) {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);
    let existing = match with_write_timeout("lease get", leases.get(&config.lease_name)).await {
        Ok(existing) => existing,
        Err(e) => {
            log::warn!("leader election: could not read lease before release: {e}");
            return;
        }
    };
    let spec = existing.spec.as_ref();
    let held_by_us = spec
        .and_then(|s| s.holder_identity.as_deref())
        .is_some_and(|h| h == config.identity);
    if !held_by_us {
        return;
    }
    // Server-side apply with our field manager owns the whole spec, so carry
    // the bookkeeping fields forward or the apply would drop them.
    let patch = serde_json::json!({
        "spec": {
            "holderIdentity": "",
            "acquireTime": spec.and_then(|s| s.acquire_time.clone()),
            "leaseTransitions": spec.and_then(|s| s.lease_transitions).unwrap_or(0),
            "renewTime": now_micro_time(),
            "leaseDurationSeconds": 1,
        }
    });
    match with_write_timeout(
        "lease release",
        leases.patch(
            &config.lease_name,
            &PatchParams::apply("portus-leader-election").force(),
            &Patch::Apply(lease_from_json(&patch, &config.lease_name, existing.metadata.resource_version.clone())),
        ),
    )
    .await
    {
        Ok(_) => log::info!(
            "leader election: released lease {}/{}",
            config.namespace,
            config.lease_name
        ),
        Err(e) => log::warn!("leader election: failed to release lease: {e}"),
    }
}

/// Build a partial Lease object for server-side apply patches.
/// A write refused with 409 lost to another replica's write of the Lease.
fn won(write: Result<Lease, kube::Error>) -> Result<bool, Box<dyn std::error::Error>> {
    match write {
        Ok(_) => Ok(true),
        Err(kube::Error::Api(ae)) if ae.code == 409 => Ok(false),
        Err(e) => Err(Box::new(e)),
    }
}

/// `resource_version` is the Lease as read: the write is refused (409) if
/// another replica wrote it since, so two replicas cannot both take it over.
fn lease_from_json(value: &serde_json::Value, name: &str, resource_version: Option<String>) -> Lease {
    let mut lease: Lease = serde_json::from_value(value.clone()).unwrap_or_default();
    lease.metadata.name = Some(name.to_string());
    lease.metadata.resource_version = resource_version;
    // Server-side apply requires apiVersion and kind; kube-rs fills them from
    // the Resource trait, but we still need the metadata.
    lease
}

/// Block until this instance becomes the leader by acquiring the Lease.
pub async fn acquire_lease(
    client: kube::Client,
    config: &LeaderElectionConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let leases: Api<Lease> = Api::namespaced(client, &config.namespace);

    loop {
        match try_acquire_or_renew(&leases, &config.lease_name, &config.identity).await {
            Ok(true) => {
                log::info!(
                    "leader election: acquired lease {}/{} (identity={})",
                    config.namespace,
                    config.lease_name,
                    config.identity
                );
                return Ok(());
            }
            Ok(false) => {
                log::info!(
                    "leader election: another instance holds lease {}/{}, waiting...",
                    config.namespace,
                    config.lease_name
                );
                tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_INTERVAL_SECS)).await;
            }
            Err(e) => {
                log::warn!("leader election: lease acquisition error: {}, retrying...", e);
                tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_INTERVAL_SECS)).await;
            }
        }
    }
}

/// Spawn a background task that renews the lease periodically.
///
/// Returns a `tokio::sync::watch::Receiver<bool>` that flips to `false` when
/// leadership is lost: another instance holds the Lease, or no renewal has
/// succeeded for [`RENEW_DEADLINE`]. Await it with [`lost`] and exit.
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
        let mut renewed_at = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(RENEWAL_INTERVAL_SECS)).await;
            let attempt = tokio::time::timeout_at(renewed_at + RENEW_DEADLINE, try_acquire_or_renew(&leases, &lease_name, &identity))
                .await
                .ok()
                .map(|r| r.map_err(|e| e.to_string()));
            match renewal_outcome(attempt, renewed_at.elapsed()) {
                Renewal::Renewed => {
                    renewed_at = tokio::time::Instant::now();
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
const RENEW_DEADLINE: std::time::Duration = std::time::Duration::from_secs((LEASE_DURATION_SECONDS as u64) - RENEWAL_INTERVAL_SECS);

#[derive(Debug, PartialEq)]
enum Renewal {
    Renewed,
    Retry,
    Lost,
}

/// What one renewal attempt means: `None` when it ran out of time,
/// `Some(Ok(held))` from the API.
fn renewal_outcome(attempt: Option<Result<bool, String>>, since_renewed: std::time::Duration) -> Renewal {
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

    #[test]
    fn test_config_defaults() {
        // Don't mutate env in tests (unsafe in edition 2024 and racy).
        // Instead, test the direct construction path.
        let config = LeaderElectionConfig {
            lease_name: DEFAULT_LEASE_NAME.to_string(),
            namespace: "default".to_string(),
            identity: "unknown".to_string(),
        };
        assert_eq!(config.lease_name, "portus-gateway-controller");
        assert_eq!(config.namespace, "default");
        assert_eq!(config.identity, "unknown");
    }

    #[test]
    fn test_config_custom_values() {
        let config = LeaderElectionConfig {
            lease_name: "my-lease".to_string(),
            namespace: "kube-system".to_string(),
            identity: "controller-pod-abc123".to_string(),
        };
        assert_eq!(config.lease_name, "my-lease");
        assert_eq!(config.namespace, "kube-system");
        assert_eq!(config.identity, "controller-pod-abc123");
    }

    #[test]
    fn test_now_micro_time_is_recent() {
        let mt = now_micro_time();
        let now = k8s_openapi::jiff::Timestamp::now();
        // Should be within 1 second. jiff Span needs get_seconds() for the total.
        let diff = now.since(mt.0).expect("timestamp subtraction");
        assert!(
            diff.get_seconds() < 1,
            "MicroTime should be very recent, got {} seconds",
            diff.get_seconds()
        );
    }

    #[test]
    fn test_lease_from_json_sets_name() {
        let value = serde_json::json!({
            "spec": {
                "holderIdentity": "test-pod",
                "leaseDurationSeconds": 15,
            }
        });
        let lease = lease_from_json(&value, "test-lease", Some("42".to_string()));
        assert_eq!(lease.metadata.name.as_deref(), Some("test-lease"));
        assert_eq!(lease.metadata.resource_version.as_deref(), Some("42"), "the write must be conditional on the Lease as read");
        assert_eq!(
            lease.spec.as_ref().unwrap().holder_identity.as_deref(),
            Some("test-pod")
        );
        assert_eq!(
            lease.spec.as_ref().unwrap().lease_duration_seconds,
            Some(15)
        );
    }

    #[test]
    fn test_lease_is_free_when_released_or_expired() {
        let now = k8s_openapi::jiff::Timestamp::now();
        let fresh = Some(now - std::time::Duration::from_secs(2));
        let stale = Some(now - std::time::Duration::from_secs(LEASE_DURATION_SECONDS as u64 + 1));
        // Released by the previous holder (client-go style): free at once.
        assert!(lease_is_free("", fresh, LEASE_DURATION_SECONDS, now));
        // Held and recently renewed: not free.
        assert!(!lease_is_free("other-pod", fresh, LEASE_DURATION_SECONDS, now));
        // Held but renewal older than the duration: free.
        assert!(lease_is_free("other-pod", stale, LEASE_DURATION_SECONDS, now));
        // Never renewed: free.
        assert!(lease_is_free("other-pod", None, LEASE_DURATION_SECONDS, now));
        // A released lease with duration shortened to 1s expires immediately too.
        assert!(lease_is_free("other-pod", Some(now - std::time::Duration::from_secs(1)), 1, now));
    }

    #[test]
    fn test_lease_constants() {
        assert_eq!(LEASE_DURATION_SECONDS, 15);
        assert_eq!(RENEWAL_INTERVAL_SECS, 5);
        assert!(RENEW_DEADLINE < std::time::Duration::from_secs(LEASE_DURATION_SECONDS as u64), "give up before a standby can take over");
        assert_eq!(DEFAULT_LEASE_NAME, "portus-gateway-controller");
    }

    #[test]
    fn a_lease_held_elsewhere_or_unrenewed_past_the_deadline_is_lost() {
        let secs = std::time::Duration::from_secs;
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
        let wait = std::time::Duration::from_millis(50);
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
    fn a_renewal_keeps_the_holder_and_its_history() {
        let acquired = MicroTime("2026-12-19T10:00:00.123456Z".parse().unwrap());
        let spec = lease_from_json(&held_lease_spec("pod-a", Some(acquired.clone()), 3), "l", None).spec.unwrap();
        assert_eq!(spec.holder_identity.as_deref(), Some("pod-a"), "an apply without the holder deletes it");
        assert_eq!(spec.acquire_time, Some(acquired));
        assert_eq!(spec.lease_transitions, Some(3));
        assert_eq!(spec.lease_duration_seconds, Some(LEASE_DURATION_SECONDS));
    }

    #[test]
    fn a_conflicting_lease_write_lost_and_other_errors_are_errors() {
        let api = |code: u16| Err(kube::Error::Api(serde_json::from_value(serde_json::json!({"status": "Failure", "message": "", "reason": "", "code": code})).unwrap()));
        assert!(won(Ok(Lease::default())).unwrap());
        assert!(!won(api(409)).unwrap(), "another replica wrote the Lease first");
        assert!(won(api(500)).is_err());
    }

    #[test]
    fn the_leader_label_is_set_to_true_and_removed_with_null() {
        assert_eq!(leader_label_patch(true)["metadata"]["labels"][LEADER_LABEL], "true");
        assert!(leader_label_patch(false)["metadata"]["labels"][LEADER_LABEL].is_null());
        assert!(leader_label_patch(false)["metadata"]["labels"].as_object().unwrap().contains_key(LEADER_LABEL), "merge patch needs the key to delete it");
    }
}
