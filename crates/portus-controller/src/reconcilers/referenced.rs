//! Secrets and ConfigMaps: the controller holds the data only of those a
//! Gateway, route, policy or Portus object references.
//!
//! A cluster has thousands of them that Portus never reads. Their watches
//! carry names only (metadata, with annotations dropped: `kubectl apply`
//! copies the whole object, data included, into
//! `last-applied-configuration`). A watch event fetches the object's data only
//! when something references it, it is already cached, or a reconcile asked
//! for it; any other change costs no fetch, no store write and no compile.
//!
//! No window without the data: a reconcile that reads a Secret or ConfigMap
//! from the store calls [`ensure`] first, before it reads the store or writes
//! its own state. `ensure` marks the object wanted *before* it fetches, so a
//! change that lands while its GET is in flight, or an object created after
//! its GET found nothing, passes the watch filter and is fetched. Its copy
//! fills only an empty slot, and only if the watch wrote nothing for the
//! object since the GET started: a newer copy is never overwritten and a
//! deletion never undone. The referencing state is stored after `ensure`
//! returns, so the compile that first sees the reference also sees the data,
//! or finds it missing and fails closed.
//!
//! A fetch that fails keeps the cached copy (the last one the API server
//! served) and is retried with backoff until it succeeds or nothing needs the
//! object any more.

use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use futures::StreamExt;
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use kube::core::PartialObjectMeta;
use kube::runtime::reflector::{self, Store};
use kube::runtime::{WatchStreamExt, watcher};
use kube::{Api, Resource};
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;

use crate::store::{ConfigStore, NamespacedName, SecretState, Wanted};

/// A kind whose data is cached for the objects Portus references.
pub trait Cached:
    Resource<DynamicType = (), Scope = NamespaceResourceScope> + Clone + Debug + Default + DeserializeOwned + Send + Sync + 'static
{
    const KIND: &'static str;
    /// The store map holding the cached data.
    fn cache(store: &ConfigStore) -> &DashMap<NamespacedName, SecretState>;
    /// The data the store keeps for this object.
    fn data(&self) -> SecretState;
}

/// Every object of a kind that Portus references. Evaluated once per batch of
/// watch events, once per prune and once per metrics scrape.
pub type References = Arc<dyn Fn(&ConfigStore) -> HashSet<NamespacedName> + Send + Sync>;

/// How long a reconcile's [`ensure`] keeps an object wanted with nothing in the
/// store referencing it. Covers the reconcile that is about to store the
/// reference; the prune forgets older entries.
pub const WANTED_GRACE: Duration = Duration::from_secs(120);

/// Backoff between fetches of an object whose fetch failed: doubles from the
/// first delay up to the cap.
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_CAP: Duration = Duration::from_secs(30);

/// Dependent controllers' queue of changed objects. A full queue never stalls
/// the watch: the overflow waits in that dependent's backlog.
const DEPENDENT_QUEUE: usize = 256;

/// Watch events handled per batch (one evaluation of the references).
const EVENT_BATCH: usize = 256;

/// How often a dependent's backlog is offered again while it is not empty.
const BACKLOG_POLL: Duration = Duration::from_millis(100);

fn key(namespace: &str, name: &str) -> NamespacedName {
    NamespacedName { namespace: namespace.to_string(), name: name.to_string() }
}

/// Make sure the store holds `namespace/name`'s data if the object exists.
/// Call it before reading the object from the store or storing the state that
/// references it (see the module docs). A missing object is not an error: the
/// reader finds nothing and fails closed, and the watch fetches the object
/// when it appears.
pub async fn ensure<K: Cached>(client: &kube::Client, store: &ConfigStore, namespace: &str, name: &str) -> Result<(), kube::Error> {
    // An empty name would GET the collection; such a reference never resolves.
    if name.is_empty() {
        return Ok(());
    }
    let api: Api<K> = Api::namespaced(client.clone(), namespace);
    ensure_with(store, namespace, name, api.get_opt(name)).await
}

async fn ensure_with<K: Cached>(
    store: &ConfigStore,
    namespace: &str,
    name: &str,
    fetch: impl Future<Output = Result<Option<K>, kube::Error>>,
) -> Result<(), kube::Error> {
    let key = key(namespace, name);
    let asked = Instant::now();
    store
        .wanted_data
        .entry((K::KIND, key.clone()))
        .and_modify(|w| w.asked = asked)
        .or_insert(Wanted { asked, watch_wrote: None });
    if K::cache(store).contains_key(&key) {
        return Ok(());
    }
    let Some(obj) = fetch.await? else { return Ok(()) };
    // Decided under the slot's lock: the watch records its write before taking
    // that lock (`watch_writes`), so either this sees the record or the
    // watch's own write lands after this one and replaces it.
    if let dashmap::Entry::Vacant(slot) = K::cache(store).entry(key.clone()) {
        let raced = store.wanted_data.get(&(K::KIND, key)).and_then(|w| w.watch_wrote).is_some_and(|at| at >= asked);
        if !raced {
            slot.insert(obj.data());
            store.notify_change();
        }
    }
    Ok(())
}

/// Record that the watch is about to write `key`'s data, for any [`ensure`]
/// whose GET is in flight.
fn watch_writes<K: Cached>(store: &ConfigStore, key: &NamespacedName) {
    if let Some(mut wanted) = store.wanted_data.get_mut(&(K::KIND, key.clone())) {
        wanted.watch_wrote = Some(Instant::now());
    }
}

/// The object handed to dependents for `key`: its name only, marked deleted
/// when it is gone. Dependents map objects by name.
fn stub<K: Cached>(key: &NamespacedName, deleted: bool) -> K {
    let mut obj = K::default();
    *obj.meta_mut() = ObjectMeta {
        name: Some(key.name.clone()),
        namespace: Some(key.namespace.clone()),
        deletion_timestamp: deleted.then(|| Time(k8s_openapi::jiff::Timestamp::now())),
        ..Default::default()
    };
    obj
}

/// Whether the store must follow `key`'s data.
fn needed<K: Cached>(store: &ConfigStore, refs: &HashSet<NamespacedName>, key: &NamespacedName) -> bool {
    K::cache(store).contains_key(key) || refs.contains(key) || store.wanted_data.contains_key(&(K::KIND, key.clone()))
}

/// An object whose last fetch failed, and when to try again.
struct Retry {
    attempt: u32,
    due: tokio::time::Instant,
}

/// Objects to fetch again: at most one entry per object the store follows.
type Retries = HashMap<NamespacedName, Retry>;

fn backoff(attempt: u32) -> Duration {
    RETRY_FIRST.saturating_mul(1 << attempt.saturating_sub(1).min(5)).min(RETRY_CAP)
}

/// Fetch `key` and write what the API server answered. A failure keeps the
/// cached copy and schedules a retry. Returns the object to hand to the
/// dependents, if the store changed.
async fn refresh<K, F, Fut>(store: &ConfigStore, retries: &mut Retries, key: NamespacedName, fetch: &F) -> Option<K>
where
    K: Cached,
    F: Fn(String, String) -> Fut,
    Fut: Future<Output = Result<Option<K>, kube::Error>>,
{
    match fetch(key.namespace.clone(), key.name.clone()).await {
        Ok(Some(obj)) => {
            retries.remove(&key);
            watch_writes::<K>(store, &key);
            store.insert_and_notify(K::cache(store), key, obj.data()).then_some(obj)
        }
        Ok(None) => {
            retries.remove(&key);
            watch_writes::<K>(store, &key);
            store.remove_and_notify(K::cache(store), &key);
            Some(stub(&key, true))
        }
        Err(e) => {
            let retry = retries.entry(key.clone()).or_insert(Retry { attempt: 0, due: tokio::time::Instant::now() });
            retry.attempt += 1;
            let delay = backoff(retry.attempt);
            retry.due = tokio::time::Instant::now() + delay;
            log::warn!("{} {key}: fetching its data failed (attempt {}): {e}; keeping the cached copy, retrying in {delay:?}", K::KIND, retry.attempt);
            None
        }
    }
}

/// Apply one watch event to the store. Returns the object to hand to the
/// dependent controllers, if any.
async fn on_event<K, F, Fut>(
    store: &ConfigStore,
    refs: &HashSet<NamespacedName>,
    retries: &mut Retries,
    event: watcher::Event<PartialObjectMeta<K>>,
    fetch: &F,
) -> Option<K>
where
    K: Cached,
    F: Fn(String, String) -> Fut,
    Fut: Future<Output = Result<Option<K>, kube::Error>>,
{
    let (meta, applied) = match event {
        watcher::Event::Apply(m) | watcher::Event::InitApply(m) => (m.metadata, true),
        watcher::Event::Delete(m) => (m.metadata, false),
        watcher::Event::Init | watcher::Event::InitDone => return None,
    };
    let (Some(namespace), Some(name)) = (meta.namespace, meta.name) else { return None };
    let key = key(&namespace, &name);
    if !applied {
        retries.remove(&key);
        watch_writes::<K>(store, &key);
        let removed = store.remove_and_notify(K::cache(store), &key).is_some();
        return (removed || refs.contains(&key)).then(|| stub(&key, true));
    }
    if !needed::<K>(store, refs, &key) {
        return None;
    }
    refresh(store, retries, key, fetch).await
}

/// Apply a batch of watch events, evaluating the references once.
async fn on_batch<K, F, Fut>(
    store: &ConfigStore,
    refs: &References,
    retries: &mut Retries,
    batch: Vec<Result<watcher::Event<PartialObjectMeta<K>>, watcher::Error>>,
    fetch: &F,
) -> Vec<K>
where
    K: Cached,
    F: Fn(String, String) -> Fut,
    Fut: Future<Output = Result<Option<K>, kube::Error>>,
{
    let refs = refs(store);
    let mut changed = Vec::new();
    for event in batch {
        match event {
            Ok(event) => changed.extend(on_event(store, &refs, retries, event, fetch).await),
            Err(e) => log::warn!("{} watch error: {e}", K::KIND),
        }
    }
    changed
}

/// Fetch again every object whose retry is due; drop the retries of objects
/// nothing needs any more.
async fn retry_due<K, F, Fut>(store: &ConfigStore, refs: &HashSet<NamespacedName>, retries: &mut Retries, fetch: &F) -> Vec<K>
where
    K: Cached,
    F: Fn(String, String) -> Fut,
    Fut: Future<Output = Result<Option<K>, kube::Error>>,
{
    let now = tokio::time::Instant::now();
    let due: Vec<NamespacedName> = retries.iter().filter(|(_, r)| r.due <= now).map(|(k, _)| k.clone()).collect();
    let mut changed = Vec::new();
    for key in due {
        if !needed::<K>(store, refs, &key) {
            retries.remove(&key);
            continue;
        }
        changed.extend(refresh(store, retries, key, fetch).await);
    }
    changed
}

/// A dependent controller's queue. Objects that do not fit wait, by name, in
/// its backlog (one entry per object, so bounded by the objects the store
/// follows) and are offered again as the queue drains.
struct Dependent<K> {
    tx: mpsc::Sender<K>,
    backlog: HashSet<NamespacedName>,
}

impl<K: Cached> Dependent<K> {
    fn offer(&mut self, obj: K) {
        let (Some(namespace), Some(name)) = (obj.meta().namespace.as_deref(), obj.meta().name.as_deref()) else { return };
        let key = key(namespace, name);
        if !self.backlog.is_empty() {
            self.backlog.insert(key);
            return;
        }
        match self.tx.try_send(obj) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                log::warn!("{} watch: a dependent controller's queue is full; {key} waits in its backlog", K::KIND);
                self.backlog.insert(key);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                log::error!("{} watch: a dependent controller stopped; its reconciles no longer follow {} changes", K::KIND, K::KIND);
            }
        }
    }

    /// Send what the backlog holds while the queue has room. A backlog entry
    /// may have been deleted meanwhile: the stub carries only its name, which
    /// is all the dependent maps on.
    fn drain(&mut self, store: &ConfigStore) {
        while let Some(key) = self.backlog.iter().next().cloned() {
            let gone = !K::cache(store).contains_key(&key);
            match self.tx.try_send(stub(&key, gone)) {
                Ok(()) => {
                    self.backlog.remove(&key);
                }
                Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.backlog.clear();
                    return;
                }
            }
        }
    }
}

/// The metadata-only watch of a kind and the cache it keeps.
pub struct Watched<K: Cached> {
    /// Every object's name (no data), for the prune and the metrics.
    pub names: Store<PartialObjectMeta<K>>,
    refs: References,
}

impl<K: Cached> Watched<K> {
    /// Forget the data of objects nothing references or wants any more.
    /// Returns how many cached entries were dropped.
    pub fn prune_unreferenced(&self, store: &ConfigStore) -> usize {
        let refs = (self.refs)(store);
        store.wanted_data.retain(|(kind, k), w| *kind != K::KIND || w.asked.elapsed() < WANTED_GRACE || refs.contains(k));
        self.stale(store, &refs).iter().filter(|k| drop_if_stale::<K>(store, &refs, k)).count()
    }

    fn stale(&self, store: &ConfigStore, refs: &HashSet<NamespacedName>) -> Vec<NamespacedName> {
        K::cache(store).iter().map(|e| e.key().clone()).filter(|k| !needed_beyond_cache::<K>(store, refs, k)).collect()
    }

    /// Prometheus gauges: objects whose data is cached, and existing objects
    /// that something references.
    pub fn render_metrics(&self, store: &ConfigStore) -> String {
        let refs = (self.refs)(store);
        let referenced = self
            .names
            .state()
            .iter()
            .filter(|m| refs.contains(&key(m.metadata.namespace.as_deref().unwrap_or_default(), m.metadata.name.as_deref().unwrap_or_default())))
            .count();
        let kind = K::KIND.to_lowercase();
        format!(
            "# TYPE portus_controller_{kind}s_cached gauge\nportus_controller_{kind}s_cached {}\n# TYPE portus_controller_{kind}s_referenced gauge\nportus_controller_{kind}s_referenced {referenced}\n",
            K::cache(store).len()
        )
    }
}

fn needed_beyond_cache<K: Cached>(store: &ConfigStore, refs: &HashSet<NamespacedName>, key: &NamespacedName) -> bool {
    refs.contains(key) || store.wanted_data.contains_key(&(K::KIND, key.clone()))
}

/// Drop `key`'s data if, at the moment of removal, nothing references or
/// wants it. An [`ensure`] marks its key wanted before it checks the cache, so
/// it either keeps the entry here or finds it gone and fetches it.
fn drop_if_stale<K: Cached>(store: &ConfigStore, refs: &HashSet<NamespacedName>, key: &NamespacedName) -> bool {
    let dropped = K::cache(store).remove_if(key, |k, _| !needed_beyond_cache::<K>(store, refs, k)).is_some();
    if dropped {
        log::info!("dropped the data of {} {key}: nothing references it", K::KIND);
    }
    dropped
}

/// Watch `K`'s names cluster-wide and keep the referenced objects' data in the
/// store. Each of the `N` dependent streams yields every object whose cached
/// data changed (or that was deleted), after the store was written: a
/// dependent controller (a Gateway reading a CA bundle) reconciles on the new
/// data, never the previous.
pub fn watch<K: Cached, const N: usize>(client: &kube::Client, store: Arc<ConfigStore>, refs: References) -> (Watched<K>, [impl futures::Stream<Item = Result<K, watcher::Error>> + Send + 'static; N]) {
    let (names, writer) = reflector::store::<PartialObjectMeta<K>>();
    let events = reflector::reflector(
        writer,
        watcher(Api::<PartialObjectMeta<K>>::all(client.clone()), watcher::Config::default())
            .default_backoff()
            .modify(|m: &mut PartialObjectMeta<K>| {
                m.metadata = ObjectMeta {
                    name: m.metadata.name.take(),
                    namespace: m.metadata.namespace.take(),
                    resource_version: m.metadata.resource_version.take(),
                    uid: m.metadata.uid.take(),
                    ..Default::default()
                };
            }),
    );
    let mut dependents = Vec::with_capacity(N);
    let streams = std::array::from_fn(|_| {
        let (tx, rx) = mpsc::channel::<K>(DEPENDENT_QUEUE);
        dependents.push(Dependent { tx, backlog: HashSet::new() });
        tokio_stream::wrappers::ReceiverStream::new(rx).map(Ok)
    });
    let task_refs = Arc::clone(&refs);
    let client = client.clone();
    tokio::spawn(async move {
        let fetch = |namespace: String, name: String| {
            let api: Api<K> = Api::namespaced(client.clone(), &namespace);
            async move { api.get_opt(&name).await }
        };
        let mut events = std::pin::pin!(events.ready_chunks(EVENT_BATCH));
        let mut retries = Retries::new();
        loop {
            let next_retry = retries.values().map(|r| r.due).min();
            let backlog = dependents.iter().any(|d| !d.backlog.is_empty());
            let changed = tokio::select! {
                batch = events.next() => {
                    let Some(batch) = batch else { break };
                    on_batch(&store, &task_refs, &mut retries, batch, &fetch).await
                }
                () = sleep_until(next_retry), if next_retry.is_some() => retry_due(&store, &task_refs(&store), &mut retries, &fetch).await,
                () = tokio::time::sleep(BACKLOG_POLL), if backlog => Vec::new(),
            };
            for dependent in &mut dependents {
                dependent.drain(&store);
                for obj in &changed {
                    dependent.offer(obj.clone());
                }
            }
        }
        log::error!("BUG: {} watch ended; referenced data is no longer refreshed", K::KIND);
    });
    (Watched { names, refs }, streams)
}

/// Sleep until `at`; never, for `None` (the select guard keeps that branch off).
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The Secrets and ConfigMaps a Gateway's spec names: listener
/// `certificateRefs`, `spec.tls.backend.clientCertificateRef`, and the
/// frontend validation CA bundles.
pub fn gateway_refs(gw: &crate::gateway_types::Gateway) -> (Vec<NamespacedName>, Vec<NamespacedName>) {
    let ns = gw.metadata.namespace.as_deref().unwrap_or_default();
    let mut secrets = listener_secret_refs(ns, &gw.spec.listeners);
    let tls = gw.spec.tls.as_ref();
    secrets.extend(
        tls.and_then(|t| t.backend.as_ref())
            .and_then(|b| b.client_certificate_ref.as_ref())
            .filter(|r| is_core_secret(r))
            .map(|r| key(r.namespace.as_deref().unwrap_or(ns), &r.name)),
    );
    let config_maps = tls
        .and_then(|t| t.frontend.as_ref())
        .map(|f| {
            std::iter::once(&f.default)
                .chain(f.per_port.iter().map(|p| &p.tls))
                .filter_map(|c| c.validation.as_ref())
                .flat_map(|v| v.ca_certificate_refs.iter())
                .filter(|r| r.group.is_empty() && (r.kind.is_empty() || r.kind == "ConfigMap"))
                .map(|r| key(r.namespace.as_deref().unwrap_or(ns), &r.name))
                .collect()
        })
        .unwrap_or_default();
    (secrets, config_maps)
}

/// The Secrets and ConfigMaps named by the specs of the Gateways whose class
/// this controller owns (another controller's Gateways are never compiled).
/// Covers a Gateway whose reconcile has not stored it yet.
pub fn owned_gateway_refs(store: &ConfigStore, gateways: &[Arc<crate::gateway_types::Gateway>]) -> (HashSet<NamespacedName>, HashSet<NamespacedName>) {
    let mut secrets = HashSet::new();
    let mut config_maps = HashSet::new();
    for gw in gateways.iter().filter(|gw| store.gateway_classes.contains_key(gw.spec.gateway_class_name.as_str())) {
        let (s, c) = gateway_refs(gw);
        secrets.extend(s);
        config_maps.extend(c);
    }
    (secrets, config_maps)
}

/// The CA ConfigMaps of the BackendTLSPolicies whose target Service a route
/// of an owned Gateway sends to. A policy that becomes relevant is re-run (an
/// ancestor event) and its [`ensure`] fetches the CA again.
pub fn backend_tls_ca_refs(store: &ConfigStore, policies: &[Arc<crate::gateway_types::BackendTLSPolicy>]) -> HashSet<NamespacedName> {
    policies
        .iter()
        .filter(|p| {
            let ns = p.metadata.namespace.as_deref().unwrap_or_default();
            p.spec.target_refs.iter().any(|t| {
                let target = crate::store::PolicyTargetKey { group: t.group.clone(), kind: t.kind.clone(), namespace: ns.to_string(), name: t.name.clone(), section_name: None };
                super::policy_status::target_gateways(store, &target).is_some_and(|g| !g.is_empty())
            })
        })
        .flat_map(|p| {
            let ns = p.metadata.namespace.as_deref().unwrap_or_default();
            p.spec.validation.ca_certificate_refs.iter().filter(|r| r.group.is_empty() && (r.kind.is_empty() || r.kind == "ConfigMap")).map(move |r| key(ns, &r.name))
        })
        .collect()
}

/// The Secrets named by listeners' `certificateRefs`.
pub fn listener_secret_refs(namespace: &str, listeners: &[crate::gateway_types::Listener]) -> Vec<NamespacedName> {
    listeners
        .iter()
        .filter_map(|l| l.tls.as_ref())
        .flat_map(|t| t.certificate_refs.iter())
        .filter(|r| is_core_secret(r))
        .map(|r| key(r.namespace.as_deref().unwrap_or(namespace), &r.name))
        .collect()
}

fn is_core_secret(r: &crate::gateway_types::SecretObjectReference) -> bool {
    r.group.as_deref().unwrap_or_default().is_empty() && r.kind.as_deref().unwrap_or("Secret") == "Secret"
}

/// [`ensure`] each of `keys`.
pub async fn ensure_all<K: Cached>(client: &kube::Client, store: &ConfigStore, keys: &[NamespacedName]) -> Result<(), kube::Error> {
    let unique: HashSet<&NamespacedName> = keys.iter().collect();
    for k in unique {
        ensure::<K>(client, store, &k.namespace, &k.name).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{BasicAuthPolicyState, PolicyTargetKey};
    use k8s_openapi::api::core::v1::Secret;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn secret(name: &str, value: &str) -> Secret {
        Secret {
            metadata: ObjectMeta { name: Some(name.into()), namespace: Some("ns".into()), ..Default::default() },
            data: Some([("k".to_string(), k8s_openapi::ByteString(value.as_bytes().to_vec()))].into()),
            ..Default::default()
        }
    }

    fn meta<K: Cached>(name: &str) -> PartialObjectMeta<K> {
        PartialObjectMeta::<K> { metadata: ObjectMeta { name: Some(name.into()), namespace: Some("ns".into()), ..Default::default() }, ..Default::default() }
    }

    fn refs_basic_auth() -> References {
        Arc::new(|store: &ConfigStore| store.referenced_secrets())
    }

    fn reference(store: &ConfigStore, name: &str) {
        store.basic_auth_policies.insert(
            key("ns", "policy"),
            BasicAuthPolicyState {
                target: PolicyTargetKey::of("HTTPRoute", "ns", "route"),
                secret_namespace: "ns".into(),
                secret_name: name.into(),
                realm: "r".into(),
                generation: 1,
                creation_timestamp: None,
                accepted: true,
            },
        );
    }

    fn value(store: &ConfigStore, name: &str) -> Option<String> {
        store.secrets.get(&key("ns", name)).and_then(|s| s.data.get("k").cloned())
    }

    /// The API server a watch event fetches from: counts GETs; answers from
    /// `objects`, or fails while `down`.
    #[derive(Default)]
    struct Cluster {
        objects: Mutex<Vec<Secret>>,
        down: std::sync::atomic::AtomicBool,
        gets: AtomicUsize,
    }

    impl Cluster {
        fn new(objects: Vec<Secret>) -> Self {
            Self { objects: Mutex::new(objects), ..Default::default() }
        }
        fn fetch(&self) -> impl Fn(String, String) -> std::future::Ready<Result<Option<Secret>, kube::Error>> + '_ {
            move |_ns, name| {
                self.gets.fetch_add(1, Ordering::SeqCst);
                if self.down.load(Ordering::SeqCst) {
                    return std::future::ready(Err(kube::Error::Service("api unreachable".into())));
                }
                let found = self.objects.lock().expect("lock").iter().find(|s| s.metadata.name.as_deref() == Some(name.as_str())).cloned();
                std::future::ready(Ok(found))
            }
        }
    }

    async fn event(store: &ConfigStore, retries: &mut Retries, event: watcher::Event<PartialObjectMeta<Secret>>, cluster: &Cluster) -> Option<Secret> {
        on_event(store, &store.referenced_secrets(), retries, event, &cluster.fetch()).await
    }

    /// R-21: which watch events fetch, write the store (wake the compiler) and
    /// reach the dependents.
    #[tokio::test]
    async fn watch_events_fetch_only_what_is_referenced_cached_or_wanted() {
        enum Setup {
            Nothing,
            Referenced,
            Cached,
            Wanted,
        }
        let cases = [
            ("unreferenced change", Setup::Nothing, true, 0, false, None),
            ("unreferenced delete", Setup::Nothing, false, 0, false, None),
            ("referenced change", Setup::Referenced, true, 1, true, Some("new")),
            ("cached change", Setup::Cached, true, 1, true, Some("new")),
            ("wanted by a reconcile", Setup::Wanted, true, 1, true, Some("new")),
            ("cached delete", Setup::Cached, false, 0, true, None),
        ];
        for (case, setup, applied, gets, dirty, cached) in cases {
            let store = ConfigStore::new();
            match setup {
                Setup::Nothing => {}
                Setup::Referenced => reference(&store, "s"),
                Setup::Cached => {
                    store.secrets.insert(key("ns", "s"), secret("s", "old").data());
                }
                Setup::Wanted => {
                    store.wanted_data.insert(("Secret", key("ns", "s")), Wanted { asked: Instant::now(), watch_wrote: None });
                }
            }
            store.take_dirty();
            let cluster = Cluster::new(vec![secret("s", "new")]);
            let ev = if applied { watcher::Event::Apply(meta::<Secret>("s")) } else { watcher::Event::Delete(meta::<Secret>("s")) };
            let handed = event(&store, &mut Retries::new(), ev, &cluster).await;
            assert_eq!(cluster.gets.load(Ordering::SeqCst), gets, "{case}: fetches");
            assert_eq!(store.take_dirty(), dirty, "{case}: compiles");
            assert_eq!(handed.is_some(), dirty, "{case}: dependents told");
            assert_eq!(value(&store, "s").as_deref(), cached, "{case}: cached data");
        }
    }

    /// R-21: a Secret that becomes referenced is in the store before the
    /// referencing state is, and a change racing the reconcile's GET wins.
    #[tokio::test]
    async fn ensure_fetches_before_the_reference_and_never_overwrites_newer_data() {
        let store = ConfigStore::new();
        ensure_with(&store, "ns", "s", std::future::ready(Ok(Some(secret("s", "v1"))))).await.expect("ensure");
        assert_eq!(value(&store, "s").as_deref(), Some("v1"), "fetched before the policy is stored");
        assert!(store.take_dirty(), "a compile follows");

        // The Secret changes while a second reconcile's GET is in flight: the
        // watch (which sees the key as wanted) stores v2 first, then the
        // reconcile's older copy arrives.
        let store = ConfigStore::new();
        let (tx, rx) = tokio::sync::oneshot::channel::<Option<Secret>>();
        let reconcile = ensure_with(&store, "ns", "s", async move { Ok(rx.await.expect("sent")) });
        let mut reconcile = std::pin::pin!(reconcile);
        assert!(futures::poll!(&mut reconcile).is_pending(), "GET in flight");
        let cluster = Cluster::new(vec![secret("s", "v2")]);
        event(&store, &mut Retries::new(), watcher::Event::Apply(meta::<Secret>("s")), &cluster).await;
        assert_eq!(cluster.gets.load(Ordering::SeqCst), 1, "the wanted key passes the watch filter");
        tx.send(Some(secret("s", "v1"))).expect("send");
        reconcile.await.expect("ensure");
        assert_eq!(value(&store, "s").as_deref(), Some("v2"), "the newer copy stays");
    }

    /// A Delete that lands while a reconcile's GET is in flight is not undone
    /// by the copy that GET returns.
    #[tokio::test]
    async fn a_delete_racing_ensure_is_not_undone() {
        let store = ConfigStore::new();
        let (tx, rx) = tokio::sync::oneshot::channel::<Option<Secret>>();
        let reconcile = ensure_with(&store, "ns", "s", async move { Ok(rx.await.expect("sent")) });
        let mut reconcile = std::pin::pin!(reconcile);
        assert!(futures::poll!(&mut reconcile).is_pending(), "GET in flight");
        event(&store, &mut Retries::new(), watcher::Event::Delete(meta::<Secret>("s")), &Cluster::new(vec![])).await;
        tx.send(Some(secret("s", "v1"))).expect("send");
        reconcile.await.expect("ensure");
        assert_eq!(value(&store, "s"), None, "the deleted Secret stays gone");
    }

    /// A Secret that did not exist when the reconcile looked is fetched when
    /// it is created, even before anything stored references it.
    #[tokio::test]
    async fn a_secret_created_after_ensure_is_fetched() {
        let store = ConfigStore::new();
        ensure_with::<Secret>(&store, "ns", "s", std::future::ready(Ok(None))).await.expect("ensure");
        assert!(store.secrets.is_empty());
        let cluster = Cluster::new(vec![secret("s", "v1")]);
        event(&store, &mut Retries::new(), watcher::Event::Apply(meta::<Secret>("s")), &cluster).await;
        assert_eq!(value(&store, "s").as_deref(), Some("v1"));
    }

    /// A referenced Secret whose fetch fails keeps its last good copy, and the
    /// fetch is retried with backoff until it succeeds; a retry for an object
    /// nothing needs any more is dropped.
    #[tokio::test(start_paused = true)]
    async fn a_failed_fetch_keeps_the_cached_copy_and_is_retried_until_it_succeeds() {
        let store = ConfigStore::new();
        reference(&store, "s");
        store.secrets.insert(key("ns", "s"), secret("s", "good").data());
        let cluster = Cluster::new(vec![secret("s", "rotated")]);
        cluster.down.store(true, Ordering::SeqCst);
        let mut retries = Retries::new();
        let refs = store.referenced_secrets();

        assert!(event(&store, &mut retries, watcher::Event::Apply(meta::<Secret>("s")), &cluster).await.is_none());
        assert_eq!(value(&store, "s").as_deref(), Some("good"), "the cached copy stays");
        assert!(retry_due(&store, &refs, &mut retries, &cluster.fetch()).await.is_empty());
        assert_eq!(cluster.gets.load(Ordering::SeqCst), 1, "no retry before its backoff");

        tokio::time::advance(backoff(1)).await;
        assert!(retry_due(&store, &refs, &mut retries, &cluster.fetch()).await.is_empty(), "still down");
        assert_eq!(retries[&key("ns", "s")].attempt, 2);
        assert_eq!(value(&store, "s").as_deref(), Some("good"));

        cluster.down.store(false, Ordering::SeqCst);
        tokio::time::advance(backoff(2)).await;
        let handed = retry_due(&store, &refs, &mut retries, &cluster.fetch()).await;
        assert_eq!(handed.len(), 1, "dependents told of the rotation");
        assert_eq!(value(&store, "s").as_deref(), Some("rotated"));
        assert!(retries.is_empty());

        cluster.down.store(true, Ordering::SeqCst);
        event(&store, &mut retries, watcher::Event::Apply(meta::<Secret>("s")), &cluster).await;
        store.basic_auth_policies.clear();
        store.secrets.clear();
        tokio::time::advance(RETRY_CAP).await;
        let gets = cluster.gets.load(Ordering::SeqCst);
        retry_due(&store, &HashSet::new(), &mut retries, &cluster.fetch()).await;
        assert!(retries.is_empty(), "nothing needs it: retry dropped");
        assert_eq!(cluster.gets.load(Ordering::SeqCst), gets, "and not fetched");
    }

    #[test]
    fn backoff_doubles_up_to_the_cap() {
        let delays: Vec<u64> = (1..=8).map(|a| backoff(a).as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 30, 30, 30]);
    }

    /// The references are evaluated once per batch of watch events.
    #[tokio::test]
    async fn references_are_evaluated_once_per_batch() {
        let store = ConfigStore::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let refs: References = Arc::new(move |_| {
            counted.fetch_add(1, Ordering::SeqCst);
            HashSet::from([key("ns", "a")])
        });
        let cluster = Cluster::new(vec![secret("a", "x")]);
        let batch = ["a", "b", "c"].map(|n| Ok(watcher::Event::Apply(meta::<Secret>(n)))).into();
        let changed = on_batch(&store, &refs, &mut Retries::new(), batch, &cluster.fetch()).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(changed.len(), 1, "only the referenced one fetched");
    }

    #[test]
    fn prune_drops_data_nothing_references_or_wants() {
        let store = ConfigStore::new();
        for name in ["referenced", "wanted", "stale-want", "orphan"] {
            store.secrets.insert(key("ns", name), secret(name, "x").data());
        }
        reference(&store, "referenced");
        store.wanted_data.insert(("Secret", key("ns", "wanted")), Wanted { asked: Instant::now(), watch_wrote: None });
        store.wanted_data.insert(("Secret", key("ns", "stale-want")), Wanted { asked: Instant::now() - WANTED_GRACE, watch_wrote: None });
        let (names, _writer) = reflector::store::<PartialObjectMeta<Secret>>();
        let watched = Watched::<Secret> { names, refs: refs_basic_auth() };
        assert_eq!(watched.prune_unreferenced(&store), 2);
        let mut left: Vec<String> = store.secrets.iter().map(|e| e.key().name.clone()).collect();
        left.sort();
        assert_eq!(left, ["referenced", "wanted"]);
        assert!(!store.wanted_data.contains_key(&("Secret", key("ns", "stale-want"))));
    }

    /// An `ensure` that lands between the prune choosing an entry and removing
    /// it keeps the entry: the prune decides again at removal.
    #[tokio::test]
    async fn prune_racing_ensure_keeps_the_entry() {
        let store = ConfigStore::new();
        store.secrets.insert(key("ns", "s"), secret("s", "x").data());
        let (names, _writer) = reflector::store::<PartialObjectMeta<Secret>>();
        let watched = Watched::<Secret> { names, refs: refs_basic_auth() };
        let refs = store.referenced_secrets();
        let stale = watched.stale(&store, &refs);
        assert_eq!(stale, [key("ns", "s")]);
        ensure_with::<Secret>(&store, "ns", "s", std::future::ready(Ok(None))).await.expect("ensure");
        assert!(!drop_if_stale::<Secret>(&store, &refs, &stale[0]));
        assert_eq!(value(&store, "s").as_deref(), Some("x"));
    }

    /// A full dependent queue never blocks the watch: the overflow waits in
    /// that dependent's backlog, once per object, and is sent as the queue
    /// drains.
    #[tokio::test]
    async fn a_full_dependent_queue_backlogs_instead_of_blocking() {
        let store = ConfigStore::new();
        store.secrets.insert(key("ns", "b"), secret("b", "x").data());
        let (tx, mut rx) = mpsc::channel::<Secret>(1);
        let mut dependent = Dependent { tx, backlog: HashSet::new() };
        dependent.offer(secret("a", "x"));
        dependent.offer(secret("b", "x"));
        dependent.offer(secret("b", "y"));
        dependent.offer(secret("c", "x"));
        assert_eq!(dependent.backlog.len(), 2, "b once, and c");
        assert_eq!(rx.recv().await.expect("a").metadata.name.as_deref(), Some("a"));
        dependent.drain(&store);
        let next = rx.recv().await.expect("one of the backlog");
        assert!(matches!(next.metadata.name.as_deref(), Some("b" | "c")));
        assert_eq!(next.metadata.deletion_timestamp.is_some(), next.metadata.name.as_deref() == Some("c"), "c is not cached: handed as gone");
        assert_eq!(dependent.backlog.len(), 1);
    }

    #[test]
    fn metrics_count_cached_against_referenced() {
        let store = ConfigStore::new();
        let (names, mut writer) = reflector::store::<PartialObjectMeta<Secret>>();
        for name in ["a", "b", "c"] {
            writer.apply_watcher_event(&watcher::Event::Apply(meta::<Secret>(name)));
        }
        reference(&store, "a");
        store.secrets.insert(key("ns", "a"), secret("a", "x").data());
        let watched = Watched::<Secret> { names, refs: refs_basic_auth() };
        let out = watched.render_metrics(&store);
        assert!(out.contains("\nportus_controller_secrets_cached 1\n"), "{out}");
        assert!(out.contains("\nportus_controller_secrets_referenced 1\n"), "{out}");
    }

    fn gateway(class: &str) -> crate::gateway_types::Gateway {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra"},
            "spec": {
                "gatewayClassName": class,
                "listeners": [{"name": "https", "port": 443, "protocol": "HTTPS",
                    "tls": {"certificateRefs": [{"name": "cert"}, {"name": "other", "namespace": "certs"}]}}],
                "tls": {
                    "backend": {"clientCertificateRef": {"name": "client"}},
                    "frontend": {"default": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca"}]}},
                                 "perPort": [{"port": 8443, "tls": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca2"}]}}}]}
                }
            }
        }))
        .expect("gateway")
    }

    #[test]
    fn gateway_refs_name_certificates_client_cert_and_ca_bundles() {
        let (secrets, config_maps) = gateway_refs(&gateway("portus"));
        assert_eq!(secrets, [key("infra", "cert"), key("certs", "other"), key("infra", "client")]);
        assert_eq!(config_maps, [key("infra", "ca"), key("infra", "ca2")]);
    }

    /// Another controller's Gateways reference nothing Portus caches.
    #[test]
    fn only_gateways_of_owned_classes_reference() {
        let store = ConfigStore::new();
        store.gateway_classes.insert("portus".into(), crate::store::GatewayClassState { accepted: true, generation: 1 });
        let gateways = [Arc::new(gateway("portus")), Arc::new(gateway("other"))];
        let (secrets, config_maps) = owned_gateway_refs(&store, &gateways[1..]);
        assert!(secrets.is_empty() && config_maps.is_empty(), "other class");
        let (secrets, config_maps) = owned_gateway_refs(&store, &gateways);
        assert_eq!((secrets.len(), config_maps.len()), (3, 2));
    }

    /// A BackendTLSPolicy's CA counts only while a route of an owned Gateway
    /// sends to its target Service.
    #[test]
    fn backend_tls_ca_counts_only_while_its_service_is_used() {
        use crate::store::{BackendRefState, HTTPRouteRuleState, HTTPRouteState, ParentKind, ParentRefState, ServiceKey};
        let store = ConfigStore::new();
        let policy: crate::gateway_types::BackendTLSPolicy = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "BackendTLSPolicy",
            "metadata": {"name": "p", "namespace": "apps"},
            "spec": {"targetRefs": [{"group": "", "kind": "Service", "name": "api"}],
                     "validation": {"hostname": "api", "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca"}]}}
        }))
        .expect("policy");
        let policies = [Arc::new(policy)];
        store.service_port_map.insert(ServiceKey { namespace: "apps".into(), name: "api".into(), port: 443 }, 8443);
        assert!(backend_tls_ca_refs(&store, &policies).is_empty(), "no route sends to the Service");
        store.http_routes.insert(
            key("apps", "web"),
            HTTPRouteState {
                namespace: "apps".into(),
                hostnames: vec![],
                parent_refs: vec![ParentRefState {
                    parent_kind: ParentKind::Gateway,
                    gateway_namespace: "infra".into(),
                    gateway_name: "gw".into(),
                    section_name: None,
                    port: None,
                    accepted: true,
                    resolved_refs: true,
                    reject_reason: None,
                }],
                rules: vec![HTTPRouteRuleState {
                    matches: vec![],
                    filters: vec![],
                    backend_refs: vec![BackendRefState { namespace: "apps".into(), name: "api".into(), port: 443, weight: 1, filters: vec![] }],
                    request_timeout_ms: None,
                    backend_request_timeout_ms: None,
                    retry: None,
                }],
                generation: 1,
            },
        );
        assert_eq!(backend_tls_ca_refs(&store, &policies), HashSet::from([key("apps", "ca")]));
    }
}
