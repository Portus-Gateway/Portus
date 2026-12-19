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
//! its GET found nothing, passes the watch filter and is fetched; and it only
//! fills an empty slot, so its copy (possibly older than one the watch just
//! fetched) never overwrites a newer one. The referencing state is stored after
//! `ensure` returns, so the compile that first sees the reference also sees the
//! data, or finds it missing and fails closed.

use std::collections::HashSet;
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

use crate::store::{ConfigStore, NamespacedName, SecretState};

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

/// Whether Portus references the object `namespace/name` of a kind.
pub type References = Arc<dyn Fn(&ConfigStore, &str, &str) -> bool + Send + Sync>;

/// How long a reconcile's [`ensure`] keeps an object wanted with nothing in the
/// store referencing it. Covers the reconcile that is about to store the
/// reference; the prune forgets older entries.
pub const WANTED_GRACE: Duration = Duration::from_secs(120);

/// Attempts at fetching a referenced object before its cached copy is dropped.
const FETCH_ATTEMPTS: u32 = 3;

/// Dependent controllers' queue of changed objects; the watch task waits when
/// it is full.
const DEPENDENT_QUEUE: usize = 256;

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
    store.wanted_data.insert((K::KIND, key.clone()), Instant::now());
    if K::cache(store).contains_key(&key) {
        return Ok(());
    }
    let Some(obj) = fetch.await? else { return Ok(()) };
    if let dashmap::Entry::Vacant(slot) = K::cache(store).entry(key) {
        slot.insert(obj.data());
        store.notify_change();
    }
    Ok(())
}

/// The object a deletion hands to dependents: its name, marked deleted.
fn deleted<K: Cached>(meta: &ObjectMeta) -> K {
    let mut obj = K::default();
    *obj.meta_mut() = ObjectMeta {
        name: meta.name.clone(),
        namespace: meta.namespace.clone(),
        deletion_timestamp: Some(Time(k8s_openapi::jiff::Timestamp::now())),
        ..Default::default()
    };
    obj
}

/// Apply one watch event to the store. Returns the object to hand to the
/// dependent controllers, if any.
async fn on_event<K, F, Fut>(store: &ConfigStore, refs: &References, event: watcher::Event<PartialObjectMeta<K>>, fetch: F) -> Option<K>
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
    let (Some(namespace), Some(name)) = (meta.namespace.clone(), meta.name.clone()) else { return None };
    let key = key(&namespace, &name);
    let cached = K::cache(store).contains_key(&key);
    let referenced = refs(store, &namespace, &name);
    if !applied {
        let removed = store.remove_and_notify(K::cache(store), &key).is_some();
        return (removed || referenced).then(|| deleted(&meta));
    }
    if !(cached || referenced || store.wanted_data.contains_key(&(K::KIND, key.clone()))) {
        return None;
    }
    let mut attempt = 0;
    let fetched = loop {
        attempt += 1;
        match fetch(namespace.clone(), name.clone()).await {
            Ok(found) => break Ok(found),
            Err(e) if attempt < FETCH_ATTEMPTS => {
                log::warn!("{} {key}: fetching its data failed (attempt {attempt}): {e}; retrying", K::KIND);
                tokio::time::sleep(Duration::from_secs(u64::from(attempt))).await;
            }
            Err(e) => break Err(e),
        }
    };
    match fetched {
        Ok(Some(obj)) => {
            store.insert_and_notify(K::cache(store), key, obj.data());
            Some(obj)
        }
        Ok(None) => {
            store.remove_and_notify(K::cache(store), &key);
            Some(deleted(&meta))
        }
        // Fail closed: a credential or CA that may have changed is not served
        // from a stale copy. The next event or relist fetches it again.
        Err(e) => {
            log::error!("{} {key}: fetching its data failed {FETCH_ATTEMPTS} times: {e}; dropping the cached copy", K::KIND);
            store.remove_and_notify(K::cache(store), &key);
            Some(deleted(&meta))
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
        store.wanted_data.retain(|(kind, k), at| {
            *kind != K::KIND || at.elapsed() < WANTED_GRACE || (self.refs)(store, &k.namespace, &k.name)
        });
        let stale: Vec<NamespacedName> = K::cache(store)
            .iter()
            .map(|e| e.key().clone())
            .filter(|k| !(self.refs)(store, &k.namespace, &k.name) && !store.wanted_data.contains_key(&(K::KIND, k.clone())))
            .collect();
        for k in &stale {
            K::cache(store).remove(k);
            log::info!("dropped the data of {} {k}: nothing references it", K::KIND);
        }
        stale.len()
    }

    /// Prometheus gauges: objects whose data is cached, and existing objects
    /// that something references.
    pub fn render_metrics(&self, store: &ConfigStore) -> String {
        let referenced = self
            .names
            .state()
            .iter()
            .filter(|m| (self.refs)(store, m.metadata.namespace.as_deref().unwrap_or_default(), m.metadata.name.as_deref().unwrap_or_default()))
            .count();
        let kind = K::KIND.to_lowercase();
        format!(
            "# TYPE portus_controller_{kind}s_cached gauge\nportus_controller_{kind}s_cached {}\n# TYPE portus_controller_{kind}s_referenced gauge\nportus_controller_{kind}s_referenced {referenced}\n",
            K::cache(store).len()
        )
    }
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
    let mut receivers = Vec::with_capacity(N);
    let senders: Vec<mpsc::Sender<K>> = (0..N)
        .map(|_| {
            let (tx, rx) = mpsc::channel::<K>(DEPENDENT_QUEUE);
            receivers.push(rx);
            tx
        })
        .collect();
    let task_refs = Arc::clone(&refs);
    let client = client.clone();
    tokio::spawn(async move {
        let mut events = std::pin::pin!(events);
        while let Some(event) = events.next().await {
            let event = match event {
                Ok(event) => event,
                Err(e) => {
                    log::warn!("{} watch error: {e}", K::KIND);
                    continue;
                }
            };
            let fetch = |namespace: String, name: String| {
                let api: Api<K> = Api::namespaced(client.clone(), &namespace);
                async move { api.get_opt(&name).await }
            };
            let Some(changed) = on_event(&store, &task_refs, event, fetch).await else { continue };
            for tx in &senders {
                if tx.send(changed.clone()).await.is_err() {
                    log::error!("{} watch: a dependent controller stopped; its reconciles no longer follow {} changes", K::KIND, K::KIND);
                }
            }
        }
        log::error!("BUG: {} watch ended; referenced data is no longer refreshed", K::KIND);
    });
    let mut receivers = receivers.into_iter();
    let streams = std::array::from_fn(|_| {
        let rx = receivers.next().unwrap_or_else(|| mpsc::channel(1).1);
        tokio_stream::wrappers::ReceiverStream::new(rx).map(Ok)
    });
    (Watched { names, refs }, streams)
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
    use std::sync::atomic::Ordering;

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
        Arc::new(|store: &ConfigStore, ns: &str, name: &str| store.is_secret_referenced(ns, name))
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

    /// The fetch a watch event makes: counts calls, answers from `cluster`.
    struct Cluster {
        objects: Mutex<Vec<Secret>>,
        gets: std::sync::atomic::AtomicUsize,
    }

    impl Cluster {
        fn new(objects: Vec<Secret>) -> Self {
            Self { objects: Mutex::new(objects), gets: Default::default() }
        }
        fn fetch(&self) -> impl Fn(String, String) -> std::future::Ready<Result<Option<Secret>, kube::Error>> + '_ {
            move |_ns, name| {
                self.gets.fetch_add(1, Ordering::SeqCst);
                let found = self.objects.lock().expect("lock").iter().find(|s| s.metadata.name.as_deref() == Some(name.as_str())).cloned();
                std::future::ready(Ok(found))
            }
        }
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
                    store.wanted_data.insert(("Secret", key("ns", "s")), Instant::now());
                }
            }
            store.take_dirty();
            let cluster = Cluster::new(vec![secret("s", "new")]);
            let event = if applied { watcher::Event::Apply(meta::<Secret>("s")) } else { watcher::Event::Delete(meta::<Secret>("s")) };
            let handed = on_event(&store, &refs_basic_auth(), event, cluster.fetch()).await;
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
        on_event(&store, &refs_basic_auth(), watcher::Event::Apply(meta::<Secret>("s")), cluster.fetch()).await;
        assert_eq!(cluster.gets.load(Ordering::SeqCst), 1, "the wanted key passes the watch filter");
        tx.send(Some(secret("s", "v1"))).expect("send");
        reconcile.await.expect("ensure");
        assert_eq!(value(&store, "s").as_deref(), Some("v2"), "the newer copy stays");
    }

    /// A Secret that did not exist when the reconcile looked is fetched when
    /// it is created, even before anything stored references it.
    #[tokio::test]
    async fn a_secret_created_after_ensure_is_fetched() {
        let store = ConfigStore::new();
        ensure_with::<Secret>(&store, "ns", "s", std::future::ready(Ok(None))).await.expect("ensure");
        assert!(store.secrets.is_empty());
        let cluster = Cluster::new(vec![secret("s", "v1")]);
        on_event(&store, &refs_basic_auth(), watcher::Event::Apply(meta::<Secret>("s")), cluster.fetch()).await;
        assert_eq!(value(&store, "s").as_deref(), Some("v1"));
    }

    #[test]
    fn prune_drops_data_nothing_references_or_wants() {
        let store = ConfigStore::new();
        for name in ["referenced", "wanted", "stale-want", "orphan"] {
            store.secrets.insert(key("ns", name), secret(name, "x").data());
        }
        reference(&store, "referenced");
        store.wanted_data.insert(("Secret", key("ns", "wanted")), Instant::now());
        store.wanted_data.insert(("Secret", key("ns", "stale-want")), Instant::now() - WANTED_GRACE);
        let (names, _writer) = reflector::store::<PartialObjectMeta<Secret>>();
        let watched = Watched::<Secret> { names, refs: refs_basic_auth() };
        assert_eq!(watched.prune_unreferenced(&store), 2);
        let mut left: Vec<String> = store.secrets.iter().map(|e| e.key().name.clone()).collect();
        left.sort();
        assert_eq!(left, ["referenced", "wanted"]);
        assert!(!store.wanted_data.contains_key(&("Secret", key("ns", "stale-want"))));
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

    #[test]
    fn gateway_refs_name_certificates_client_cert_and_ca_bundles() {
        let gw: crate::gateway_types::Gateway = serde_json::from_value(serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": "gw", "namespace": "infra"},
            "spec": {
                "gatewayClassName": "portus",
                "listeners": [{"name": "https", "port": 443, "protocol": "HTTPS",
                    "tls": {"certificateRefs": [{"name": "cert"}, {"name": "other", "namespace": "certs"}]}}],
                "tls": {
                    "backend": {"clientCertificateRef": {"name": "client"}},
                    "frontend": {"default": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca"}]}},
                                 "perPort": [{"port": 8443, "tls": {"validation": {"caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "ca2"}]}}}]}
                }
            }
        }))
        .expect("gateway");
        let (secrets, config_maps) = gateway_refs(&gw);
        assert_eq!(secrets, [key("infra", "cert"), key("certs", "other"), key("infra", "client")]);
        assert_eq!(config_maps, [key("infra", "ca"), key("infra", "ca2")]);
    }
}
