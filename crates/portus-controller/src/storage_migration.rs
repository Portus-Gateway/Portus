//! `portus-controller migrate-storage`: rewrite every stored object of each
//! Portus CRD at its storage version, then trim the CRD's
//! `status.storedVersions` to that version, so a later release can stop
//! serving the old version. Run by the chart's post-upgrade Job.

use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, ApiResource, DynamicObject, ListParams, Patch, PatchParams, PostParams};
use kube::Client;
use serde_json::json;

pub const GROUP: &str = "portus-gateway.dev";
const PAGE: u32 = 500;
/// A conflict means someone else wrote the object; re-read and retry this often.
const CONFLICT_RETRIES: usize = 3;

/// Migrate each named Portus CRD (`<plural>.portus-gateway.dev`) whose
/// `storedVersions` is not just its storage version. A CRD that can't be read
/// or has no storage version, or that has any object that could not be
/// rewritten, keeps its `storedVersions`; the error names each.
pub async fn run(client: Client, plurals: &[String]) -> Result<(), String> {
    let crds: Api<CustomResourceDefinition> = Api::all(client.clone());
    let mut failures = Vec::new();
    for plural in plurals {
        let name = format!("{plural}.{GROUP}");
        let crd = match crds.get(&name).await {
            Ok(c) => c,
            // A chart with a feature off doesn't install its CRDs: nothing is stored.
            Err(kube::Error::Api(e)) if e.code == 404 => {
                log::info!("{name}: not installed");
                continue;
            }
            Err(e) => {
                failures.push(format!("{name}: {e}"));
                continue;
            }
        };
        let storage = match pending(&crd) {
            Ok(Some(s)) => s,
            Ok(None) => {
                log::info!("{name}: storedVersions is already the storage version");
                continue;
            }
            Err(e) => {
                failures.push(format!("{name}: {e}"));
                continue;
            }
        };
        match rewrite_all(&client, &crd, &storage).await {
            Ok(n) => match crds
                .patch_status(&name, &PatchParams::default(), &Patch::Merge(json!({"status": {"storedVersions": [storage]}})))
                .await
            {
                Ok(_) => log::info!("{name}: rewrote {n} objects at {storage}; storedVersions is now [{storage}]"),
                Err(e) => failures.push(format!("{name}: rewrote {n} objects but trimming storedVersions failed: {e}")),
            },
            Err(errors) => failures.extend(errors),
        }
    }
    if failures.is_empty() {
        return Ok(());
    }
    let mut msg = format!(
        "{} problem(s); the CRDs involved keep their old storedVersions. Fix or delete each object named, then run `helm upgrade` again:\n{}",
        failures.len(),
        failures.join("\n")
    );
    if failures.iter().any(|f| f.starts_with("AIProvider ")) {
        msg.push_str("\nre-apply each AIProvider named above with spec.type (spec.kind was renamed in 0.10.0), then run `helm upgrade` again");
    }
    Err(msg)
}

/// The storage version, if `storedVersions` lists anything other than it.
fn pending(crd: &CustomResourceDefinition) -> Result<Option<String>, String> {
    let storage = crd.spec.versions.iter().find(|v| v.storage).ok_or("has no storage version")?.name.clone();
    let stored = crd.status.as_ref().and_then(|s| s.stored_versions.as_deref()).unwrap_or_default();
    Ok((stored != std::slice::from_ref(&storage)).then_some(storage))
}

/// Rewrite every object of `crd` at `storage`; the count, or one line per failure.
async fn rewrite_all(client: &Client, crd: &CustomResourceDefinition, storage: &str) -> Result<usize, Vec<String>> {
    let ar = ApiResource {
        group: GROUP.into(),
        version: storage.into(),
        api_version: format!("{GROUP}/{storage}"),
        kind: crd.spec.names.kind.clone(),
        plural: crd.spec.names.plural.clone(),
    };
    let all: Api<DynamicObject> = Api::all_with(client.clone(), &ar);
    let mut lp = ListParams::default().limit(PAGE);
    let (mut rewritten, mut errors) = (0, Vec::new());
    // Bounded by the object count: the server ends the pages.
    loop {
        let page = all.list(&lp).await.map_err(|e| vec![format!("listing {}: {e}", ar.plural)])?;
        for obj in page.items {
            match rewrite(client, &ar, obj).await {
                Ok(()) => rewritten += 1,
                Err(e) => errors.push(e),
            }
        }
        match page.metadata.continue_ {
            Some(token) if !token.is_empty() => lp = lp.continue_token(&token),
            _ => break,
        }
    }
    if errors.is_empty() { Ok(rewritten) } else { Err(errors) }
}

/// An unchanged PUT: the API server encodes it at the storage version.
async fn rewrite(client: &Client, ar: &ApiResource, mut obj: DynamicObject) -> Result<(), String> {
    let name = obj.metadata.name.clone().unwrap_or_default();
    let api: Api<DynamicObject> = match obj.metadata.namespace.as_deref() {
        Some(ns) => Api::namespaced_with(client.clone(), ns, ar),
        None => Api::all_with(client.clone(), ar),
    };
    let id = format!("{} {}/{name}", ar.kind, obj.metadata.namespace.as_deref().unwrap_or(""));
    for _ in 0..CONFLICT_RETRIES {
        match api.replace(&name, &PostParams::default(), &obj).await {
            Ok(_) => return Ok(()),
            Err(kube::Error::Api(s)) if s.code == 404 => return Ok(()),
            Err(kube::Error::Api(s)) if s.code == 409 => match api.get_opt(&name).await {
                Ok(Some(fresh)) => obj = fresh,
                Ok(None) => return Ok(()),
                Err(e) => return Err(format!("{id}: {e}")),
            },
            Err(e) => return Err(format!("{id}: {e}")),
        }
    }
    Err(format!("{id}: still conflicting after {CONFLICT_RETRIES} attempts"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::client::Body;
    use std::sync::{Arc, Mutex};

    fn crd(plural: &str, kind: &str, storage: bool, stored: &[&str]) -> serde_json::Value {
        json!({
            "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": format!("{plural}.{GROUP}")},
            "spec": {"group": GROUP, "scope": "Namespaced", "names": {"plural": plural, "kind": kind},
                     "versions": [{"name": "v1beta1", "served": true, "storage": storage}, {"name": "v1alpha1", "served": true, "storage": false}]},
            "status": {"storedVersions": stored}
        })
    }

    fn object(kind: &str, ns: &str, name: &str) -> serde_json::Value {
        json!({"apiVersion": "portus-gateway.dev/v1beta1", "kind": kind, "metadata": {"name": name, "namespace": ns, "resourceVersion": "1"}, "spec": {}})
    }

    /// A fake API server: answers CRD and object reads (404 for a CRD it does
    /// not have), refuses requests to paths in `refuse` (a read with 403, a
    /// write with 422), and records every write.
    fn server(crds: Vec<serde_json::Value>, objects: Vec<(&'static str, Vec<serde_json::Value>)>, refuse: &'static [&'static str]) -> (Client, Arc<Mutex<Vec<String>>>) {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let seen = writes.clone();
        let svc = tower::service_fn(move |req: http::Request<Body>| {
            let (crds, objects, seen) = (crds.clone(), objects.clone(), seen.clone());
            async move {
                let (method, path) = (req.method().clone(), req.uri().path().to_string());
                let body = req.into_body().collect_bytes().await.map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                let crd_prefix = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/";
                let not_found = json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "message": "not found", "reason": "NotFound", "code": 404});
                let (status, reply) = if method == http::Method::GET && refuse.contains(&path.as_str()) {
                    (403, json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "message": "forbidden", "reason": "Forbidden", "code": 403}))
                } else if method == http::Method::GET && path.starts_with(crd_prefix) {
                    let name = &path[crd_prefix.len()..];
                    match crds.iter().find(|c| c["metadata"]["name"] == name) {
                        Some(c) => (200, c.clone()),
                        None => (404, not_found),
                    }
                } else if method == http::Method::GET {
                    let items = objects.iter().find(|(p, _)| path.ends_with(&format!("/{p}"))).map(|(_, o)| o.clone()).unwrap_or_default();
                    (200, json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": items}))
                } else {
                    seen.lock().unwrap().push(format!("{method} {path} {body}"));
                    if refuse.contains(&path.as_str()) {
                        (422, json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "message": "spec.type: Required value", "reason": "Invalid", "code": 422}))
                    } else if path.starts_with(crd_prefix) {
                        (200, crds[0].clone())
                    } else {
                        (200, serde_json::from_str::<serde_json::Value>(&body).unwrap_or(json!({})))
                    }
                };
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(
                    http::Response::builder().status(status).header("content-type", "application/json").body(Body::from(reply.to_string().into_bytes())).unwrap(),
                )
            }
        });
        (Client::new(svc, "default"), writes)
    }

    fn plurals(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }

    #[tokio::test]
    async fn every_object_is_rewritten_then_stored_versions_is_trimmed() {
        let (client, writes) = server(
            vec![crd("airoutes", "AIRoute", true, &["v1alpha1", "v1beta1"]), crd("agents", "Agent", true, &["v1beta1"]), crd("widgets", "Widget", true, &["v1alpha1", "v1beta1"])],
            vec![("airoutes", vec![object("AIRoute", "a", "one"), object("AIRoute", "b", "two")]), ("agents", vec![object("Agent", "a", "x")])],
            &[],
        );
        run(client, &plurals(&["airoutes", "agents"])).await.unwrap();
        let writes = writes.lock().unwrap().clone();
        let paths: Vec<String> = writes.iter().map(|w| w.split(' ').take(2).collect::<Vec<_>>().join(" ")).collect();
        assert_eq!(
            paths,
            [
                "PUT /apis/portus-gateway.dev/v1beta1/namespaces/a/airoutes/one",
                "PUT /apis/portus-gateway.dev/v1beta1/namespaces/b/airoutes/two",
                "PATCH /apis/apiextensions.k8s.io/v1/customresourcedefinitions/airoutes.portus-gateway.dev/status",
            ],
            "only a listed CRD with an old stored version is touched"
        );
        assert!(writes[2].ends_with(r#"{"status":{"storedVersions":["v1beta1"]}}"#), "{}", writes[2]);
    }

    #[tokio::test]
    async fn a_refused_object_keeps_its_crds_stored_versions_and_is_named() {
        let (client, writes) = server(
            vec![crd("aiproviders", "AIProvider", true, &["v1alpha1", "v1beta1"]), crd("airoutes", "AIRoute", true, &["v1alpha1", "v1beta1"])],
            vec![("aiproviders", vec![object("AIProvider", "llm", "old"), object("AIProvider", "llm", "new")]), ("airoutes", vec![object("AIRoute", "a", "one")])],
            &["/apis/portus-gateway.dev/v1beta1/namespaces/llm/aiproviders/old"],
        );
        let err = run(client, &plurals(&["aiproviders", "airoutes"])).await.unwrap_err();
        assert!(err.contains("AIProvider llm/old: ") && err.contains("spec.type: Required value"), "{err}");
        assert!(err.contains("re-apply each AIProvider named above with spec.type (spec.kind was renamed in 0.10.0), then run `helm upgrade` again"), "{err}");
        let writes = writes.lock().unwrap().clone();
        assert!(!writes.iter().any(|w| w.contains("customresourcedefinitions/aiproviders")), "no trim after a failure: {writes:?}");
        assert!(writes.iter().any(|w| w.contains("aiproviders/new")), "the other objects are still rewritten");
        assert!(writes.iter().any(|w| w.contains("customresourcedefinitions/airoutes.portus-gateway.dev/status")), "other CRDs still migrate");
    }

    #[tokio::test]
    async fn a_crd_is_skipped_only_when_not_installed() {
        const AGENTS_CRD: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/agents.portus-gateway.dev";
        for (crds, refuse, want) in [
            (vec![crd("agents", "Agent", false, &["v1alpha1", "v1beta1"])], &[][..], Some("agents.portus-gateway.dev: has no storage version")),
            (vec![crd("agents", "Agent", true, &["v1alpha1", "v1beta1"])], &[AGENTS_CRD][..], Some("agents.portus-gateway.dev: ")),
            (vec![], &[][..], None),
        ] {
            let (client, writes) = server(crds, vec![("agents", vec![object("Agent", "a", "x")])], refuse);
            match (run(client, &plurals(&["agents"])).await, want) {
                (Err(err), Some(want)) => assert!(err.contains(want), "{err}"),
                (Ok(()), None) => {}
                (got, want) => panic!("want {want:?}, got {got:?}"),
            }
            assert!(writes.lock().unwrap().is_empty(), "{want:?}: nothing written");
        }
    }

    /// The chart's Job (and its RBAC) lists every multi-version CRD the chart ships, and nothing else.
    #[test]
    fn the_jobs_list_is_every_multi_version_crd_in_the_chart() {
        let chart = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/helm/templates");
        let job = std::fs::read_to_string(chart.join("storage-migration.yaml")).unwrap();
        let line = job.lines().find(|l| l.contains("$resources := list")).expect("storage-migration.yaml defines $resources");
        let mut listed: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
        listed.sort_unstable();
        let mut multi_version = Vec::new();
        for entry in std::fs::read_dir(chart.join("crds")).unwrap() {
            let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            let yaml: String = text.lines().filter(|l| !l.trim_start().starts_with("{{")).map(|l| format!("{l}\n")).collect();
            let crd: serde_json::Value = serde_saphyr::from_str(&yaml).unwrap();
            if crd["spec"]["versions"].as_array().unwrap().len() > 1 {
                multi_version.push(crd["spec"]["names"]["plural"].as_str().unwrap().to_string());
            }
        }
        multi_version.sort_unstable();
        assert_eq!(listed, multi_version);
    }

    #[tokio::test]
    async fn a_failed_trim_fails_the_job_and_the_other_crds_still_migrate() {
        let (client, writes) = server(
            vec![crd("airoutes", "AIRoute", true, &["v1alpha1", "v1beta1"]), crd("agents", "Agent", true, &["v1alpha1", "v1beta1"])],
            vec![("airoutes", vec![object("AIRoute", "a", "one")]), ("agents", vec![object("Agent", "a", "x")])],
            &["/apis/apiextensions.k8s.io/v1/customresourcedefinitions/airoutes.portus-gateway.dev/status"],
        );
        let err = run(client, &plurals(&["airoutes", "agents"])).await.unwrap_err();
        assert!(err.contains("airoutes.portus-gateway.dev: rewrote 1 objects but trimming storedVersions failed"), "{err}");
        let writes = writes.lock().unwrap().clone();
        assert!(writes.iter().any(|w| w.contains("customresourcedefinitions/agents.portus-gateway.dev/status")), "{writes:?}");
    }
}
