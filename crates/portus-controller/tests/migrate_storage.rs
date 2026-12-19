//! The chart's storage-migration hook runs `portus-controller migrate-storage`
//! with only a kube client: none of the controller's own configuration. A
//! regression made every `helm upgrade` fail on `PORTUS_GRPC_TLS_SECRET`.

use std::process::Command;

#[test]
fn migrate_storage_needs_no_controller_configuration() {
    let out = Command::new(env!("CARGO_BIN_EXE_portus-controller"))
        .arg("migrate-storage")
        .env_clear()
        // No kubeconfig and no in-cluster service account: the run must get as
        // far as building a kube client, and fail there.
        .env("KUBECONFIG", "/nonexistent/kubeconfig")
        .output()
        .expect("run portus-controller");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let log = format!("{stdout}{stderr}");
    assert!(!out.status.success(), "no cluster to reach: {log}");
    for controller_only in ["PORTUS_GRPC_TLS_SECRET", "PORTUS_DATAPLANE_IMAGE", "GRPC_TLS_"] {
        assert!(!log.contains(controller_only), "migrate-storage read {controller_only}: {log}");
    }
}
