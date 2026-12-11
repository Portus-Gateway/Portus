//! Who a workload is: a Kubernetes service-account token, checked by the API
//! server (TokenReview). The token must be a projected one whose audience is
//! the issuer, so a pod's default API token (and a token minted for any other
//! audience) is never accepted here.

use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
use kube::api::{Api, PostParams};

/// A reviewed workload.
#[derive(Debug, Clone, PartialEq)]
pub struct Workload {
    /// Who it is: `namespace/name` of its service account, or its SPIFFE id
    /// when it logged in with a workload certificate.
    pub id: String,
    /// The pod the token is bound to, when it is.
    pub pod: Option<String>,
    /// SHA-256 thumbprint of the TLS client certificate it connected with,
    /// as the data plane in front reported it.
    pub client_cert: Option<String>,
}

pub enum Workloads {
    /// Ask the API server.
    Kube(kube::Client),
    /// No cluster (local runs): workload logins are refused.
    Off,
    /// Fixed answers by token (tests).
    #[cfg(test)]
    Fixed(std::collections::HashMap<String, Workload>),
}

/// `system:serviceaccount:<ns>:<name>` → `<ns>/<name>`.
fn service_account(username: &str) -> Option<String> {
    let rest = username.strip_prefix("system:serviceaccount:")?;
    let (ns, name) = rest.split_once(':')?;
    (!ns.is_empty() && !name.is_empty() && !name.contains(':')).then(|| format!("{ns}/{name}"))
}

impl Workloads {
    /// The workload `token` belongs to, if the API server vouches for it
    /// for `audience`. Ok(None): not a valid token for this audience. Err:
    /// the API server could not be asked.
    pub async fn review(&self, token: &str, audience: &str) -> Result<Option<Workload>, String> {
        match self {
            Workloads::Off => Ok(None),
            #[cfg(test)]
            Workloads::Fixed(m) => Ok(m.get(token).cloned()),
            Workloads::Kube(client) => {
                let api: Api<TokenReview> = Api::all(client.clone());
                let review = TokenReview {
                    spec: TokenReviewSpec { token: token.to_string(), audiences: Some(vec![audience.to_string()]) },
                    ..Default::default()
                };
                let answer = api.create(&PostParams::default(), &review).await.map_err(|e| format!("TokenReview: {e}"))?;
                let Some(status) = answer.status else { return Ok(None) };
                if status.authenticated != Some(true) || !status.audiences.as_ref().is_some_and(|a| a.iter().any(|x| x == audience)) {
                    return Ok(None);
                }
                let Some(user) = status.user else { return Ok(None) };
                let Some(sa) = user.username.as_deref().and_then(service_account) else { return Ok(None) };
                let pod = user.extra.as_ref().and_then(|e| e.get("authentication.kubernetes.io/pod-name")).and_then(|v| v.first().cloned());
                Ok(Some(Workload { id: sa, pod, client_cert: None }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_service_account_usernames_name_a_workload() {
        assert_eq!(service_account("system:serviceaccount:apps:helper").as_deref(), Some("apps/helper"));
        assert_eq!(service_account("system:serviceaccount:apps:"), None);
        assert_eq!(service_account("system:serviceaccount:apps:a:b"), None);
        assert_eq!(service_account("alice@example.com"), None);
        assert_eq!(service_account("system:node:n1"), None);
    }
}
