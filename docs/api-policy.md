# API policy

What an upgrade may change in Portus's own API, the `portus-gateway.dev` kinds. Gateway API
kinds follow the Gateway API project's own rules.

## The rules

- **Alpha (`v1alpha1`) may change in any release**, including in ways that break existing
  objects. Every such change is in the CHANGELOG's Migration section, with what to change.
- **Beta (`v1beta1`) changes only additively, or with conversion.** A new field is optional and
  its absence keeps today's behaviour. A field is renamed or removed only when the release
  converts existing objects itself, so nothing has to be re-applied by hand.
- **A deprecated field lives one minor release.** It is still read, and named as deprecated in
  the CHANGELOG and the field's description, in the release that deprecates it; the next minor
  release may remove it.
- **No upgrade may remove protection from a route.** A route that refused a request before the
  upgrade still refuses it after, unless you change the route.

**0.10.0 is the last release that breaks beta kinds without conversion.** It renames
`AIProvider.spec.kind` to `spec.type` with no conversion. Upgrade in this order: apply the new
AIProvider CRD, re-apply every AIProvider with `spec.type`, then `helm upgrade` (commands in the
CHANGELOG's Migration section). From the release after 0.10.0, every beta
change follows the rules above.

## Which kinds are at which level

| Level | Kinds |
|---|---|
| Beta (`v1beta1`) | AIProvider, AIRoute, AIUsagePolicy, Agent, APIKeyAuthPolicy, BasicAuthPolicy, CircuitBreakerPolicy, ConnectionPolicy, ExtAuthPolicy, HealthCheckPolicy, IdentityProvider, IPAllowlistPolicy, JWTAuthPolicy, OIDCClient, RequestBodySizeLimitPolicy |
| Alpha (`v1alpha1`) | RequestFilter, TrafficPolicy |

## Old versions

The beta kinds are also served as `v1alpha1`, deprecated, with the same schema. After every
`helm upgrade` the chart's `migrate-storage` Job rewrites each stored object at `v1beta1`
and trims the CRD's `status.storedVersions` to `["v1beta1"]`; its log stays until the next
upgrade (`kubectl logs -n <namespace> -l app.kubernetes.io/component=migrate-storage`). If an
object cannot be rewritten, the Job fails, names the object and leaves that CRD's
`storedVersions` as it was: fix or delete the object and run `helm upgrade` again.

`v1alpha1` stops being served for the beta kinds in the release after 0.10.0. Before upgrading
to it, change `apiVersion: portus-gateway.dev/v1alpha1` to `v1beta1` in your manifests for those
kinds, and check that every Portus CRD lists only `v1beta1` in `status.storedVersions`:

```bash
kubectl get crd -o custom-columns=NAME:.metadata.name,STORED:.status.storedVersions | grep portus-gateway.dev
```
