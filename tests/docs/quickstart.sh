#!/usr/bin/env bash
# Run the README Quick Start exactly as written and fail unless it ends in an
# HTTP 200 from the echo backend.
#
#   tests/docs/quickstart.sh load-balancer   # the install block, then the load-balancer block
#   tests/docs/quickstart.sh port-forward    # the install block, then the port-forward block
#
# Runs against the cluster in the current kubeconfig. The blocks are read from
# README.md (the fenced block after each `<!-- quickstart:NAME -->` marker),
# never copied here. With PORTUS_DEV_TAG set, the one change made to them is
# the chart reference: the published chart becomes deploy/helm with the
# portus-gateway/{controller,dataplane}:$PORTUS_DEV_TAG images, which must
# already be in the cluster. Without it the published chart and images run.
set -euo pipefail

mode=${1:-}
case "$mode" in
  load-balancer | port-forward) ;;
  *) echo "usage: $0 load-balancer|port-forward" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/../.."

# The fenced bash block on the line right after `<!-- quickstart:NAME -->`;
# nothing if the marker is missing or anything else follows it.
block() {
  awk -v marker="<!-- quickstart:$1 -->" '
    $0 == marker { after = 1; next }
    after == 1 { after = 0; if ($0 == "```bash") { inside = 1; next } else exit }
    inside && /^```$/ { exit }
    inside { print }
  ' README.md
}

install=$(block install)
run=$(block "$mode")
[ -n "$install" ] && [ -n "$run" ] || { echo "README.md: no \`\`\`bash block directly after <!-- quickstart:install --> or <!-- quickstart:$mode -->" >&2; exit 1; }

if [ -n "${PORTUS_DEV_TAG:-}" ]; then
  chart_ref='oci://ghcr.io/portus-gateway/charts/portus-gateway --version [0-9.]*'
  [ "$(grep -c "$chart_ref" <<<"$install")" = 1 ] || { echo "README.md: expected one '$chart_ref' in the install block" >&2; exit 1; }
  local_chart="deploy/helm --set controller.image.repository=portus-gateway/controller --set controller.image.tag=$PORTUS_DEV_TAG --set controller.image.pullPolicy=IfNotPresent --set dataplane.image.repository=portus-gateway/dataplane --set dataplane.image.tag=$PORTUS_DEV_TAG --set dataplane.image.pullPolicy=IfNotPresent"
  install=$(sed "s|$chart_ref|$local_chart|" <<<"$install")
  echo "== PORTUS_DEV_TAG=$PORTUS_DEV_TAG: the published chart is replaced by: $local_chart"
fi

out=$(mktemp)
trap 'rm -f "$out"; jobs -p | xargs -r kill 2>/dev/null || true' EXIT

echo "== quickstart:install"
echo "$install"
echo "== output"
bash -euo pipefail -c "$install"

echo "== quickstart:$mode"
echo "$run"
echo "== output"
# The port-forward block leaves kubectl running in the background; the trap
# in this inner shell stops it once curl has answered.
bash -euo pipefail -c "trap 'kill \$(jobs -p) 2>/dev/null || true' EXIT
$run" | tee "$out"

# The last status line: curl prints every attempt it retried.
status=$(tr -d '\r' <"$out" | awk '/^HTTP\// { s = $0 } END { print s }')
case "$status" in
  "HTTP/1.1 200 OK") echo "PASS: $mode ended in $status" ;;
  *) echo "FAIL: $mode ended in '$status', not HTTP/1.1 200 OK" >&2; exit 1 ;;
esac
