#!/usr/bin/env bash
# Run every command in docs/deployment.md's Troubleshooting section, in order,
# in one shell (the first block sets NS, GW_NS and GW), and fail if any exits
# non-zero. Then check that every chart value the section names exists in the
# installed release's values (`helm get values --all`, the chart defaults
# merged with what was set).
#
# Run it after tests/docs/quickstart.sh, against the same cluster.
set -euo pipefail
cd "$(dirname "$0")/../.."

section=$(awk '/^## Troubleshooting$/ { on = 1; next } on && /^## / { exit } on { print }' docs/deployment.md)
[ -n "$section" ] || { echo "docs/deployment.md: no Troubleshooting section" >&2; exit 1; }

# One command per element: fenced bash lines, with `\` continuations joined.
mapfile -t commands < <(awk '
  /^```bash$/ { inside = 1; next }
  inside && /^```$/ { inside = 0; next }
  inside && /^[[:space:]]*$/ { next }
  inside {
    sub(/[[:space:]]+#.*$/, "")
    if (sub(/\\$/, "")) { cmd = cmd $0; next }
    print cmd $0; cmd = ""
  }
' <<<"$section")

script=$(mktemp)
trap 'rm -f "$script"' EXIT
{
  echo 'set -o pipefail; failed=0'
  for c in "${commands[@]}"; do
    printf 'echo %q\n' "\$ $c"
    printf '%s\n' "$c"
    echo 'rc=$?; echo "exit $rc"; [ $rc = 0 ] || failed=1'
  done
  echo 'exit $failed'
} >"$script"

echo "== ${#commands[@]} commands from docs/deployment.md#troubleshooting"
bash "$script" || { echo "FAIL: a troubleshooting command exited non-zero" >&2; exit 1; }

NS=$(awk -F= '/^NS=/ { split($2, a, " "); print a[1]; exit }' <<<"$section")
values=$(helm get values portus -n "$NS" --all -o json)
named=$(grep -oE '`(controller|dataplane|grpcTls|aiGateway|idp|monitoring|crds|serviceAccount|logFormat)(\.[A-Za-z]+)*`' <<<"$section" | tr -d '`' | sort -u)
echo "== chart values the section names"
missing=0
for v in $named; do
  if jq -e "getpath(\"$v\" | split(\".\")) != null" >/dev/null <<<"$values"; then
    echo "$v = $(jq -c "getpath(\"$v\" | split(\".\"))" <<<"$values")"
  else
    echo "MISSING: $v"; missing=1
  fi
done
[ $missing = 0 ] || { echo "FAIL: the section names values the chart does not have" >&2; exit 1; }
echo "PASS: every command exited 0 and every named value exists"
