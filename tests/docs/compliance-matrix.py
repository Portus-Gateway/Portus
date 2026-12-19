#!/usr/bin/env python3
"""Regenerate the conformance section of docs/compliance-matrix.md from
tests/conformance/conformance-report.yaml (written by `make conformance-run`).

Only the text between the `generated:conformance` markers changes. The report
is read line by line (standard library only): it is the fixed shape the
Gateway API suite writes.
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPORT = os.path.join(ROOT, "tests", "conformance", "conformance-report.yaml")
DOC = os.path.join(ROOT, "docs", "compliance-matrix.md")
BEGIN = "<!-- generated:conformance begin -->"
END = "<!-- generated:conformance end -->"
ORDER = ["GATEWAY-HTTP", "GATEWAY-GRPC", "GATEWAY-TLS", "GATEWAY-TCP", "GATEWAY-UDP"]


def parse(lines):
    top, profiles, provisional = {}, [], []
    profile = section = lst = None
    for line in lines:
        if m := re.match(r"^(date|gatewayAPIChannel|gatewayAPIVersion|mode): \"?([^\"]*)\"?$", line):
            top[m.group(1)] = m.group(2)
        elif m := re.match(r"^  version: (\S+)$", line):
            top["version"] = m.group(1)
        elif line == "profiles:":
            lst = None
        elif line.startswith("- core:"):
            profile = {"core": {}, "extended": {}, "supported": [], "unsupported": []}
            profiles.append(profile)
            section = "core"
        elif line == "  extended:":
            section = "extended"
        elif m := re.match(r"^      (Failed|Passed|Skipped): (\d+)$", line):
            profile[section][m.group(1)] = int(m.group(2))
        elif m := re.match(r"^    (supported|unsupported)Features:$", line):
            lst = profile[m.group(1)]
        elif m := re.match(r"^    - (\S+)$", line):
            lst.append(m.group(1))
        elif m := re.match(r"^  name: (\S+)$", line):
            profile["name"] = m.group(1)
        elif line == "succeededProvisionalTests:":
            lst = provisional
        elif m := re.match(r"^- (\S+)$", line):
            lst.append(m.group(1))
    if sorted(p.get("name", "") for p in profiles) != sorted(ORDER):
        sys.exit(f"{REPORT}: expected the profiles {', '.join(ORDER)}")
    return top, sorted(profiles, key=lambda p: ORDER.index(p["name"])), provisional


def render(top, profiles, provisional):
    passed = sum(p[s].get("Passed", 0) for p in profiles for s in ("core", "extended"))
    failed = sum(p[s].get("Failed", 0) for p in profiles for s in ("core", "extended"))
    skipped = sum(p[s].get("Skipped", 0) for p in profiles for s in ("core", "extended"))
    out = [
        BEGIN,
        "",
        f"Portus {top['version']} against Gateway API {top['gatewayAPIVersion']}, {top['gatewayAPIChannel']} channel, "
        f"run in-cluster on {top['date'][:10]}: **{passed} passed, {failed} failed, {skipped} skipped** "
        "profile results (a test in several profiles counts once in each). Report: [`tests/conformance/conformance-report.yaml`](../tests/conformance/conformance-report.yaml).",
        "",
        "| Profile | Core | Extended |",
        "|---|---|---|",
    ]
    for p in profiles:
        cells = []
        for s in ("core", "extended"):
            st = p[s]
            total = st.get("Passed", 0) + st.get("Failed", 0) + st.get("Skipped", 0)
            extra = "".join(f", {st[k]} {k.lower()}" for k in ("Failed", "Skipped") if st.get(k))
            cells.append(f"{st.get('Passed', 0)}/{total}{extra}")
        out.append(f"| {p['name'].removeprefix('GATEWAY-')} | {cells[0]} | {cells[1]} |")
    supported = sorted({f for p in profiles for f in p["supported"]})
    unsupported = sorted({f for p in profiles for f in p["unsupported"]} - set(supported))
    out += [
        "",
        "Extended features claimed: " + ", ".join(f"`{f}`" for f in supported) + ".",
        "",
        "Not claimed: " + ", ".join(f"`{f}`" for f in unsupported) + ".",
        "",
        "Provisional tests passed: " + ", ".join(f"`{t}`" for t in provisional) + ".",
        "",
        END,
    ]
    return "\n".join(out)


def main():
    with open(REPORT) as f:
        block = render(*parse(f.read().splitlines()))
    with open(DOC) as f:
        doc = f.read()
    start, end = doc.find(BEGIN), doc.find(END)
    if start < 0 or end < start:
        sys.exit(f"{DOC}: the generated:conformance markers are missing")
    with open(DOC, "w") as f:
        f.write(doc[:start] + block + doc[end + len(END):])
    print(f"wrote the conformance section of {os.path.relpath(DOC, ROOT)}")


if __name__ == "__main__":
    main()
