"""Fail once a vulnerability that CI ignores has a fixed release.

pip-audit's JSON report (without the ignores) on stdin or as the first argument; the ignored IDs
(GHSA or CVE, space-separated) in AUDIT_IGNORE. An ignore is a stopgap for a vulnerability with no
fix yet: as soon as a fix ships, this fails and names the version to bump to in requirements.lock,
so the ignore can be removed and is not forgotten.
"""

import json
import os
import sys

ignored = set(os.environ.get("AUDIT_IGNORE", "").split())
if len(sys.argv) > 1:
    with open(sys.argv[1]) as f:
        report = json.load(f)
else:
    report = json.load(sys.stdin)

fixed = []
for dep in report["dependencies"]:
    for vuln in dep.get("vulns", []):
        ids = {vuln["id"], *vuln.get("aliases", [])}
        if not ids & ignored:
            continue
        name = f"{dep['name']} {dep['version']}: {', '.join(sorted(ids))}"
        if vuln.get("fix_versions"):
            fixed.append(f"{name} is fixed in {', '.join(vuln['fix_versions'])}")
        else:
            print(f"still no fix: {name}")

for line in fixed:
    print(f"::error::{line}. Bump it in requirements.lock and remove the ignore from ci.yml.")
sys.exit(1 if fixed else 0)
