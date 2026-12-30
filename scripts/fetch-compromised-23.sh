#!/usr/bin/env bash
# Refresh testdata/compromised-23/osv from the OSV API: every advisory OSV
# returns for each package@version in expected.tsv. Run from the repo root.
# Needs curl and python3. Reviewing the diff before committing is the point:
# a change here is a change in what the regression test checks.
set -euo pipefail
dir=testdata/compromised-23
python3 -I - "$dir" <<'PY'
import json, os, sys, urllib.request
d = sys.argv[1]
rows = [l.split("\t") for l in open(f"{d}/expected.tsv").read().splitlines() if l and not l.startswith("#")]
q = {"queries": [{"package": {"ecosystem": "npm", "name": n}, "version": v} for _, n, v in rows]}
req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=json.dumps(q).encode(),
                             headers={"Content-Type": "application/json"})
res = json.load(urllib.request.urlopen(req, timeout=60))["results"]
ids = sorted({v["id"] for r in res for v in r.get("vulns", [])})
for f in os.listdir(f"{d}/osv"):
    os.remove(f"{d}/osv/{f}")
for i in ids:
    rec = json.load(urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{i}", timeout=60))
    with open(f"{d}/osv/{i}.json", "w") as fh:
        json.dump(rec, fh, separators=(",", ":"), sort_keys=True)
print(f"{len(ids)} OSV records for {len(rows)} package versions")
PY
