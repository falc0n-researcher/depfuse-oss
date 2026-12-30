# compromised-23

Regression lockfile for the compromised-version tier. 23 pinned versions:

| Kind | Count | What |
|------|-------|------|
| `keyv-wave` | 13 | `keyv@6.0.0` plus 12 versions drawn at random (seed `20261218`) from Socket's list of 2,240 compromised versions in the keyv / cacheable wave |
| `older` | 7 | earlier compromises: ua-parser-js, coa, rc, event-stream, flatmap-stream, node-ipc, colors |
| `control` | 3 | ordinary CVEs with no malware: lodash, minimist, node-fetch |

`expected.tsv` is the list. `TestGoldenCompromised23` (in `internal/scan`)
scans this project offline against the OSV records in `osv/` and checks:

- every `keyv-wave` and `older` version is FIX NOW and flagged compromised;
- no `control` version is flagged compromised.

`colors@1.4.1` is the one case no advisory tags as malware: it is filed only
as denial-of-service (GHSA-5rqg-jm4f-cqx7, GHSA-gh88-3pxp-6fm8, CWE-835) with
no OSV `MAL-` record. Depfuse flags it through its curated list of sabotaged
releases (`internal/classify/sabotage.yaml`), as a sabotaged release: removal,
no secret rotation.

## Sources

- Socket, keyv and cacheable compromise package list:
  `https://socket.dev/api/public/supply-chain-attacks/keyv-and-cacheable-compromise/packages.csv`
  (downloaded 2026-12-20; only the 12 sampled names are kept here)
- OSV records from `https://api.osv.dev`: GitHub advisories (CC-BY 4.0) and
  OpenSSF malicious-packages records (Apache-2.0). Refresh with
  `scripts/fetch-compromised-23.sh`, then review the diff.
