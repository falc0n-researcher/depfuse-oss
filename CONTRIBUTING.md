# Contributing to Depfuse

Thank you for contributing. Depfuse follows standard Go open-source conventions.

**Scope:** v1 covers exploit-evidence decisions for npm dependency exposure. App-context features (reachability, VEX export) are planned for v2 and should not be added ahead of that milestone.

---

## Development setup

```bash
git clone https://github.com/falc0n-researcher/depfuse-oss.git
cd depfuse-oss
make test     # generates testdata fixtures and runs full test suite
make build    # produces bin/depfuse
```

**Requirements:** Go 1.25+, Git (optional — only needed for remote repo scans)

---

## Project layout

| Directory | Purpose |
|-----------|---------|
| `cmd/depfuse/` | CLI entrypoint |
| `cmd/seed-testdata/` | Generates `testdata/intel.db` for tests from the recorded cassette (`DEPFUSE_CASSETTE=off` for live APIs) |
| `cmd/build-snapshot/` | Builds the embedded offline snapshot (internal) |
| `internal/cli/` | Cobra command definitions |
| `internal/scan/` | Pipeline orchestration |
| `internal/resolve/` | Lockfile and registry resolution |
| `internal/classify/` | Evidence level model (P0–P4) |
| `internal/verdict/` | Verdict logic (FIX NOW / REVIEW / SUPPRESSED) and the CI gate |
| `internal/intel/` | SQLite store, feeds, OSV cache |
| `internal/reach/` | Tier-2 reachability: source index, curated vulnerable symbols, assessment |
| `internal/third_party/esbuild/` | Vendored esbuild JS/TS parser + `jsparse` wrapper |
| `internal/report/` | CLI, HTML, JSON, SARIF output |
| `internal/history/` | Scan history and decision memory |
| `pkg/models/` | Public domain types |
| `testdata/` | Golden npm project fixtures |
| `demo_package/` | Pinned npm project for generating sample output |
| `samples/` | Pre-generated HTML report samples |

---

## Before submitting a PR

```bash
make lint         # gofmt + go vet
make test         # full test suite with race detector
make test-golden  # lockfile + scan regression fixtures
```

Tests never call live APIs. Every OSV and npm registry response used to seed
test data is replayed from `testdata/cassettes/seed.json.gz` (see
`internal/testutil/httpcassette`). An unrecorded request fails with
`cassette miss`. If you add a fixture or advisory that needs new responses,
re-record the cassette and commit it:

```bash
make record-cassette   # hits live OSV + npm registry, rewrites the cassette
```

Two checks run outside the test suite, because they need Node or another
scanner. Run the first after changing `testdata/precision`, the second after
changing how versions are matched to advisories:

```bash
node scripts/check-precision-labels.mjs        # labels match what the apps do
python3 scripts/compare-osv-scanner.py --help  # same matches as OSV-Scanner
```

---

## Classification changes

Any change to `internal/classify/` must include an invariant test in `internal/classify/classify_test.go`. The key invariant: unverified PoC cannot produce a level above P2.

---

## Reachability and vulnerable-symbol data

`internal/reach` decides whether app code reaches an advisory's vulnerable
function. Its one invariant: **never report "not reached" for anything the
analysis cannot see.** A file that fails to parse, a computed member access, a
package binding passed to another function, or a package other dependencies
also use all keep a finding "potentially reachable". Any change that turns a
"potentially reachable" result into "not reached" needs a test showing why the
case is now fully visible.

Curated data lives in `internal/reach/symbols.yaml` (vulnerable functions) and `internal/reach/conditions.yaml` (advisories that only affect projects meeting a stated condition; its header has the rules). To add an advisory's functions:

- Cite the advisory (and ideally the fix commit) in `source`.
- List every public entry point that reaches the vulnerable code, including
  other functions in the same package that call it internally. If that set is
  too large or unclear, leave the advisory out: it then stays "potentially
  reachable", which is the honest answer.
- When in doubt, add the trigger. Over-matching costs a review; under-matching
  hides a real exposure.
- If the package installs commands (its `package.json` has `bin`), add a
  `bin` trigger for each command whose use reaches the vulnerable code. A
  package run only from npm scripts is never imported.
- Curation settles a finding only when no other installed package loads the
  vulnerable copy. Check that before spending time on an advisory: the funnel
  study's `topUncurated` lists only advisories with such findings.
- Bump `version`. It and the file's hash are recorded in every scan
  (`meta.reachability`), so published numbers can be reproduced.

The JS/TS parser is esbuild's, vendored under `internal/third_party/esbuild`
by `scripts/vendor-esbuild.sh`. Do not edit files under
`internal/third_party/esbuild/internal`; re-run the script to update.

---

## Documentation

Published at [falc0n-researcher.github.io/depfuse-oss](https://falc0n-researcher.github.io/depfuse-oss/): the docs and the advisory coverage pages are one static site, generated by `cmd/build-site` from `site/templates/`, `site/static/` and the curated symbol data.

```bash
make site         # build to site/_site/
make site-serve   # build and preview at http://localhost:8765
```

Pages deploy automatically via `.github/workflows/pages.yml` on push to `main`. Every page gets its title, description, canonical URL, social tags and JSON-LD from `cmd/build-site`; `go test ./cmd/build-site` checks them, the sitemap and internal links.

---

## Commit messages

Imperative mood, concise subject line:

```
Add yarn berry lockfile support
Fix PoC cap when unverified PoC and KEV are both present
```

---

## Code of conduct

Security tooling requires precision about what the tool does and does not claim. Do not describe exploit-evidence leveling as reachability analysis or app-context-aware behavior.
