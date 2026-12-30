<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/depfuse-banner.png">
  <img src="assets/depfuse-banner.png" alt="Depfuse — exploit-evidence decisions for npm dependencies" width="100%">
</picture>

<div align="center">

**One local command that reads your npm lockfile and prints what to fix first, starting with any version an attacker published, and writes what it rules out to OpenVEX so it stops coming back.**

[![License: MIT](https://img.shields.io/badge/License-MIT-FF6B2C?style=flat-square)](LICENSE)
[![Go 1.25+](https://img.shields.io/badge/Go-1.25+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?style=flat-square&logo=docker&logoColor=white)](https://ghcr.io/falc0n-researcher/depfuse)
[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-FF6B2C?style=flat-square)](https://falc0n-researcher.github.io/depfuse-oss/)

[Install](#install) · [Quick start](#quick-start) · [Limitations](https://falc0n-researcher.github.io/depfuse-oss/limitations/) · [Documentation](https://falc0n-researcher.github.io/depfuse-oss/) · [Sample report](samples/scan.html)

</div>

---

```bash
curl -sSfL https://raw.githubusercontent.com/falc0n-researcher/depfuse-oss/main/scripts/install.sh | sh
depfuse scan .
```

![depfuse scan of 23 known-compromised versions: the malicious and sabotaged releases come first, each marked FIX NOW with "remove this version"](assets/depfuse-scan-compromised.gif)

No token, no setup step. The first scan downloads a daily bundle (about 8 MB, SHA-256 checked) of OSV advisories (malware records included), CISA KEV, EPSS, and which CVEs have a Nuclei template or Metasploit module, then matches on your machine: your code and lockfile are never uploaded.

**What you get, in order:**

1. **Compromised versions.** A release an attacker published (OSV `MAL-` records, GitHub malware advisories, a curated list of sabotaged releases) is always FIX NOW: remove it and rotate secrets on any machine that installed it. No ignore rule or reachability result can lower it.
2. **Exploited and reachable.** FIX NOW when there is public exploit evidence (KEV, a Nuclei template or Metasploit module, EPSS ≥ 0.10, and with `depfuse collect` Exploit-DB and public PoCs) and your code calls the vulnerable function, or the call can't be ruled out.
3. **The rest.** REVIEW, or SUPPRESSED with the reason when your code never calls the vulnerable function. `--format openvex` writes those as `not_affected`, and accepted risks in `.depfuse/decisions.yaml` stay closed until exploit evidence reopens them.

When Depfuse can't prove something, the finding stays open: it never suppresses what it can't rule out. [What stays open and why →](https://falc0n-researcher.github.io/depfuse-oss/limitations/)

Check it yourself on 23 known-compromised versions (all 23 come out FIX NOW):
```bash
git clone https://github.com/falc0n-researcher/depfuse-oss.git && cd depfuse-oss
depfuse scan testdata/compromised-23
```

## Install

**One-liner** (macOS / Linux). Checks the archive against the release's `checksums.txt`, and its Sigstore signature when `cosign` is installed; pin a release with `DEPFUSE_VERSION=v1.0.0`:
```bash
curl -sSfL https://raw.githubusercontent.com/falc0n-researcher/depfuse-oss/main/scripts/install.sh | sh
```

**Go install:**
```bash
go install github.com/falc0n-researcher/depfuse-oss/cmd/depfuse@latest
```

**Docker** (linux/amd64 and arm64, runs as a non-root user):
```bash
docker run --rm -v "$PWD":/project -v depfuse-cache:/home/nonroot/.depfuse \
  ghcr.io/falc0n-researcher/depfuse:latest scan /project
```
The `depfuse-cache` volume keeps the intel bundle and the HTML report between runs. Without it, every run downloads the bundle again.

**Verify a release by hand:** every release has `checksums.txt`, a keyless Sigstore bundle for it, an SPDX SBOM per archive and GitHub build provenance.
```bash
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/falc0n-researcher/depfuse-oss/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify depfuse_*_linux_amd64.tar.gz --repo falc0n-researcher/depfuse-oss
```

`depfuse collect` builds your own database instead of the bundle and adds Metasploit, Nuclei, Exploit-DB and VulnCheck evidence; `--online` matches against the live OSV API.

## Quick start

```bash
depfuse scan .                          # every npm project under this directory
depfuse scan ./api https://github.com/org/web  # several repos, one report
depfuse scan . --ci                     # fail CI on reachable + weaponized
depfuse scan . --format openvex         # portable not_affected statements
depfuse cve CVE-2025-29927              # classify a CVE without a lockfile
```

<details>
<summary><strong>Sample output</strong></summary>

```
  demo_package  ·  202 packages (5 direct)  ·  intel 2026-12-30  ·  164 ms

  85 advisories:  9 FIX NOW  ·  62 review  ·  14 suppressed (12 dev-only · 2 not reached)
  Fix 9 first; 76 of 85 (89%) can wait or are suppressed.

  FIX NOW  9 advisories in 4 packages
    next@15.1.0     5  KEV Nuc MSF EPSS 0.99  src/middleware.ts           → ≥ 15.5.29
    jquery@3.2.1    2  KEV EPSS 0.99          public/widget.js:3          → ≥ 3.5.0
    lodash@4.17.20  1  Nuc EPSS 0.21          src/routes/report.js:5      → ≥ 4.18.1
    qs@6.7.0        1  EPSS 0.20              via express, not ruled out  → ≥ 6.16.1

  Upgrades  that clear the most open advisories
    P0  next@15.1.0     46  next ≥ 15.5.29  (+3 in its dependencies)
    P0  jquery@3.2.1    2   jquery ≥ 3.5.0
    P1  lodash@4.17.20  3   lodash ≥ 4.18.1
    P3  express@4.17.1  16  express ≥ 4.20.0  (+7 in its dependencies)
    P4  sharp@0.33.5    3   sharp ≥ 0.35.5
    +1 more upgrade: --full

  REVIEW  62 advisories: reachable or not ruled out, no exploit evidence (38 direct · 24 transitive)
    next@15.1.0 (34) · postcss@8.4.31 (4) · qs@6.7.0 (4) · body-parser@1.19.0 (3) · +11 more packages
```

`--full` lists every finding with its receipts (why it is FIX NOW, where the call is, which exploit evidence). → [Full HTML report](samples/scan.html)

</details>

## How it thinks

```
  Lockfile        OSV match       Reachability            Exploit feeds        Verdict
  ────────  ───►  ─────────  ───►  ──────────────  ───►  ─────────────  ───►  FIX NOW
  name@version    CVE-2025-…      app code → vuln fn      KEV · Nuclei         REVIEW
                                  (tier 2, curated)       Metasploit · EDB     SUPPRESSED
                                                          PoC · EPSS ≥ 0.10
```

| Question | Depfuse answer |
|----------|----------------|
| What's pinned in prod? | Exact versions from your lockfile |
| Does my code reach the vulnerable function? | Call sites with file:line, or why it can't be ruled out |
| Is there real exploit evidence? | P0–P4 tier from public feeds |
| Did a prior acceptance go stale? | `depfuse watch` reopens on KEV / tier change |

### Evidence → verdict

| Verdict | Rule | Default action |
|---------|------|----------------|
| **FIX NOW** (compromised) | The installed version is a malicious or sabotaged release | Remove it, rotate secrets; never suppressed |
| **FIX NOW** | Reachable (or not ruled out) **and** weaponized: KEV, Nuclei/Metasploit/Exploit-DB, public PoC, or EPSS ≥ 0.10 | Patch first; fails `--ci` |
| **FIX NOW** (not loaded) | Nothing appears to load the package, **but** it is weaponized: a missed loader would expose it | Remove the unused dependency or patch; fails `--ci` |
| **FIX NOW** (dev only) | Development-only package, **and** weaponized: it runs on developer and CI machines | Patch first; fails `--ci` |
| **REVIEW** | Reachable (or not ruled out), no weaponization signal | Schedule |
| **REVIEW** (condition not met) | Weaponized, **but** the advisory says only projects meeting a condition are affected, and this project clearly does not meet it (today: a Vite dev server exposed with `--host` or `server.host`) | Schedule; one flag would change the answer |
| **SUPPRESSED** | Tier-2 analysis found no call path in app code and no other sign of use | Deprioritize, but check the reason; OpenVEX `not_affected` (`vulnerable_code_not_in_execute_path`) |
| **SUPPRESSED** (not loaded) | Nothing in the project imports, names or runs the package, or any package that loads it: no source, config, npm script, CI workflow or Dockerfile mentions it or a plugin shorthand of it, it has no install script, and there is no exploit evidence | Deprioritize, often by removing the dependency; OpenVEX `not_affected` (`vulnerable_code_not_in_execute_path`) |
| **SUPPRESSED** (dev only) | npm's lockfile marks the package development-only, no shipping source imports it or anything that loads it, and there is no exploit evidence | Deprioritize; OpenVEX `not_affected` (`component_not_present`) |

"Development-only" comes from npm's own `dev` flag in `package-lock.json`, and for yarn, pnpm and bun from the lockfile's resolved dependency graph: a package is development-only when every path to it starts at a `devDependencies` entry.

Every finding ships **evidence receipts** — `[Reach]` `[Cond]` `[KEV]` `[Nuc]` `[MSF]` `[EDB]` `[PoC]` `[EPSS]` `[Exposure]`. [Full methodology →](https://falc0n-researcher.github.io/depfuse-oss/how-it-works/)

## Commands

| Command | One line |
|---------|----------|
| `depfuse scan [path\|url]` | Scan lockfile + classify all CVE matches |
| `depfuse package name@version` | Lookup a single package from the registry |
| `depfuse cve CVE-YYYY-NNNNN` | Classify exploit evidence for one CVE |
| `depfuse collect` | Build your own intel.db from all feeds (optional; replaces the daily bundle) |
| `depfuse watch` | Surface accepted-risk decisions that need revisiting |

**Lockfiles:** `package-lock.json` · `yarn.lock` · `pnpm-lock.yaml` · `bun.lock` · workspaces  
**Formats:** CLI · JSON · JSONL (streaming) · HTML · SARIF (with call-path code flows) · OpenVEX  
**Reproducible:** set `SOURCE_DATE_EPOCH` and JSON/SARIF/OpenVEX output is byte-identical for the same input and intel snapshot

→ [All commands & flags](https://falc0n-researcher.github.io/depfuse-oss/usage/) · [CI integration](https://falc0n-researcher.github.io/depfuse-oss/usage/#ci)

## Not another scanner

| | Grype / Trivy | Depfuse |
|---|---------------|---------|
| Output | Sorted CVE list + CVSS | **FIX NOW / REVIEW / SUPPRESSED** |
| Signal | Severity scores | **Public exploit evidence** |
| Verdicts | You decide | **Cited receipts per finding** |
| Reachability | Varies | **Tier 2 for npm**, with call paths; unresolved never suppressed |
| Suppressions | Proprietary | **OpenVEX** `not_affected` |

## CI/CD integration

Gate pull requests on exploit evidence, not CVSS noise:

```bash
# GitHub Actions (one-liner)
depfuse scan . --ci --format sarif > depfuse.sarif

# Docker
docker run --rm -v "$PWD":/project ghcr.io/falc0n-researcher/depfuse:latest \
  scan /project --ci --format json
```

**Reusable GitHub Action:**
```yaml
- uses: falc0n-researcher/depfuse-oss@v1
  with:
    fail-on: fix-now
  env:
    DEPFUSE_VULNCHECK_TOKEN: ${{ secrets.VULNCHECK_TOKEN }}
```

**Pre-commit hook:**
```yaml
repos:
  - repo: https://github.com/falc0n-researcher/depfuse-oss
    rev: v1.0.0
    hooks:
      - id: depfuse-scan
```

**Output formats:** `cli` · `json` · `jsonl` (streaming) · `html` · `sarif`

→ [CI docs](https://falc0n-researcher.github.io/depfuse-oss/usage/#ci) · [GitLab CI template](.gitlab-ci-template.yml) · [Action source](action.yml)

## Build from source

```bash
git clone https://github.com/falc0n-researcher/depfuse-oss.git && cd depfuse-oss
make build && make test
```

## Contributing

PRs welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Classification changes need invariant tests in `internal/classify/`.

---

<div align="center">

**[Documentation](https://falc0n-researcher.github.io/depfuse-oss/)** · MIT License · npm · Go

</div>
