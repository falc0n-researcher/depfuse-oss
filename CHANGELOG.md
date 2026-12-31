# Changelog

All notable changes to Depfuse are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/).

---

## [Unreleased]

### Fixed

- **The GitHub Action's `sarif-path` output was always empty.** SARIF goes to standard output, but the action looked for a file. It now saves the output and returns its path. The pass/fail result was not affected.

## [1.0.0] - 2026-12-31

First tagged release.

### Changed

- **The recommended fix is a version with no known advisories**, when one exists. Depfuse used to name the smallest version that clears each advisory, which can have advisories of its own: `fastify` 5.3.2 fixes one flaw and has another, so it now says 5.8.5. The smaller version is still given (`remediation.minimalFixVersion`). When no known version is clean, the fix is marked with how many advisories still affect it (`remediation.fixAdvisories`), and the short output marks major upgrades. Only versions that an advisory names as fixed are considered, and the check needs the offline index.

- **npm scans are faster.** Dependency paths are found breadth first instead of by listing every route through the tree. Three projects with 3,000 packages take 2.3 s instead of 4.6 s, with identical findings and paths.

- **The terminal output fits one screen.** A scan now prints a short header, one line of verdict counts, the FIX NOW findings grouped by package (exploit evidence, the call site or why it is in play, the version that fixes every FIX NOW advisory for it), the five upgrades that clear the most open advisories, and one line for REVIEW. A multi-project scan adds a project count and the five worst projects. The demo goes from 213 lines to 25, the 23-version compromised test from 196 to 33, and the 20 public repositories (34 projects) from 774 to 31. `--full` prints the previous layout, every finding by verdict with its receipts; `--verbose` and `--tree` imply it. Package lookups, `depfuse cve` and the JSON, HTML, SARIF and OpenVEX outputs are unchanged.

### Fixed

- **npm aliases hid vulnerable packages.** With `"lodash4": "npm:lodash@4.17.15"`, `package-lock.json` was matched under the name `lodash4`, so the project scanned as clean. pnpm, yarn and bun matched the real name, but looked for imports of `lodash` only, so a call to `require("lodash4").template()` was reported as never imported and SUPPRESSED. Components now carry the real name for matching and the names code imports them by (`component.importNames`), in every lockfile format and in manifest-only scans.
- **Advisory ranges at the edges.** `introduced: 0` now covers `0.0.0` prereleases (such as `0.0.0-experimental` builds), which hid malware records too. A version an advisory lists by name is matched even when its range does not cover it, as OSV specifies; `grunt-radical@0.0.14`, a malicious release, was missed this way. A fix below the introduced version, and bounds that are not semver, no longer hide a match.
- **Two advisories for one CVE** were reported as one finding with only the first one's fix. `netmask` was told to upgrade to 1.1.0 when 2.0.1 is needed. The fix now clears both, and a malware flag on either is kept.
- **Vulnerable functions reached in ways the analyzer did not see** were SUPPRESSED as not reached. Now seen: names re-exported from an app module (`export { template } from "lodash"`, `export *`), methods taken as values (`const { extractAllTo } = zip`, `res.redirect.bind(res)`), and packages named in a JSON, YAML or TOML file when the app loads a module by a computed name. The analyzer is `depfuse-reach/3`. No verdict changed across 705 findings in 19 public repositories and the test projects.
- **Fixed `nuxt` 4.x releases** were reported for advisories whose open-ended range is only about 3.x. The range now ends where the advisory describes the next release line. This applies to the offline index, not to `--online`.
- **44 old malware advisories** (GitHub, 2020, titled "Malicious Package in …" with no CWE) were treated as ordinary CVEs. They are now in the compromised tier.
- `findings` is `[]`, not `null`, in JSON output with no findings, as the schema says.

- **`DEPFUSE_COLOR=1` styled only part of the output.** Text drawn through lipgloss (headings, bold, dim) stayed plain when output was not a terminal, as in recordings and CI logs. The README recording is redone in color with the new output.

- **yarn, pnpm and bun lockfiles kept only one version of each package.** The parsers mapped name to version, so when a project installs several versions of one package (common: semver 5, 6 and 7 side by side), all but one were dropped and never matched. In one pnpm workspace of the test set of public repositories, 211 installed copies were missing (1,398 packages instead of 1,609), hiding four findings (semver 5.7.2, 7.7.4, 7.8.0 and terser 5.47.1). Every installed name@version is now a component.

### Security

Depfuse was run against projects built to attack it; [docs/threat-model.md](docs/threat-model.md) records the result.

- **A scanned project's `.env` could replace the advisory data.** Every variable in it was taken, including `DEPFUSE_INTEL_DB`, `DEPFUSE_BUNDLE_URL`, proxies and `GIT_SSH_COMMAND`. Only the feed tokens (`DEPFUSE_VULNCHECK_TOKEN`, `VULNCHECK_TOKEN`, `GITHUB_TOKEN`) are read now. **If you set other `DEPFUSE_*` variables in `.env`, set them in the environment instead.**
- **A crafted source file could crash or stall a scan.** Files over 128 KiB are now parsed in a child process with a time limit. A file that cannot be parsed counts as unread, so it never supports "not reached". Two quadratic steps on long member chains are gone.
- **Lockfiles, manifests and config files that are pipes or devices** (or links to them) hung the scan or used memory without end. They are refused, and sizes are capped.
- **Forged output.** Folder names, versions and code lines from the project could print terminal escapes or start a line with a GitHub Actions command. Control characters are now replaced in every format.
- **Source linked from outside the scanned folder** was ignored without a word, so a vulnerable call in it could be SUPPRESSED as not reached. It now keeps findings open.
- **Repository scans** could reuse a clone of another repository (`a-b/c` and `a/b-c` shared a folder), of another ref, or of old code. Each repository and ref has its own folder, updated on every scan and always fetched over https.
- **An unreadable lockfile looked clean.** When package.json declares dependencies and nothing could be read from the lockfile, the scan is now incomplete and exits 1 instead of reporting no advisories.
- Workspace patterns cannot read manifests outside the git repository, `depfuse decisions` does not write through a symbolic link, and the daily bundle is refused over plain http.

### Changed in CI

- **GitHub annotations go to stderr**, so `--format json` on stdout is valid JSON in GitHub Actions. The runner reads both.

### Added

- **Precision corpus** (`testdata/precision`): 75 small apps labelled by running them, 55 that call the vulnerable function and 20 that do not. Depfuse wrongly suppresses 2 of the 55; both, and the 4 it keeps open needlessly, are listed with the reason.
- **`scripts/compare-osv-scanner.py`** compares advisory matching with OSV-Scanner on the same data, over real lockfiles and the versions at the edges of every advisory's ranges.
- **Advisories that state a condition.** Some advisories affect only projects that meet a condition, such as the Vite dev-server flaws: "only apps that explicitly expose the dev server to the network". Depfuse now carries that condition for 17 Vite advisories (`internal/reach/conditions.yaml`, each read in full) and checks the project for it: `--host` on a dev command in npm scripts, shell scripts, Dockerfiles, CI files or docs anywhere in the git repository, and `server.host` in the vite config. If the condition is met, a weaponized finding stays FIX NOW and the reason names the line. If it is clearly not met, the finding is REVIEW instead, even when KEV-listed; it is never suppressed for this. `meta.reachability.conditionsVersion` records the data version. Anything unclear leaves the verdict unchanged: a config assembled from other code, a host from a variable, vite started from code or by a framework, or Vite 2 and older, whose default may differ. Findings carry `reachability.condition` and a `[Cond]` receipt; the funnel gains `conditionNotMet` and `devOnlyReview`.

- **Development scope, direct dependencies and dependents for yarn, pnpm and bun.** These lockfiles now parse into the resolved dependency graph: yarn v1 and berry follow each descriptor to its entry, pnpm 5, 6 and 9 follow importers and snapshot edges, bun follows install paths as Node does. A package is development-only when every path to it starts at a `devDependencies` entry, so the development-only verdict now applies to these projects as it does to npm, and dependency paths are exact. On the two non-npm projects in the test set of public repositories, scope agrees with an independent script for all 1,910 package versions, and 4 findings become development-only. A lockfile edge that does not resolve makes the project's scope inexact and no claim is made. The "not loaded" check stays npm and pnpm 5/6 only: the other formats do not record install scripts.

- **Exploit availability in the daily bundle.** The bundle now records which npm CVEs have a public Nuclei template (from the templates' MIT-licensed `cves.json` index) or a Metasploit module (BSD-3 `modules_metadata_base.json`): the template or module name and a link, never exploit code. These counted as weaponized only after `depfuse collect`; now every scan sees them. Exploit-DB stays collect-only, since its index is GPL-licensed. The bundle grows by about 14 KB (163 Nuclei and 24 Metasploit records). On the demo project the bundle now gives the same 8 FIX NOW as a full collect. On the 20 public repositories 5 findings move from SUPPRESSED to FIX NOW, all development-only vite with Nuclei templates for dev-server file read (CVE-2026-39363, -39364, -39365). `build-bundle` takes `-nuclei` and `-metasploit`, and refuses to build when either source parses to nothing.

- **One scan, many projects.** `depfuse scan <dir>` scans every npm project under the directory: the top-level `package.json` and its workspaces, as before, plus each directory below with its own lockfile. A repository with no top-level `package.json` (several apps side by side) no longer fails. `node_modules`, `vendor`, `third_party`, `testdata`, `fixtures` and hidden directories are skipped; lockfiles found there, or with no `package.json` beside them, are listed in `meta.skippedLockfiles`. `scan` also takes several paths and GitHub URLs. Each project is analysed on its own (reachability, development scope and "loaded" stay per lockfile), then combined: `meta.projects` holds each project's summary, every finding carries `project`, the CLI shows a project table, the advisories open in several projects and per-project upgrades, the HTML and Markdown reports gain a projects section, OpenVEX states each project's products apart, and SARIF paths are relative to each project's repository. A project that fails makes the combined scan incomplete (exit 1). A single project's output is unchanged. On the 20 public repositories, one command now covers the 34 lockfiles in 10 seconds with the same 622 findings as 34 separate scans.

- **Development-only findings leave the queue.** When npm's `package-lock.json` marks a package `dev` (left out by `npm ci --omit=dev`) and no shipping source imports or names it, or any package that loads it, the finding gets reachability `not_in_production`. Without exploit evidence it is SUPPRESSED and exported to OpenVEX as `not_affected` with `component_not_present`; with exploit evidence it stays FIX NOW, since it runs on developer and CI machines. Tests, stories and build-tool configs (`vite.config.*`, `eslint.config.*`, …) don't count as shipping; a shipping file too large to parse is searched as text. yarn, pnpm and bun scopes are guesses and never take this route. `--no-reach` still never suppresses. On 34 public lockfiles this moved 271 of 622 findings to SUPPRESSED, each checked by hand against the lockfile, while the three findings on a KEV-listed Vite flaw stayed FIX NOW.
- **Installed but never loaded.** For npm lockfile v2/v3, a package the project declares counts as used when any file imports it, or names it, a plugin shorthand of it (`eslint-plugin-react` as `react`, `@babel/preset-env` as `@babel/env`, `jest-environment-jsdom` as `jsdom`) or one of its commands, anywhere: source, configs, docs, npm scripts, CI workflows, Dockerfiles, and the CI files of the enclosing git repository. Everything a used package depends on (dependencies, optional, peer, and optional peers npm records only in `peerDependenciesMeta`) is loaded too, as is anything with an install script, anything nothing depends on, and `karma-*`, `grunt-*`, `gulp-*` and prettier plugins, which their tools discover on their own. A finding on any other package is not reached (`Not loaded: …`): SUPPRESSED without exploit evidence, FIX NOW with it, since a loader Depfuse can't see would expose it. Nothing is claimed when a file can't be read; `.env`, `.npmrc` and key files are never read. On the 34 public lockfiles it found 10 declared packages nothing uses, each confirmed by hand, but none carried an advisory, so no verdict changed.
- **Project role.** `meta.role` labels a lockfile that builds a docs site (Docusaurus, VitePress, Starlight, …) or only supports release automation (semantic-release and no JavaScript source). The CLI prints it under Input. It never changes a verdict.
- **Funnel:** `summary.funnel.devOnly` and `devOnlyFixNow`; the CLI and HTML report show the development-only branch, and the CLI lists those packages one line each.

### Changed

- **npm scope comes from the lockfile's `dev` flag only.** A package declared in `devDependencies` that a production dependency also loads is now `prod`, as npm installs it.
- **Priority upgrades skip suppressed findings.**
- Reachability analyzer is now `depfuse-reach/3`.

### Documentation

- **README opens with what Depfuse does** in one sentence, two commands and the verdict order (compromised versions, then exploited and reachable, then the rest), with a command that reproduces the 23-version compromised test, and a recording of that scan (`make demo-scan-gif`).
- **The Limitations page lists what stays open and why** (unresolved reachability, unresolved dependencies, flat lockfiles, no fix), what Depfuse cannot see (a malicious release before its advisory, git and tarball dependencies, peer dependencies) and what it never does (upload code, run package code, suppress what it can't rule out, lower a compromised version, replace a collected database).

### Changed — breaking

- **The HTML report replaces the old dashboard.** Package profiles, the dependency tree and the upgrade roll-up are no longer rendered; JSON still carries the data.
- **Verdicts are now FIX NOW / REVIEW / SUPPRESSED** for project scans, replacing FIX NOW / FIX SOON / WATCH / OK. FIX NOW = not proven unreached **and** weaponized (KEV, Nuclei/Metasploit/Exploit-DB, public PoC, or EPSS ≥ 0.10); REVIEW = not proven unreached, no weaponization signal; SUPPRESSED = tier-2 reachability found no call path. Dependency scope no longer changes the verdict. `depfuse cve` keeps PATCH NOW / PATCH SOON / WATCH.
- **`--fail-on` takes verdicts** (`fix-now` default, `review`, `suppressed`, `none`); priority codes such as `P0,P1` are rejected with an error. The GitHub Action, GitLab template and pre-commit hook default to `fix-now`.
- **JSON schema 2.0** — `summary.fixSoon` / `summary.ok` are replaced by `summary.review` / `summary.suppressed`.
- **Scoped npm purls are percent-encoded** (`pkg:npm/%40babel/core@7.24.0`) as the purl spec requires.
- **`meta.snapshotHash` fingerprints the intel snapshot's feeds**, not the database file, so it no longer changes when a scan writes history.

### Added

- **Verifiable releases.** Tagged releases (`.github/workflows/release.yml`) publish archives with `checksums.txt` signed keylessly by Sigstore, an SPDX SBOM per archive, GitHub build provenance, signed multi-arch GHCR images on a distroless non-root base (`~/.depfuse` is created owned by that user, so a named cache volume on it is writable), and a Homebrew cask once its tap is set up. Builds are reproducible (`-trimpath`, commit timestamps). `scripts/install.sh` now verifies the checksum before installing, verifies the signature when `cosign` is present (`DEPFUSE_REQUIRE_SIGNATURE=1` makes it mandatory), accepts `DEPFUSE_VERSION`, and installs to `~/.local/bin` instead of using `sudo` when `/usr/local/bin` is not writable. The GitHub Action installs a verified release binary (`version` input, default `latest`; `source` builds the action's commit) instead of `go install …@latest`, and passes its inputs through the environment rather than into the script. `make release` runs a goreleaser snapshot.
- **Daily intel bundle; scans match locally by default.** The first scan downloads an ~8 MB bundle (every npm advisory in OSV with malware records compacted, CISA KEV and EPSS filtered to npm CVEs), checks its SHA-256, and is ready in seconds with no token and no `depfuse collect`. It is refreshed when older than a day (checked at most every 6 hours, by comparing the published `.sha256` first). Matching, advisory enrichment and package metadata now come from the local database, so a default scan sends nothing about the project anywhere; `--online` / `DEPFUSE_ONLINE=1` matches against the live OSV API and looks packages up on the npm registry as before. Package (`--package`) and repository-URL scans still resolve on the registry. A database built by `depfuse collect` is used instead of the bundle and never overwritten. `DEPFUSE_BUNDLE_URL` points at a mirror, a local path or `file://`; `DEPFUSE_OFFLINE=1` still turns off all network use. The four-hour auto-collect is gone. Coverage reports `snapshotMode: daily-bundle`. The bundle is built by `cmd/build-bundle` and published daily by `.github/workflows/intel-bundle.yml`. The GitHub Action and GitLab template no longer run `collect`.
- **CISA KEV feed** in `depfuse collect` and the bundle: listed CVEs are FIX NOW with the citation "Listed in CISA Known Exploited Vulnerabilities catalog".

- **Compromised-version tier.** Versions published with malicious code (an OSV `MAL-` record, or a GitHub advisory tagged CWE-506 embedded malicious code or CWE-912 hidden functionality) are now FIX NOW at P0, ranked ahead of known-exploited CVEs, with the action "remove this version and rotate secrets on any machine that installed it". Reachability, `.depfuseignore` rules and accepted-risk / not-applicable decisions cannot lower them; OpenVEX always marks them `affected`. They show as `MAL` in the terminal, a "malicious version" chip in HTML, and `summary.funnel.compromised` in JSON. Previously `MAL-` records were dropped from the offline index, so these versions could come out REVIEW or SUPPRESSED. **Run `depfuse collect` once** to rebuild the index with them. A 23-version regression lockfile (`testdata/compromised-23`, 12 sampled from Socket's keyv-wave list) runs in `make test-golden`.
- **Curated sabotaged releases** (`internal/classify/sabotage.yaml`): releases their own maintainer deliberately broke, whose advisories carry no malware tag — colors 1.4.1 / 1.4.2 / 1.4.44-liberty-2 (GHSA-5rqg-jm4f-cqx7) and faker 6.6.6 (GHSA-5w9c-rv96-fr7g). They join the compromised tier as FIX NOW with "remove this version and pin the last good release" and no secret rotation, a `SAB` badge and a "sabotaged release" chip. Entries name the advisory, its exact versions and sources.
- **HTML triage report** (`--format html`) — one self-contained file, no scripts or network requests: the flagged → reachable → weaponized funnel with the "deprioritize X of Y" headline, triage math (act now / review later / skip, with the time assumption stated), each FIX NOW finding with its call-path chain from the import to the call site to the vulnerable symbol, REVIEW and SUPPRESSED tables, and a reproduce panel (snapshot, feed stamps, analyzer, symbols, verdict policy). `depfuse cve` reports show advisory verdicts without the funnel.
- **Tier-2 reachability for npm** — app code is parsed with esbuild's parser and matched against curated vulnerable-symbol data; each finding carries a status, reason and call paths with file:line.
- **Triage funnel** — `summary.funnel` (flagged → reachable → weaponized) and a funnel header in the CLI.
- **`--format openvex`** — OpenVEX v0.2.0 document: `not_affected` / `vulnerable_code_not_in_execute_path` for suppressed findings, `affected` with an upgrade action for reachable ones, `under_investigation` for anything unresolved.
- **SARIF verdict levels, code flows and suppressions** — FIX NOW is `error`, REVIEW `warning`; reachable results point at the app call site with each call path as a code flow; SUPPRESSED results carry a SARIF suppression; rules are sorted and results carry stable fingerprints.
- **97 more curated advisories** (symbols `2026.12.12-1`): tar, next, astro, @angular/platform-server and @angular/router, glob, dompurify, node-forge, simple-git, vitest, electron, esbuild, fast-xml-parser, image-size, extract-zip, adm-zip and others: the advisories in the funnel study whose vulnerable copy no other package loads, so curation can settle them.
- **`bin` reachability trigger.** A package that is only run as a command (`vitest`, `next dev`, `npx glob`) is never imported, so an npm script that runs it now counts as use. `always` entries also match a script that runs a command named after the package.
- **Reproducible output** — with `SOURCE_DATE_EPOCH` set, JSON, SARIF and OpenVEX output is byte-identical across runs for the same input and intel snapshot. `meta.verdictPolicy` records the thresholds, `meta.project` the scanned application.

### Fixed

- **Fix versions are attributed to the right package.** The "Priority upgrades" roll-up took the highest fix across every package under a declared dependency, so it printed another package's release as the dependency's own (`express@4.17.1 → ≥ 6.16.1`, where 6.16.1 is a qs release; `eslint → ≥ 14.0.6` from glob). It now shows the dependency's own fix (`express ≥ 4.20.0`) and lists transitive packages apart with theirs (`via: qs ≥ 6.16.1, … — needs a newer express that pulls them, or an override`). A package with an unfixed finding shows no fix. Advisories that name several packages also no longer lend one package's fix line to another: fixes are now kept per package and per affected branch (`affectedPackages[].fixedVersions`), and each match's `fixedVersions` holds only the scanned package's.
- **Advisory enrichment no longer reaches api.osv.dev in offline mode.** An advisory with no fix version or summary in the local cache was fetched live even with `DEPFUSE_OFFLINE=1`.
- **`depfuse collect` no longer drops OSV records under concurrent writes**, and a CVE record fetched as an alias no longer overwrites the GitHub advisory that carries the npm fix versions.

- **A CVE listed as an alias of another CVE no longer loses its exploit signals.** Caching a match re-pointed every id in the advisory's alias list at one canonical CVE, so an advisory naming two CVEs (netmask lists CVE-2021-28918 and CVE-2021-29418) filed one under the other and detached its KEV, exploit and EPSS records. netmask 1.0.6 read REVIEW instead of FIX NOW. A CVE that is a vulnerability's own id now always stays with it, and databases are repaired when opened.
- Output order no longer depends on Go map iteration: dependency paths, merged copies of the same package version, OSV fixed versions, affected packages, references and aliases are all ordered deterministically.
- SARIF manifest locations are relative to the scan root instead of absolute paths.
- Verdict reasons, reachability receipts and SARIF locations point at the line that calls the vulnerable function, not the import.
- **`bun.lock` files with trailing commas no longer abort the scan.** Bun's text lockfile is JSONC; comments and trailing commas are now removed (outside strings) before parsing.
- **Stale match cache no longer outlives the OSV index.** Every scan, offline ones included, stored its matches per package version, and that cache is read before the index in both modes, so answers from an older index (including the version-matching bug above) persisted. Offline scans no longer write the cache, and `collect` clears it when it rebuilds the index.
- **Offline OSV matching no longer flags unaffected versions.** An advisory that lists a package in several `affected` entries (one per release line) kept only the last, and a range ending in `last_affected` was read as open-ended. vitest GHSA-9crc-q9x8-hgqq matched every vitest release, 4.x included. Entries are now merged and `last_affected` is an inclusive bound. Run `depfuse collect` to rebuild the index; older entries also dropped earlier ranges, so some affected versions were missed.
- **A package named without a traced import is no longer "never imported".** A type-only import (`import type { Clerk } from '@clerk/clerk-js'`, while the app loads clerk-js at runtime from a CDN at the same version), a string that builds the specifier, or a committed build script under `build/`, `dist/` or `out/` (echarts' `build/dev-fast.js` requires esbuild) now keeps the finding open. Those directories are still not parsed as app code.
- **Packages run from npm scripts or loaded by path are no longer "never imported".** A curated package run only by a script, loaded with `<script src="node_modules/...">`, or listed in `angular.json` `scripts`/`styles` could be suppressed as unused. Scripts, path mentions in HTML and workspace configs (`angular.json`, `project.json`, `workspace.json`) now keep such findings open. An entry that does not curate the package's commands no longer rules out a script that runs a command named after the package.
- **File-based reachability triggers match in subfolders.** A Next.js app under `renderer/` or `apps/web/` with a `middleware.ts` was treated as having none, which could suppress a finding the app is exposed to. Triggers now match at the scan root or below any directory.
- **`collect` no longer fails on the current KEV, Exploit-DB and Nuclei feeds.** The VulnCheck KEV JSON (now ~100 MB) was cut off at a 64 MB extraction cap; the cap is 512 MB and an oversize file is reported instead of half-parsed. Exploit-DB downloads are bounded by the feed deadline (15 min) instead of a 120 s client timeout, and the Nuclei templates clone runs over HTTP/1.1 with one retry.
- **GHSA-only advisories now join their CVE signals.** OSV querybatch returns bare advisory ids, so most npm findings carried only a GHSA id and never matched CVE-keyed EPSS, KEV or exploit data. The CVE alias now comes from the offline OSV npm export (Juice Shop: 3 → 162 of 166 findings with a CVE id, 3 → 160 with EPSS).

---

## Before 1.0.0

Planned as 1.0.0 but never tagged; its contents are part of 1.0.0. This pass makes exploit-evidence triage claims precise, scan coverage honest, and evidence confidence properly hedged — without adding app-reachability analysis (still out of scope; see [Roadmap](https://falc0n-researcher.github.io/depfuse-oss/roadmap/)).

### Added

- **Coverage banner** — every scan reports lockfile/registry-tree/OSV-index completeness (`meta.coverage`), including which snapshot mode served it (`online`, `full-offline-db`, or `embedded-snapshot`) and a peer/optional-dependency count
- **Unresolved dependency itemization** — packages that can't be pinned to a concrete version (private registry, auth required, not found, network error, offline mode) are listed with the specific reason in the CLI, HTML, and `unresolved` JSON array — never silently skipped
- **`--fail-on-coverage-warning`** — optionally gate CI on partial coverage, not just incomplete
- **WATCH verdict in scan mode** — P3 findings render as WATCH instead of being folded into OK; add `--fail-on P0,P1,watch` to gate on it (never fails CI by default)
- **`depfuse decisions explain <CVE>`** — shows a stored decision's evidence tier then vs. now and current reopen status
- **`pathConfidence`** on components — `exact` for npm's full dependency-path reconstruction, `low` for yarn/pnpm/bun's flat lockfile format; a flat-resolved chain renders with an `(unranked)` note
- **Install-time lifecycle script context** — preinstall/install/postinstall/prepare hooks on a package's latest published version are surfaced as non-scoring supply-chain context (never affects priority or verdict)
- **`depfuse doctor --ci` workflow hardening checks** — lints `.github/workflows/*.yml` for unpinned actions, `pull_request_target` triggers, missing/overly-broad `permissions:`, npm-publish steps using a long-lived token instead of OIDC, and curl|bash install patterns
- **JSON schema versioning** — `schemaVersion` field on scan output plus a real top-level `schemas/scan-result.schema.json`
- **SARIF run-level coverage properties** — coverage status, unresolved count, and peer-dependency count on the SARIF `run` object

### Changed

- Renamed the "Exploitable" label to **"Weaponized Exposure"** everywhere (CLI, HTML, JSON method name, docs, samples) — it was ambiguous about what was actually being claimed (P0+P1 dependency exposure, not app-level exploitability)
- GitHub PoC "verified" now requires ≥2 corroborating signals (exact CVE match in repo name/description, community attention, a real description) instead of a stars-alone heuristic; forks never qualify regardless of signal count
- Fixed pnpm lockfileVersion 9 parsing — `packages:` keys dropped their leading `/` and previously parsed to zero packages
- This repo's own `.github/workflows/*.yml` and the `docs/ci.md` example are now SHA-pinned

### Fixed

- VulnCheck XDB citations now explicitly state they're citation-only and don't affect priority tier (behavior was already correct; the claim wasn't clear)

---

## [0.1.x]

### Added

- **Decision memory** — scan history persistence in `intel.db`, `depfuse watch` command, accepted-risk reopen policy
- **Verdict receipt chains** — `FIX NOW because:` bullets with cited artifact links on every actionable finding
- **VulnCheck KEV integration** — broader exploited-in-the-wild coverage with per-CVE exploitation citations
- **EPSS-shift tracking** — watch surfaces EPSS threshold crossings for accepted-risk findings
- **Lockfile coverage gate** — `SCAN INCOMPLETE` when no lockfile is present; always exits 1
- **`depfuse watch --format markdown`** — decision memory digest suitable for GitHub step summary
- **`depfuse doctor --ci`** — validate pinned intel setup for reproducible offline scans
- **Priority upgrade rollup** — CLI and HTML group transitive CVEs under declared dependencies with upgrade suggestions
- **`--out-dir` on `package` and `cve` modes** — auto-save HTML/MD reports to any path
- **Package dossier dedupe** — HTML dossiers show CVE table + single suggested upgrade path per package

### Changed

- KEV feed migrated from stock CISA JSON to VulnCheck Community KEV API
- Exploited-level briefings now cite VulnCheck exploitation evidence URLs

### Fixed

- Offline scans no longer print a false `matches will be empty` warning when `osv_cache` provides matches
- Reports now correctly update for package/cve modes when `--out-dir` is set

---

## [0.1.0]

### Added

- npm lockfile resolution — npm, yarn (v1 + Berry), pnpm, bun, workspaces, npm-shrinkwrap
- OSV advisory matching with alias fallback (GHSA ↔ CVE)
- Intelligence feeds: VulnCheck KEV, EPSS, Nuclei templates, Metasploit modules, Exploit-DB, PoC GitHub metadata
- Evidence classification — levels P0 (Actively Exploited) through P4 (Hygiene)
- Deterministic verdicts — FIX NOW / FIX SOON / OK based on evidence level and production/dev dependency scope
- Output formats: CLI tables, JSON, SARIF, Markdown, HTML single-page report
- Embedded offline snapshot — first scan works without `collect`
- `.depfuseignore` suppressions
- `depfuse doctor` — local setup validation
- `depfuse package` and `depfuse cve` lookup modes
- Remote scan via GitHub URL (`--repo` flag)
