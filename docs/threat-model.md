# Threat model

Depfuse reads projects that may be hostile and data from the internet, and people act on its answer. An attacker wants one of three things: to hide a finding, to run code or read files on the machine that scans, or to forge what the reader sees.

## What is trusted

| Input | Trust |
|---|---|
| The scanned project: manifests, lockfiles, source, names, versions, links | None. Its author may be the attacker. |
| `.depfuseignore` and `.depfuse/decisions.yaml` in the project | Policy, as trusted as the project itself. See "Accepted risks". |
| The daily intel bundle and its checksum | Trusted to the extent that the GitHub account and repository that publish it are. |
| OSV, KEV, EPSS, npm registry and other feeds | Trusted for content; their text is escaped before display. |
| Environment variables, command line, `~/.depfuse` | Trusted: they belong to the user. |

## What a hostile project cannot do

| Attack | Defense |
|---|---|
| Run code | A scan runs no project code, package manager or install script. The only external program is `git`, for repository scans and `depfuse collect`, with hooks off for repository scans. Source is parsed, never evaluated. |
| Replace the advisory data or route traffic through its `.env` | Only three feed tokens are read from `.env`. |
| Crash or stall the scan so that it reports nothing | Files over 128 KiB are parsed in a child process with a 20-second limit. Pipes and devices are refused, and file sizes are capped. A crash or refusal exits with an error, never as a clean result. |
| Hide a vulnerable call in code the analyzer cannot read | A file that does not parse, is too large, or lies behind a link out of the project counts as unknown and keeps the finding open. |
| Forge output: terminal escapes, GitHub Actions commands, HTML or Markdown | Control and text-direction characters are replaced in every format. HTML is escaped, workflow commands are encoded, and folder names are escaped in Markdown. |
| Read other files into the report | Links are not followed when source is indexed, workspace patterns stop at the git repository, and `.env`, `.npmrc`, `*.pem` and `*.key` are never read by the analyzer. |
| Make Depfuse overwrite a file | Reports go to `~/.depfuse` or `--out-dir`. `depfuse decisions` does not write through a link. |

## The network

A project scan sends no package names. It downloads the daily bundle over https, checks its SHA-256, and matches locally. `DEPFUSE_OFFLINE=1` stops the download too.

Package names leave the machine when you ask for a live lookup: `--online` sends them to OSV and the npm registry, and scanning a package or a repository by name resolves it through the npm registry. Private package names are included.

`DEPFUSE_VULNCHECK_TOKEN` is sent only to VulnCheck and `GITHUB_TOKEN` only to the GitHub API, both during `depfuse collect`.

## Accepted risks

- **A project can hide its own findings** with `.depfuseignore` or a recorded decision; that is what they are for. Hidden findings are still listed as suppressed or accepted, and compromised versions cannot be hidden. If you scan code you do not control, look for these files first.
- **The bundle is not signed.** Its checksum comes from the same release, so it catches corruption and not a stolen publishing account. Someone who can publish a release can remove advisories. `depfuse collect` builds the data from the original feeds instead.
- **Depfuse scans what the lockfile records.** A lockfile that yields no packages makes the scan incomplete, but one that leaves out a single dependency, or gives it a version npm would reject, is not detected. `npm ci` refuses a lockfile that does not match package.json.
- **Reachability is static analysis.** Code written to deceive it can: a call built from computed strings may not be seen. Weaponized findings stay FIX NOW even when the package appears unused, which limits the harm. A result of "not reached" for code by an untrusted author is not evidence of safety.
- **Resource use is bounded, not small.** Many files at the size limits can still make a scan slow. Set a job timeout in CI.
- **Unpublished advisories** are invisible, as they are to every scanner of this kind.

## How this was checked

The binary was run on 25 projects built for these attacks: deep nesting and long chains in source, links to `/dev/zero`, named pipes, a YAML alias bomb, a dense dependency graph, a hostile `.env`, and escapes and workflow commands in names. Each flaw found has a regression test. No outside party has audited Depfuse.
