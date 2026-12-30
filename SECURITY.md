# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| latest  | yes       |

## Reporting a vulnerability

If you discover a security issue in Depfuse, please report it responsibly:

1. **Do not** open a public GitHub issue for exploitable vulnerabilities.
2. Report it through [GitHub private vulnerability reporting](https://github.com/falc0n-researcher/depfuse-oss/security/advisories/new) with a description, reproduction steps, and impact assessment.
3. Allow reasonable time for a fix before public disclosure.

## Verifying releases

Release archives are listed in `checksums.txt`, which is signed keylessly with Sigstore by the release workflow (`checksums.txt.sigstore.json`). Each release also carries an SPDX SBOM per archive and GitHub build provenance, and container images on GHCR are signed. `scripts/install.sh` checks the checksum always and the signature when `cosign` is installed. The README shows the manual commands.

## Scope

In scope:

- Incorrect level/verdict logic that could cause a hold to be missed
- Execution or download of exploit/PoC code contrary to design
- Credential leakage via logs or reports

Out of scope:

- Vulnerabilities in scanned third-party dependencies themselves
- GitHub/OSV upstream data accuracy

## Threat model

[docs/threat-model.md](docs/threat-model.md) says what Depfuse trusts, what a hostile project or data source can and cannot do, and which risks remain.

## Design guarantees

Depfuse is designed to:

- Never download or execute PoC/exploit code
- Never generate exploit payloads
- Keep verdict logic deterministic (not LLM-driven)
