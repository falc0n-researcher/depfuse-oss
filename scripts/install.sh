#!/bin/sh
# Depfuse installer for macOS and Linux.
#
#   curl -sSfL https://raw.githubusercontent.com/falc0n-researcher/depfuse-oss/main/scripts/install.sh | sh
#
# Downloads a release archive, checks it against the release's checksums.txt,
# and, when cosign is installed, checks the Sigstore signature on
# checksums.txt. Nothing is installed if a check fails.
#
# Environment:
#   DEPFUSE_VERSION      release to install, e.g. v1.0.0 (default: latest)
#   INSTALL_DIR          target directory (default: /usr/local/bin if
#                        writable, else ~/.local/bin); never uses sudo
#   DEPFUSE_REQUIRE_SIGNATURE=1
#                        fail unless cosign verifies the signature
#   DEPFUSE_RELEASE_BASE base URL holding <tag>/<files> (mirrors and tests)

set -eu

REPO="falc0n-researcher/depfuse-oss"
BINARY="depfuse"

say() { printf '%s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

fetch() { # url dest
	curl -sSfL --retry 3 --proto '=https,file' -o "$2" "$1" || return 1
	# Some curl builds exit 0 after a failed retried transfer; trust only a
	# file that arrived. (Each destination is a fresh path in a new temp dir.)
	[ -s "$2" ]
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		die "need sha256sum or shasum to verify the download"
	fi
}

main() {
	command -v curl >/dev/null 2>&1 || die "curl is required"
	command -v tar >/dev/null 2>&1 || die "tar is required"

	os="$(uname -s | tr '[:upper:]' '[:lower:]')"
	arch="$(uname -m)"
	case "$arch" in
		x86_64 | amd64) arch="amd64" ;;
		arm64 | aarch64) arch="arm64" ;;
		*) die "unsupported architecture: $arch" ;;
	esac
	case "$os" in
		linux | darwin) ;;
		*) die "unsupported OS: $os (on Windows, download the zip from the releases page)" ;;
	esac

	tag="${DEPFUSE_VERSION:-}"
	if [ -z "$tag" ]; then
		# The latest-release page redirects to .../releases/tag/<tag>; no API
		# call, so no rate limit.
		url="$(curl -sSfLI --retry 3 -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" ||
			die "could not find the latest release"
		tag="${url##*/}"
	fi
	case "$tag" in
		v*) ;;
		*) tag="v$tag" ;;
	esac
	version="${tag#v}"

	base="${DEPFUSE_RELEASE_BASE:-https://github.com/${REPO}/releases/download}/${tag}"
	archive="${BINARY}_${version}_${os}_${arch}.tar.gz"

	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' EXIT INT TERM

	say "→ Downloading ${BINARY} ${tag} (${os}/${arch})"
	fetch "${base}/${archive}" "${tmp}/${archive}" || die "download failed: ${base}/${archive}"
	fetch "${base}/checksums.txt" "${tmp}/checksums.txt" || die "download failed: ${base}/checksums.txt"

	want="$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "${tmp}/checksums.txt")"
	[ -n "$want" ] || die "${archive} is not listed in checksums.txt"
	got="$(sha256_of "${tmp}/${archive}")"
	[ "$want" = "$got" ] || die "checksum mismatch for ${archive} (expected ${want}, got ${got})"
	say "✓ SHA-256 matches checksums.txt"

	if command -v cosign >/dev/null 2>&1; then
		fetch "${base}/checksums.txt.sigstore.json" "${tmp}/checksums.txt.sigstore.json" ||
			die "download failed: ${base}/checksums.txt.sigstore.json"
		cosign verify-blob "${tmp}/checksums.txt" \
			--bundle "${tmp}/checksums.txt.sigstore.json" \
			--certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${tag}" \
			--certificate-oidc-issuer "https://token.actions.githubusercontent.com" >/dev/null 2>&1 ||
			die "cosign could not verify the signature on checksums.txt"
		say "✓ Sigstore signature verified (built by the release workflow for ${tag})"
	elif [ "${DEPFUSE_REQUIRE_SIGNATURE:-}" = "1" ]; then
		die "DEPFUSE_REQUIRE_SIGNATURE=1 but cosign is not installed"
	else
		say "  (install cosign to also verify the release signature)"
	fi

	tar -xzf "${tmp}/${archive}" -C "$tmp" "$BINARY" || die "could not extract ${BINARY} from ${archive}"

	dir="${INSTALL_DIR:-}"
	if [ -z "$dir" ]; then
		if [ -w /usr/local/bin ]; then
			dir=/usr/local/bin
		else
			dir="${HOME}/.local/bin"
		fi
	fi
	mkdir -p "$dir" || die "cannot create ${dir}"
	[ -w "$dir" ] || die "${dir} is not writable; set INSTALL_DIR to a directory you own"
	install -m 0755 "${tmp}/${BINARY}" "${dir}/${BINARY}"

	say ""
	say "  ✓ ${BINARY} ${tag} installed to ${dir}/${BINARY}"
	case ":${PATH}:" in
		*":${dir}:"*) ;;
		*) say "  Add ${dir} to your PATH to run it." ;;
	esac
	say ""
	say "  Quick start:"
	say "    depfuse scan .                   # scan your project"
	say "    depfuse package express@4.17.1   # look up a package"
	say "    depfuse cve CVE-2025-29927       # classify a CVE"
}

# Everything runs from main, so a truncated download executes nothing.
main "$@"
