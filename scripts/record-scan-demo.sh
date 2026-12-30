#!/usr/bin/env bash
# Paced first-run demo of the 23-version compromised test, for asciinema/agg.
# Runs with an empty HOME so the recording shows the bundle download.
# DEPFUSE_BUNDLE_URL may point at a local intel-bundle.db.gz.
set -euo pipefail
cd "$(dirname "$0")/.."

export TERM="${TERM:-xterm-256color}"
export COLUMNS="${COLUMNS:-140}"
export DEPFUSE_COLOR=1
unset DEPFUSE_NO_COLOR DEPFUSE_INTEL_DB DEPFUSE_OFFLINE DEPFUSE_ONLINE
HOME=$(mktemp -d)
export HOME
CAP=$(mktemp)
trap 'rm -rf "$HOME" "$CAP"' EXIT

printf '\n\033[1;36m$\033[0m depfuse scan testdata/compromised-23\n\n'
sleep 1

./bin/depfuse scan testdata/compromised-23 >"$CAP" 2>&1 || true

# Replay line by line; the one-screen output fits the window, so it all
# plays. Hold on the verdict line.
while IFS= read -r line || [[ -n "$line" ]]; do
	printf '%s\n' "$line"
	plain=$(printf '%s' "$line" | sed $'s/\033\\[[0-9;]*m//g')
	case "$plain" in
	*"can wait or are suppressed"*) sleep 2.5 ;;
	esac
	sleep 0.04
done <"$CAP"
sleep 3
