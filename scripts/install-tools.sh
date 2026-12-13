#!/usr/bin/env bash
# Fetch pinned projectdiscovery release binaries and verify them against hardcoded hashes.
set -euo pipefail

dest="$1"
shift
work="$(mktemp -d)"
mkdir -p "$dest"

fetch() {
  local tool="$1" version="$2" sha="$3"
  local zip="${tool}_${version}_linux_amd64.zip"
  gh release download "v${version}" -R "projectdiscovery/${tool}" -p "$zip" -D "$work"
  echo "${sha}  ${work}/${zip}" | sha256sum -c -
  unzip -o -q "${work}/${zip}" "$tool" -d "$dest"
}

for tool in "$@"; do
  case "$tool" in
    subfinder) fetch subfinder 2.17.0 a39c3e5c7a26ef3c430915c4d6cbf7716a00f26769a75e9405aba796142eba37 ;;
    dnsx) fetch dnsx 1.3.1 438b964653056dd51dcfe614b1a16f8bced3cc48a1d27bc07cc6fdf2ef2a9533 ;;
    *) echo "unknown tool: $tool" >&2; exit 1 ;;
  esac
done
rm -rf "$work"
