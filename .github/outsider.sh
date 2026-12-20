#!/usr/bin/env bash
# Clean-install check: acts as a stranger on a bare machine (fresh HOME, an empty working directory, a bare PATH, nothing
# from this checkout). keel is a library with no release, so a stranger gets the default branch archive. It checks the
# README and licence, validates the repository manifest, computes an action key, generates Python and
# TypeScript types, and runs the reference tests. Exit 0 only when every step worked.
set -euo pipefail

repo=Egoushka/keel

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export HOME="$work/home"
mkdir -p "$HOME" "$work/cwd"
cd "$work/cwd"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME

command -v curl >/dev/null || fail "curl is required on the machine"
command -v tar >/dev/null || fail "tar is required on the machine"
command -v python3 >/dev/null || fail "python3 is required on the machine"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || fail "Python 3.11 or newer is required"

echo "== fetch the default branch of $repo"
mkdir -p "$HOME/src"
curl -fsSL "https://github.com/$repo/archive/HEAD.tar.gz" -o "$HOME/archive.tar.gz" \
  || fail "cannot download the default branch archive"
tar -xzf "$HOME/archive.tar.gz" -C "$HOME/src" --strip-components=1
cd "$HOME/src"

echo "== README and licence"
[ -s README.md ] || fail "README.md is missing or empty"
[ -f LICENSE ] || fail "LICENSE is missing"
[ -f keel.json ] || fail "keel.json is missing"

echo "== validate the repository manifest"
PYTHONPATH=src python3 -m keel validate keel.json

echo "== action key"
PYTHONPATH=src python3 -m keel action-key keel.json --action validate >/dev/null

echo "== generate Python and TypeScript types"
PYTHONPATH=src python3 -m keel gen keel.json --out "$HOME/generated" --langs python,typescript >/dev/null
[ -f "$HOME/generated/keel_types.py" ] || fail "generated Python types are missing"
[ -f "$HOME/generated/types.ts" ] || fail "generated TypeScript types are missing"

echo "== reference tests"
PYTHONPATH=src python3 -m unittest discover -s tests >/dev/null

echo "OUTSIDER-OK: $repo validates, generates and passes its reference tests from the default branch"
