#!/usr/bin/env bash
# Clean-install check: installs the latest published release as a stranger would (fresh HOME, empty working directory,
# bare PATH, nothing from this checkout), validates manifests from the release tag and generates types. No published
# release is a failure, not a skip. No token and no GitHub API call: a stranger has neither.
set -euo pipefail

repo=Egoushka/keel
binary=keel

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home"
mkdir -p "$HOME" "$work/cwd" "$work/dl"
cd "$work/cwd"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME PIP_INDEX_URL

command -v curl >/dev/null || fail "curl is required on the machine"
command -v python3 >/dev/null || fail "python3 is required on the machine"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || fail "Python 3.11 or newer is required"

echo "== latest release of $repo"
final=$(curl -sSL -o /dev/null -w '%{http_code} %{url_effective}' "https://github.com/$repo/releases/latest") \
  || fail "could not reach github.com"
code=${final%% *}
url=${final#* }
case "$url" in
  */releases/tag/*) tag=${url##*/releases/tag/} ;;
  *) fail "$repo has no published release yet; there is nothing to install (HTTP $code, $url)" ;;
esac
[ -n "$tag" ] || fail "the latest release has no tag"
echo "latest: $tag"

echo "== install the release wheel"
assets=$(curl -fsSL "https://github.com/$repo/releases/expanded_assets/$tag") \
  || fail "could not list the assets of release $tag"
wheel_path=$(printf '%s\n' "$assets" | grep -o "/$repo/releases/download/$tag/[^\"]*\.whl" | head -n 1 || true)
[ -n "$wheel_path" ] || fail "release $tag has no wheel asset"
wheel_url="https://github.com$wheel_path"
wheel_name=${wheel_path##*/}
curl -fsSL "$wheel_url" -o "$work/dl/$wheel_name" || fail "could not download $wheel_name"
curl -fsSL "https://github.com/$repo/releases/download/$tag/SHA256SUMS" -o "$work/dl/SHA256SUMS" \
  || fail "release $tag has no SHA256SUMS"
(cd "$work/dl" && grep -F "$wheel_name" SHA256SUMS | sha256sum -c -) \
  || fail "checksum of $wheel_name does not match SHA256SUMS"
python3 -m venv "$work/venv" || fail "could not create a virtualenv"
"$work/venv/bin/python" -m pip install --quiet "$work/dl/$wheel_name" \
  || fail "pip could not install $wheel_name"
export PATH="$work/venv/bin:$PATH"
command -v "$binary" >/dev/null || fail "$binary is not on PATH after install"

echo "== validate manifests from the release tag"
curl -fsSL "https://raw.githubusercontent.com/$repo/$tag/keel.json" -o "$work/keel.json" \
  || fail "could not download keel.json from $tag"
"$binary" validate "$work/keel.json" --json >/dev/null || fail "keel validate failed for keel.json"
curl -fsSL "https://raw.githubusercontent.com/$repo/$tag/examples/minimal.keel.json" -o "$work/minimal.keel.json" \
  || fail "could not download examples/minimal.keel.json from $tag"
"$binary" validate "$work/minimal.keel.json" --json >/dev/null || fail "keel validate failed for the minimal manifest"

echo "== generate Python types"
"$binary" gen "$work/minimal.keel.json" --out "$work/generated" --langs python >/dev/null \
  || fail "keel gen failed"
[ -f "$work/generated/keel_types.py" ] || fail "generated Python types are missing"

echo "OUTSIDER-OK: $repo $tag installs, validates and generates"
