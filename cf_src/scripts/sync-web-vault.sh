#!/usr/bin/env bash
#
# Download the official Web Vault build and place it in `web-vault/`, where the
# Worker serves it as static assets.
#
# The build is taken from dani-garcia/bw_web_builds, the same tarball upstream
# vaultwarden ships in its Docker image (the plan in research/ verified the two
# are byte-identical). No Docker is needed.
#
# Usage: scripts/sync-web-vault.sh [version]
#        The version defaults to $WEB_VAULT_VERSION or v2026.11.2, the release
#        upstream's docker/DockerSettings.yaml pins. Change the version here and
#        in scripts/build-web-css.mjs, then run `npm run build:web-css`.
#
# The sourcemaps are removed on purpose: the largest one is 54 MiB, over the
# 25 MiB per-asset limit, and wrangler 4.171 does not honor `.assetsignore`
# (verified), so the files are deleted rather than excluded. `app-id.json` is
# deleted too; the Worker generates it from this server's origin instead of
# advertising Bitwarden's.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-${WEB_VAULT_VERSION:-v2026.11.2}}"
TARBALL="bw_web_${VERSION}.tar.gz"
BASE="https://github.com/dani-garcia/bw_web_builds/releases/download/${VERSION}"
TARGET="${ROOT}/web-vault"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

echo "Downloading ${TARBALL} (${VERSION})"
curl -fsSL --retry 3 -o "${work}/${TARBALL}" "${BASE}/${TARBALL}"
curl -fsSL --retry 3 -o "${work}/sha256sums.txt" "${BASE}/sha256sums.txt"

echo "Verifying checksum"
expected="$(awk -v name="${TARBALL}" '$2 == name { print $1 }' "${work}/sha256sums.txt")"
if [ -z "${expected}" ]; then
  echo "No checksum for ${TARBALL} in sha256sums.txt" >&2
  exit 1
fi
actual="$(shasum -a 256 "${work}/${TARBALL}" | awk '{ print $1 }')"
if [ "${actual}" != "${expected}" ]; then
  echo "Checksum mismatch for ${TARBALL}" >&2
  echo "  expected ${expected}" >&2
  echo "  actual   ${actual}" >&2
  exit 1
fi

echo "Extracting into ${TARGET}"
rm -rf "${TARGET}"
tar -xzf "${work}/${TARBALL}" -C "${work}"
# The tarball's top-level directory is `web-vault/`.
mv "${work}/web-vault" "${TARGET}"

echo "Removing sourcemaps and the Bitwarden app-id.json"
find "${TARGET}" -name '*.map' -delete
rm -f "${TARGET}/app-id.json"

# Kept as a second line of defense; the deletion above is what actually keeps
# the assets under the size limit (wrangler 4.171 ignores this file).
cat > "${TARGET}/.assetsignore" <<'EOF'
*.map
app-id.json
EOF

files="$(find "${TARGET}" -type f | wc -l | tr -d ' ')"
size="$(du -sh "${TARGET}" | awk '{ print $1 }')"
echo "Done: ${files} files, ${size}"
