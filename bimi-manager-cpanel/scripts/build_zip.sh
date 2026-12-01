#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_ZIP="${1:-$(dirname "${ROOT_DIR}")/bimi-manager-cpanel-v1.2.1.zip}"

cd "$(dirname "${ROOT_DIR}")"
rm -f -- "${OUT_ZIP}" "${OUT_ZIP}.sha256"
zip -r "${OUT_ZIP}" "$(basename "${ROOT_DIR}")" \
  -x "*/.git/*" "*/tests/*" "*/.DS_Store"
sha256sum "$(basename "${OUT_ZIP}")" > "${OUT_ZIP}.sha256"
echo "Built ${OUT_ZIP} and ${OUT_ZIP}.sha256"
