#!/bin/bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_ZIP="${1:-$(dirname "${ROOT_DIR}")/bimi-manager-cpanel-v1.0.0.zip}"

cd "$(dirname "${ROOT_DIR}")"
rm -f -- "${OUT_ZIP}"
zip -r "${OUT_ZIP}" "$(basename "${ROOT_DIR}")" \
  -x "*/.git/*" "*/tests/*" "*/.DS_Store"
echo "Built ${OUT_ZIP}"
