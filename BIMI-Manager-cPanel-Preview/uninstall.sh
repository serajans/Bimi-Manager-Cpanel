#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "HATA: Bu kaldırma işlemi root kullanıcısı ile çalıştırılmalıdır."
  exit 1
fi

CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
UNINSTALLER="/usr/local/cpanel/scripts/uninstall_plugin"

if [[ -x "${UNINSTALLER}" ]]; then
  "${UNINSTALLER}" "$(dirname "$0")" --theme=jupiter || true
fi
rm -rf -- "${PLUGIN_DIR}"
rm -f -- "${CPANEL_BASE}/icons/bimi_manager.svg"

echo "BIMI Manager arayüzü kaldırıldı."
echo "Not: Daha önce eklenen BIMI DNS TXT kayıtları bilerek silinmez."
