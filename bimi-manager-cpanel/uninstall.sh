#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "HATA / ERROR: Bu kaldirma islemi root kullanicisi ile calistirilmalidir (must be run as root)."
  exit 1
fi

STORE_DIR="/var/cpanel/bimi_manager"
PKG_DIR="${STORE_DIR}/package"
CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
WHM_CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/bimi_manager"
WHM_ADDON_ICONS="/usr/local/cpanel/whostmgr/docroot/addon_plugins"

UNINSTALLER="/usr/local/cpanel/scripts/uninstall_plugin"
UNREGISTER_APP="/usr/local/cpanel/bin/unregister_appconfig"
HOOKS_BIN="/usr/local/cpanel/bin/manage_hooks"

echo "==> [1/4] upcp kalicilik hook'u kaldiriliyor..."
if [[ -x "${HOOKS_BIN}" ]]; then
  "${HOOKS_BIN}" delete script "${PKG_DIR}/hooks/postupcp.sh" --manual --category System --event upcp --stage post >/dev/null 2>&1 || true
fi

echo "==> [2/4] WHM AppConfig kaydi ve dosyalari kaldiriliyor..."
if [[ -x "${UNREGISTER_APP}" ]]; then
  "${UNREGISTER_APP}" bimi_manager >/dev/null 2>&1 || true
fi
rm -rf -- "${WHM_CGI_DIR}"
rm -f -- "${WHM_ADDON_ICONS}/bimi_manager.png"

echo "==> [3/4] cPanel Jupiter eklenti kaydi ve dosyalari kaldiriliyor..."
if [[ -x "${UNINSTALLER}" ]]; then
  if [[ -f "${STORE_DIR}/bimi_manager.tar.gz" ]]; then
    "${UNINSTALLER}" "${STORE_DIR}/bimi_manager.tar.gz" --theme=jupiter || true
  elif [[ -f "$(dirname "$0")/install.json" ]]; then
    "${UNINSTALLER}" "$(dirname "$0")" --theme=jupiter || true
  fi
fi
rm -rf -- "${PLUGIN_DIR}"
rm -f -- "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png"

echo "==> [4/4] Paket deposu temizleniyor..."
rm -rf -- "${PKG_DIR}" "${STORE_DIR}/bimi_manager.tar.gz"
# Keep user/admin config.json only if user wants? Clean WHM secret/cache if empty.
rmdir "${STORE_DIR}" 2>/dev/null || true

echo
echo "BIMI Manager cPanel ve WHM arayuzlerinden tamamen kaldirildi."
echo "Not: Alan adlarina ait DNS BIMI TXT kayitlari ve yuklenen SVG logo dosyalari bilerek korunur."
