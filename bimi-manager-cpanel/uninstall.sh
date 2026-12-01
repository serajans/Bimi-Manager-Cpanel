#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "HATA / ERROR: Bu kaldirma islemi root kullanicisi ile calistirilmalidir (must be run as root)." >&2
  exit 1
fi

PURGE_CONFIG=0
if [[ "${1:-}" == "--purge-config" ]]; then
  PURGE_CONFIG=1
fi

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
STORE_DIR="/var/cpanel/bimi_manager"
PKG_DIR="${STORE_DIR}/package"
CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
WHM_CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/bimi_manager"
WHM_ADDON_ICONS="/usr/local/cpanel/whostmgr/docroot/addon_plugins"

UNINSTALLER="/usr/local/cpanel/scripts/uninstall_plugin"
UNREGISTER_APP="/usr/local/cpanel/bin/unregister_appconfig"
HOOKS_BIN="/usr/local/cpanel/bin/manage_hooks"
CP_PHP="/usr/local/cpanel/3rdparty/bin/php"

echo "==> [1/5] WHM Feature Lists uzerinden bimi_manager ozelligi kaldiriliyor..."
SYNC_SCRIPT=""
if [[ -f "${PKG_DIR}/scripts/sync_features.php" ]]; then
  SYNC_SCRIPT="${PKG_DIR}/scripts/sync_features.php"
elif [[ -f "${SRC_DIR}/scripts/sync_features.php" ]]; then
  SYNC_SCRIPT="${SRC_DIR}/scripts/sync_features.php"
fi
if [[ -x "${CP_PHP}" && -n "${SYNC_SCRIPT}" ]]; then
  "${CP_PHP}" "${SYNC_SCRIPT}" --remove || echo "UYARI: Feature Manager temizligi kismi basarisiz oldu." >&2
fi

echo "==> [2/5] upcp kalicilik hook'u kaldiriliyor..."
if [[ -x "${HOOKS_BIN}" ]]; then
  "${HOOKS_BIN}" delete script "${PKG_DIR}/hooks/postupcp.sh" --manual --category System --event upcp --stage post >/dev/null 2>&1 || true
fi

echo "==> [3/5] WHM AppConfig kaydi ve dosyalari kaldiriliyor..."
if [[ -x "${UNREGISTER_APP}" ]]; then
  "${UNREGISTER_APP}" bimi_manager >/dev/null 2>&1 || true
fi
rm -rf -- "${WHM_CGI_DIR}"
rm -f -- "${WHM_ADDON_ICONS}/bimi_manager.png"

echo "==> [4/5] cPanel Jupiter eklenti kaydi ve dosyalari kaldiriliyor..."
if [[ -x "${UNINSTALLER}" ]]; then
  if [[ -f "${STORE_DIR}/bimi_manager.tar.gz" ]]; then
    "${UNINSTALLER}" "${STORE_DIR}/bimi_manager.tar.gz" --theme=jupiter || true
  elif [[ -f "${SRC_DIR}/install.json" ]]; then
    "${UNINSTALLER}" "${SRC_DIR}" --theme=jupiter || true
  fi
fi
rm -rf -- "${PLUGIN_DIR}"
rm -f -- "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png"

echo "==> [5/5] Paket deposu temizleniyor..."
rm -rf -- "${PKG_DIR}" "${STORE_DIR}/bimi_manager.tar.gz"
if [[ "${PURGE_CONFIG}" -eq 1 ]]; then
  rm -f -- "${STORE_DIR}/config.json" "${STORE_DIR}/.csrf_secret" "${STORE_DIR}/.enc_key" "${STORE_DIR}/audit.log" "${STORE_DIR}/audit.log.1" "${STORE_DIR}/vmc-roots.pem"
  if [[ -f /etc/trueuserdomains ]]; then
    while IFS= read -r acct_user; do
      [[ "${acct_user}" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || continue
      home_dir="$(getent passwd "${acct_user}" 2>/dev/null | cut -d: -f6 || true)"
      if [[ -n "${home_dir}" && "${home_dir}" != "/" && ! -L "${home_dir}" && -d "${home_dir}" ]]; then
        user_store="${home_dir%/}/.bimi_manager"
        if [[ ! -L "${user_store}" && -d "${user_store}" ]]; then
          rm -rf -- "${user_store}"
        fi
      fi
    done < <(cut -d: -f2 /etc/trueuserdomains | tr -d ' \t\r' | sort -u)
  fi
fi
rmdir "${STORE_DIR}" 2>/dev/null || true

echo
echo "BIMI Manager cPanel ve WHM arayuzlerinden tamamen kaldirildi."
echo "Not: Alan adlarina ait DNS BIMI TXT kayitlari ve yuklenen SVG logo dosyalari bilerek korunur."
if [[ "${PURGE_CONFIG}" -eq 0 ]]; then
  echo "Ipucu: WHM ve cPanel hesaplarindaki yapilandirma/anahtar dosyalarini da silmek isterseniz '--purge-config' ile calistirin."
fi
