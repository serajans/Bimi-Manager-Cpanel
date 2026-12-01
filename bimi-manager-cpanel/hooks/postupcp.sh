#!/bin/bash
# Standardized System::upcp post-update hook for BIMI Manager
# Restores Jupiter plugin registration & WHM AppConfig if a cPanel/WHM update refreshes frontend files.
set -euo pipefail

STORE_DIR="/var/cpanel/bimi_manager"
PKG_DIR="${STORE_DIR}/package"
CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
WHM_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/bimi_manager"
INSTALLER="/usr/local/cpanel/scripts/install_plugin"
APPCONFIG_BIN="/usr/local/cpanel/bin/register_appconfig"

if [[ ! -d "${PKG_DIR}" ]]; then
  exit 0
fi

# Re-sync cPanel Jupiter frontend files if missing or refreshed by upcp
mkdir -p "${PLUGIN_DIR}/lib" "${CPANEL_BASE}/icons"
cp -f "${PKG_DIR}/cpanel/index.live.php" "${PLUGIN_DIR}/index.live.php"
cp -af "${PKG_DIR}/lib/." "${PLUGIN_DIR}/lib/"
cp -f "${PKG_DIR}/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.svg"
cp -f "${PKG_DIR}/bimi_manager.png" "${CPANEL_BASE}/icons/bimi_manager.png"
chown -R root:root "${PLUGIN_DIR}" "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png"
find "${PLUGIN_DIR}" -type d -exec chmod 0755 {} \;
find "${PLUGIN_DIR}" -type f -exec chmod 0644 {} \;
chmod 0644 "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png"

if [[ -x "${INSTALLER}" && -f "${STORE_DIR}/bimi_manager.tar.gz" ]]; then
  "${INSTALLER}" "${STORE_DIR}/bimi_manager.tar.gz" --theme=jupiter >/dev/null 2>&1 || true
fi

# Re-sync WHM root interface if missing
if [[ ! -f "${WHM_DIR}/index.php" || ! -f "/var/cpanel/apps/bimi_manager.conf" ]]; then
  mkdir -p "${WHM_DIR}/lib" "/usr/local/cpanel/whostmgr/docroot/addon_plugins"
  cp -f "${PKG_DIR}/whm/index.php" "${WHM_DIR}/index.php"
  cp -af "${PKG_DIR}/lib/." "${WHM_DIR}/lib/"
  cp -f "${PKG_DIR}/bimi_manager.png" "/usr/local/cpanel/whostmgr/docroot/addon_plugins/bimi_manager.png"
  chown -R root:root "${WHM_DIR}" "/usr/local/cpanel/whostmgr/docroot/addon_plugins/bimi_manager.png"
  chmod 0755 "${WHM_DIR}" "${WHM_DIR}/lib" "${WHM_DIR}/index.php"
  find "${WHM_DIR}/lib" -type f -exec chmod 0644 {} \;
  chmod 0644 "/usr/local/cpanel/whostmgr/docroot/addon_plugins/bimi_manager.png"
  if [[ -x "${APPCONFIG_BIN}" ]]; then
    "${APPCONFIG_BIN}" "${PKG_DIR}/whm/bimi_manager.conf" >/dev/null 2>&1 || true
  fi
fi
