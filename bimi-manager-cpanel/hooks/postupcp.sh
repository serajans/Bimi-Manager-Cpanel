#!/bin/bash
# Standardized System::upcp post-update hook for BIMI Manager
# Restores Jupiter plugin files/registration and WHM AppConfig if a cPanel/WHM update alters them.
# Always exits 0 so cPanel upcp updates are never blocked; logs errors to syslog via logger.
set -u

STORE_DIR="/var/cpanel/bimi_manager"
PKG_DIR="${STORE_DIR}/package"
CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
WHM_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/bimi_manager"
WHM_ICON="/usr/local/cpanel/whostmgr/docroot/addon_plugins/bimi_manager.png"
INSTALLER="/usr/local/cpanel/scripts/install_plugin"
APPCONFIG_BIN="/usr/local/cpanel/bin/register_appconfig"

log_msg() {
  local msg="$1"
  if command -v logger >/dev/null 2>&1; then
    logger -t bimi_manager -- "${msg}" || true
  fi
}

if [[ ! -d "${PKG_DIR}" || ! -d "${PKG_DIR}/lib" ]]; then
  exit 0
fi

# Re-sync cPanel Jupiter frontend files cleanly (remove stale/partial lib files first)
if mkdir -p "${PLUGIN_DIR}" "${CPANEL_BASE}/icons" \
  && cp -f "${PKG_DIR}/cpanel/index.live.php" "${PLUGIN_DIR}/index.live.php" \
  && rm -rf -- "${PLUGIN_DIR}/lib" \
  && mkdir -p "${PLUGIN_DIR}/lib" \
  && cp -R "${PKG_DIR}/lib/." "${PLUGIN_DIR}/lib/" \
  && cp -f "${PKG_DIR}/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.svg" \
  && cp -f "${PKG_DIR}/bimi_manager.png" "${CPANEL_BASE}/icons/bimi_manager.png"; then
  chown -R root:root "${PLUGIN_DIR}" "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png" || log_msg "WARN: chown failed for cPanel files"
  find "${PLUGIN_DIR}" -type d -exec chmod 0755 {} + || true
  find "${PLUGIN_DIR}" -type f -exec chmod 0644 {} + || true
  chmod 0644 "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png" || true
else
  log_msg "ERROR: failed to restore cPanel Jupiter files during postupcp"
fi

if [[ -x "${INSTALLER}" && -f "${STORE_DIR}/bimi_manager.tar.gz" ]]; then
  if ! out="$("${INSTALLER}" "${STORE_DIR}/bimi_manager.tar.gz" --theme=jupiter 2>&1)"; then
    log_msg "ERROR: install_plugin failed during postupcp: ${out}"
  fi
fi

# Re-sync WHM root interface if index, lib/, icon, or AppConfig registration is missing
if [[ ! -f "${WHM_DIR}/index.php" || ! -f "${WHM_DIR}/lib/bootstrap.php" || ! -f "${WHM_ICON}" || ! -f "/var/cpanel/apps/bimi_manager.conf" ]]; then
  if mkdir -p "${WHM_DIR}" "/usr/local/cpanel/whostmgr/docroot/addon_plugins" \
    && cp -f "${PKG_DIR}/whm/index.php" "${WHM_DIR}/index.php" \
    && rm -rf -- "${WHM_DIR}/lib" \
    && mkdir -p "${WHM_DIR}/lib" \
    && cp -R "${PKG_DIR}/lib/." "${WHM_DIR}/lib/" \
    && cp -f "${PKG_DIR}/bimi_manager.png" "${WHM_ICON}"; then
    chown -R root:root "${WHM_DIR}" "${WHM_ICON}" || log_msg "WARN: chown failed for WHM files"
    chmod 0755 "${WHM_DIR}" "${WHM_DIR}/lib" "${WHM_DIR}/index.php" || true
    find "${WHM_DIR}/lib" -type f -exec chmod 0644 {} + || true
    chmod 0644 "${WHM_ICON}" || true
  else
    log_msg "ERROR: failed to restore WHM files during postupcp"
  fi

  if [[ ! -f "/var/cpanel/apps/bimi_manager.conf" && -x "${APPCONFIG_BIN}" ]]; then
    if ! app_out="$("${APPCONFIG_BIN}" "${PKG_DIR}/whm/bimi_manager.conf" 2>&1)"; then
      log_msg "ERROR: register_appconfig failed during postupcp: ${app_out}"
    fi
  fi
fi

# Verify Feature List integration remains enabled after upcp
CP_PHP="/usr/local/cpanel/3rdparty/bin/php"
if [[ -x "${CP_PHP}" && -f "${PKG_DIR}/scripts/sync_features.php" ]]; then
  if ! feat_out="$("${CP_PHP}" "${PKG_DIR}/scripts/sync_features.php" 2>&1)"; then
    log_msg "ERROR: sync_features failed during postupcp: ${feat_out}"
  fi
fi

exit 0
