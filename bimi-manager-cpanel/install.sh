#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "HATA / ERROR: Bu kurulum root kullanicisi ile calistirilmalidir (must be run as root)." >&2
  exit 1
fi

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
STORE_DIR="/var/cpanel/bimi_manager"
PKG_DIR="${STORE_DIR}/package"
CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
WHM_CGI_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/bimi_manager"
WHM_ADDON_ICONS="/usr/local/cpanel/whostmgr/docroot/addon_plugins"

INSTALLER="/usr/local/cpanel/scripts/install_plugin"
APPCONFIG_BIN="/usr/local/cpanel/bin/register_appconfig"
HOOKS_BIN="/usr/local/cpanel/bin/manage_hooks"
CP_PHP="/usr/local/cpanel/3rdparty/bin/php"
SPRITE_GEN="/usr/local/cpanel/bin/sprite_generator"

for req in "${INSTALLER}" "${APPCONFIG_BIN}" "${CP_PHP}" "/usr/local/cpanel/php/cpanel.php" "/usr/local/cpanel/php/WHM.php"; do
  if [[ ! -e "${req}" ]]; then
    echo "HATA / ERROR: Gerekli cPanel/WHM bileseni bulunamadi: ${req}" >&2
    exit 1
  fi
done

if [[ ! -f "${SRC_DIR}/install.json" || ! -f "${SRC_DIR}/cpanel/index.live.php" || ! -f "${SRC_DIR}/whm/index.php" ]]; then
  echo "HATA / ERROR: Paket yapisi eksik. ZIP dosyasini tam olarak cikarin." >&2
  exit 1
fi

echo "==> [0/6] PHP eklentileri ve dosya sistemi izinleri dogrulaniyor..."
if ! "${CP_PHP}" -r '
  $required = ["dom", "curl", "openssl", "json"];
  $missing = [];
  foreach ($required as $ext) {
    if (!extension_loaded($ext)) {
      $missing[] = $ext;
    }
  }
  if (!empty($missing)) {
    fwrite(STDERR, "HATA / ERROR: Gerekli cPanel PHP eklentileri eksik: " . implode(", ", $missing) . "\n");
    exit(1);
  }
'; then
  exit 1
fi

for wr_dir in "/var/cpanel" "${CPANEL_BASE}" "/usr/local/cpanel/whostmgr/docroot/cgi"; do
  if [[ ! -d "${wr_dir}" || ! -w "${wr_dir}" ]]; then
    echo "HATA / ERROR: Dizin mevcut degil veya yazma izni yok: ${wr_dir}" >&2
    exit 1
  fi
done

echo "==> [1/6] Kalici paket deposu hazirlaniyor (${STORE_DIR})..."
mkdir -p "${STORE_DIR}"
chmod 0700 "${STORE_DIR}"
SRC_REAL="$(readlink -f "${SRC_DIR}" 2>/dev/null || printf '%s' "${SRC_DIR}")"
PKG_REAL="$(readlink -f "${PKG_DIR}" 2>/dev/null || printf '%s' "${PKG_DIR}")"
if [[ "${SRC_REAL}" != "${PKG_REAL}" ]]; then
  rm -rf -- "${PKG_DIR}"
  mkdir -p "${PKG_DIR}"
  cp -a "${SRC_DIR}/." "${PKG_DIR}/"
fi
chown -R root:root "${STORE_DIR}"
chmod +x "${PKG_DIR}/install.sh" "${PKG_DIR}/uninstall.sh" "${PKG_DIR}/hooks/postupcp.sh"

echo "==> [2/6] Resmi cPanel Plugin File (.tar.gz) arsivi olusturuluyor..."
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf -- "${STAGE_DIR}"' EXIT
mkdir -p "${STAGE_DIR}/bimi_manager/lib"
cp -f "${PKG_DIR}/install.json" "${STAGE_DIR}/install.json"
cp -f "${PKG_DIR}/bimi_manager.svg" "${STAGE_DIR}/bimi_manager.svg"
cp -f "${PKG_DIR}/bimi_manager.png" "${STAGE_DIR}/bimi_manager.png"
cp -f "${PKG_DIR}/cpanel/index.live.php" "${STAGE_DIR}/bimi_manager/index.live.php"
cp -a "${PKG_DIR}/lib/." "${STAGE_DIR}/bimi_manager/lib/"
tar -czf "${STORE_DIR}/bimi_manager.tar.gz" -C "${STAGE_DIR}" .
chmod 0644 "${STORE_DIR}/bimi_manager.tar.gz"

echo "==> [3/6] cPanel Jupiter arayuzu kuruluyor..."
mkdir -p "${CPANEL_BASE}/icons" "${PLUGIN_DIR}"
cp -f "${PKG_DIR}/cpanel/index.live.php" "${PLUGIN_DIR}/index.live.php"
rm -rf -- "${PLUGIN_DIR}/lib"
mkdir -p "${PLUGIN_DIR}/lib"
cp -R "${PKG_DIR}/lib/." "${PLUGIN_DIR}/lib/"
cp -f "${PKG_DIR}/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.svg"
cp -f "${PKG_DIR}/bimi_manager.png" "${CPANEL_BASE}/icons/bimi_manager.png"
chown -R root:root "${PLUGIN_DIR}" "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png"
find "${PLUGIN_DIR}" -type d -exec chmod 0755 {} +
find "${PLUGIN_DIR}" -type f -exec chmod 0644 {} +
chmod 0644 "${CPANEL_BASE}/icons/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.png"

"${INSTALLER}" "${STORE_DIR}/bimi_manager.tar.gz" --theme=jupiter

if [[ -x "${SPRITE_GEN}" && -d "${CPANEL_BASE}/assets/application_icons" ]]; then
  "${SPRITE_GEN}" --theme jupiter \
    --source-directory "${CPANEL_BASE}/assets/application_icons" \
    --target-directory "${CPANEL_BASE}/assets/application_icons" >/dev/null 2>&1 || true
fi

echo "==> [4/6] Tum cPanel ozellik listelerinde (Feature Lists) bimi_manager etkinlestiriliyor..."
if ! "${CP_PHP}" "${PKG_DIR}/scripts/sync_features.php"; then
  echo "HATA / ERROR: WHM Feature Lists guncellenemedi. Yukaridaki ciktiyi kontrol edin." >&2
  exit 1
fi

echo "==> [5/6] WHM Root Eklentisi AppConfig ile kaydediliyor..."
mkdir -p "${WHM_CGI_DIR}" "${WHM_ADDON_ICONS}"
cp -f "${PKG_DIR}/whm/index.php" "${WHM_CGI_DIR}/index.php"
rm -rf -- "${WHM_CGI_DIR}/lib"
mkdir -p "${WHM_CGI_DIR}/lib"
cp -R "${PKG_DIR}/lib/." "${WHM_CGI_DIR}/lib/"
cp -f "${PKG_DIR}/bimi_manager.png" "${WHM_ADDON_ICONS}/bimi_manager.png"
chown -R root:root "${WHM_CGI_DIR}" "${WHM_ADDON_ICONS}/bimi_manager.png"
chmod 0755 "${WHM_CGI_DIR}" "${WHM_CGI_DIR}/lib" "${WHM_CGI_DIR}/index.php"
find "${WHM_CGI_DIR}/lib" -type f -exec chmod 0644 {} +
chmod 0644 "${WHM_ADDON_ICONS}/bimi_manager.png"

"${APPCONFIG_BIN}" "${PKG_DIR}/whm/bimi_manager.conf"

echo "==> [6/6] cPanel/WHM guncelleme kalicilik hook'u (System::upcp) kaydediliyor..."
if [[ -x "${HOOKS_BIN}" ]]; then
  "${HOOKS_BIN}" delete script "${PKG_DIR}/hooks/postupcp.sh" --manual --category System --event upcp --stage post >/dev/null 2>&1 || true
  "${HOOKS_BIN}" add script "${PKG_DIR}/hooks/postupcp.sh" --manual --category System --event upcp --stage post
fi

echo
echo "================================================================="
echo "BIMI Manager basariyla kuruldu!"
echo " - cPanel: Email kategorisi altinda tum hesaplarda gorunur."
echo " - WHM:    Plugins > BIMI Manager altinda root yonetimi aktiftir."
echo " - Guncelleme kaliciligi: Resmi install_plugin + AppConfig + System::upcp hook."
echo "================================================================="
