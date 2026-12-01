#!/bin/bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "HATA: Bu kurulum root kullanıcısı ile çalıştırılmalıdır."
  exit 1
fi

CPANEL_BASE="/usr/local/cpanel/base/frontend/jupiter"
PLUGIN_DIR="${CPANEL_BASE}/bimi_manager"
INSTALLER="/usr/local/cpanel/scripts/install_plugin"

if [[ ! -x "${INSTALLER}" ]]; then
  echo "HATA: cPanel install_plugin aracı bulunamadı. Bu sunucuda cPanel/Jupiter kontrol edin."
  exit 1
fi
if [[ ! -f "$(dirname "$0")/install.json" || ! -f "$(dirname "$0")/bimi_manager/index.live.php" ]]; then
  echo "HATA: Paket yapısı eksik. ZIP dosyasını önce bir klasöre çıkarın."
  exit 1
fi

mkdir -p "${CPANEL_BASE}/icons"
mkdir -p "${PLUGIN_DIR}"
cp -a "$(dirname "$0")/bimi_manager/." "${PLUGIN_DIR}/"
cp -f "$(dirname "$0")/bimi_manager.svg" "${CPANEL_BASE}/icons/bimi_manager.svg"
chown -R root:root "${PLUGIN_DIR}" "${CPANEL_BASE}/icons/bimi_manager.svg"
find "${PLUGIN_DIR}" -type d -exec chmod 0755 {} \;
find "${PLUGIN_DIR}" -type f -exec chmod 0644 {} \;
chmod 0644 "${CPANEL_BASE}/icons/bimi_manager.svg"

"${INSTALLER}" "$(dirname "$0")" --theme=jupiter

echo
echo "BIMI Manager cPanel Email bölümüne kaydedildi."
echo "cPanel'e giriş yapıp Email bölümünü yenileyin."
echo "Not: Bu bir önizleme sürümüdür; önce test hesabında deneyin."
