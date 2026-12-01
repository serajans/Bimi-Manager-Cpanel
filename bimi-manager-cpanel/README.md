# BIMI Manager for cPanel & WHM (v1.2.1 — CloudLinux 8.10 / Jupiter)

Kurumsal BIMI yönetimi için hazırlanmış, **cPanel (Jupiter)** ve **WHM (Root)** çift arayüzlü eklenti paketidir.

## Özellikler

- **cPanel Email Kategorisi & Tam Hesap İzolasyonu**: Her cPanel kullanıcısı `Email` kategorisindeki **BIMI Manager** simgesi üzerinden yalnızca kendi hesabındaki alan adlarını (ana domain, addon, parked, subdomain) görür ve yönetir.
- **WHM Root Paneli (`Plugins » BIMI Manager`)**: Sunucu yöneticisi tüm sunucu genelindeki alan adlarını sayfalama ve arama ile denetleyebilir, logo yükleyebilir ve DNS kaydı güncelleyebilir.
- **Otomatik cPanel/WHM DNS Yönetimi**: Yerel/kümelenmiş DNS bölgelerini modern UAPI `DNS::parse_zone` / `DNS::mass_edit_zone` ve WHM API 1 `parse_dns_zone` / `mass_edit_dns_zone` ile güvenli şekilde oluşturur, günceller veya siler.
- **Harici DNS Sağlayıcı Otomasyonu (SSRF Korumalı)**: Yetkili NS kayıtları hariciyse otomatik tespit eder; **Cloudflare API v4**, **Hetzner DNS**, **DigitalOcean DNS**, **Bunny.net DNS** veya **Özel HTTPS Webhook** üzerinden `_bimi` TXT kaydını senkronize eder. Tüm giden HTTPS isteklerinde özel/yerel IP aralıkları, yönlendirme sıçramaları (`CURLOPT_FOLLOWLOCATION` kapalı, hop bazlı IP doğrulama) ve DNS rebinding (`CURLOPT_RESOLVE`) engellenir.
- **SVG Tiny-PS Yükleme, Doğrulama ve Canlı SHA-256 Kontrolü**:
  - SVG dosyasını doğrudan alan adının kendi cPanel dosya alanına (`<docroot>/.well-known/bimi/`) `Fileman::save_file_content` ile güvenli şekilde yükler ve canlı HTTPS yayınının SHA-256 hash eşleşmesini doğrular.
  - SVG Tiny-PS kurallarını (`version="1.2"`, `baseProfile="tiny-ps"`, kare `viewBox`, `<title>`, maks. 32 KB, `x`/`y` yasağı, `<!DOCTYPE>`/`<script>`/`<style>`/`<foreignObject>`/`<image>`/animasyon/harici URI yasağı) denetler.
- **Sıkı VMC / CMC Sertifika Kontrolü (`a=`)**: PEM sertifika zincirini HTTPS üzerinden çeker; geçerlilik tarihleri, SAN eşleşmesi, zorunlu BIMI EKU OID (`1.3.6.1.5.5.7.3.31`), zorunlu Logotype uzantısı (`1.3.6.1.5.5.7.1.12`) ve CA güven zinciri doğrulamasını uygular (kendinden imzalı veya standart TLS sertifikalarını reddeder).
- **DMARC Üst Alan Adı + Alt Alan Adı Tanılama**: Hem gönderen alan adını hem de organizasyon (üst) alan adını (`_dmarc.<org-domain>` + `sp=`) birlikte denetler; uygun değilse nedenini açıklar. **Mevcut SPF, DKIM ve DMARC kayıtlarına asla dokunmaz.**
- **Şifreli Sır Saklama, Fail-Closed CSRF ve Audit Log**: API anahtarları `0600` izinli atomik dosyalarda `libsodium` / `AES-256-GCM` ile şifreli saklanır; tüm kritik işlemler `audit.log` dosyasına kaydedilir.

## Kurulum (CloudLinux 8.10 / WHM-cPanel Sunucuda Root Olarak)

1. `bimi-manager-cpanel-v1.2.1.zip` ve `bimi-manager-cpanel-v1.2.1.zip.sha256` dosyalarını sunucuya indirin.
2. SHA-256 bütünlüğünü doğrulayın ve açıp `install.sh` betiğini çalıştırın:
   ```bash
   sha256sum -c bimi-manager-cpanel-v1.2.1.zip.sha256
   unzip -o bimi-manager-cpanel-v1.2.1.zip -d /root/
   cd /root/bimi-manager-cpanel
   bash install.sh
   ```

## Kaldırma

```bash
bash /var/cpanel/bimi_manager/package/uninstall.sh
# İsteğe bağlı olarak WHM yapılandırma/anahtar dosyalarını da silmek için:
bash /var/cpanel/bimi_manager/package/uninstall.sh --purge-config
```
*(Kaldırma işlemi cPanel/WHM arayüz kayıtlarını, Feature Manager iznini, AppConfig'i ve `upcp` hook'unu temizler; alan adlarındaki DNS BIMI TXT kayıtlarını ve yüklenmiş SVG logolarını silmez.)*
