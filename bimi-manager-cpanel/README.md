# BIMI Manager for cPanel & WHM (CloudLinux 8.10 / Jupiter)

Kurumsal BIMI yönetimi için hazırlanmış, **cPanel (Jupiter)** ve **WHM (Root)** çift arayüzlü eklenti paketidir.

## Özellikler

- **cPanel Email Kategorisi & Tam Hesap İzolasyonu**: Her cPanel kullanıcısı `Email` kategorisindeki **BIMI Manager** simgesi üzerinden yalnızca kendi hesabındaki alan adlarını (ana domain, addon, parked, subdomain) görür ve yönetir.
- **WHM Root Paneli (`Plugins » BIMI Manager`)**: Sunucu yöneticisi tüm sunucu genelindeki alan adlarını ve hesapları tek ekrandan denetleyebilir, logo yükleyebilir ve DNS kaydı güncelleyebilir.
- **Otomatik cPanel/WHM DNS Yönetimi**: Yerel/kümelenmiş DNS bölgelerini modern UAPI `DNS::parse_zone` / `DNS::mass_edit_zone` ve WHM API 1 `parse_dns_zone` / `mass_edit_dns_zone` ile güvenli şekilde oluşturur, günceller veya siler.
- **Harici DNS Sağlayıcı Otomasyonu**: Alan adının yetkili NS kayıtları hariciyse otomatik tespit eder; yapılandırılan API anahtarı ile **Cloudflare API v4**, **Hetzner DNS**, **DigitalOcean DNS**, **Bunny.net DNS** veya **Özel HTTPS Webhook** üzerinden `_bimi` TXT kaydını otomatik senkronize eder.
- **SVG Tiny-PS Yükleme ve Teknik Doğrulama**:
  - SVG dosyasını doğrudan alan adının kendi cPanel dosya alanına (`<docroot>/.well-known/bimi/`) `Fileman::save_file_content` ile güvenli şekilde yükler.
  - SVG Tiny-PS kurallarını doğrular (`version="1.2"`, `baseProfile="tiny-ps"`, kare `viewBox`, `<title>`, maks. 32 KB, `x`/`y` yasağı, `<script>`/`<style>`/`<foreignObject>`/`<image>`/animasyon/harici URI yasağı).
  - İsteğe bağlı güvenli normalizasyon ile Figma/Illustrator dışa aktarımlarını Tiny-PS uyumlu hale getirir ve kare/yuvarlak gelen kutusu önizlemesi sunar.
- **VMC / CMC Sertifika Kontrolü (`a=`)**: PEM sertifika zincirini HTTPS üzerinden çeker; OpenSSL ile geçerlilik tarihleri, SAN eşleşmesi, BIMI EKU OID (`1.3.6.1.5.5.7.3.31`), Logotype (`1.3.6.1.5.5.7.1.12`) ve VMC/CMC mark tipini denetler.
- **DMARC / SPF / DKIM Salt Okunur Tanılama**: DMARC politika eksikliklerini (`p=none`, `pct<100`, `sp=none`, çoklu kayıt, eksik kayıt) nedenleriyle açıklar. **Mevcut SPF, DKIM ve DMARC kayıtlarına asla dokunmaz.**
- **Güncelleme Kalıcılığı**: Resmi `/usr/local/cpanel/scripts/install_plugin`, `/usr/local/cpanel/bin/register_appconfig` ve `System::upcp` post-hook ile cPanel/WHM güncellemelerinde korunur.

## Kurulum (CloudLinux 8.10 / WHM-cPanel Sunucuda Root Olarak)

1. `bimi-manager-cpanel-v1.0.0.zip` dosyasını sunucuya yükleyin (ör. `/root/`).
2. Açın ve root olarak `install.sh` betiğini çalıştırın:
   ```bash
   unzip bimi-manager-cpanel-v1.0.0.zip -d /root/
   cd /root/bimi-manager-cpanel
   bash install.sh
   ```
3. Kurulumdan sonra:
   - Tüm cPanel hesaplarında **Email → BIMI Manager** simgesi görünür.
   - WHM'de **Plugins → BIMI Manager** menüsü root yönetici için aktif olur.

## Kaldırma

```bash
cd /root/bimi-manager-cpanel
bash uninstall.sh
```
*(Kaldırma işlemi cPanel/WHM arayüz kayıtlarını, AppConfig'i ve upcp hook'unu temizler; alan adlarındaki DNS BIMI TXT kayıtlarını ve yüklenmiş SVG logolarını silmez.)*

## Harici DNS Sağlayıcıları Hakkında Not

Alan adının yetkili nameserver kayıtları Cloudflare vb. harici bir DNS sağlayıcısında barınıyorsa, cPanel/WHM API yalnızca sunucudaki yerel zone dosyasını değiştirebilir. Harici sağlayıcının otomatik güncellenmesi için eklenti içindeki **Harici DNS Sağlayıcı Otomatik Yönetimi** bölümünden ilgili sağlayıcının API anahtarını tanımlamanız yeterlidir. Anahtarlar cPanel kullanıcılarında `~/.bimi_manager/config.json` (`0600`), WHM'de `/var/cpanel/bimi_manager/config.json` (`0600`) içinde izole olarak saklanır.
