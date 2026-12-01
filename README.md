# BIMI Manager for cPanel & WHM

CloudLinux 8.10 ve modern cPanel/WHM (Jupiter teması) sunucuları için geliştirilmiş; hem **cPanel hesap kullanıcılarının** hem de **WHM root yöneticisinin** kullanabildiği kurumsal **BIMI (Brand Indicators for Message Identification)** yönetim eklentisi.

---

## İçindekiler

- [Öne Çıkan Özellikler](#öne-çıkan-özellikler)
- [Yapılan Geliştirmeler (Prototip → Üretim)](#yapılan-geliştirmeler-prototip--üretim)
- [Mimari ve Güvenlik İlkeleri](#mimari-ve-güvenlik-ilkeleri)
- [Depo Yapısı](#depo-yapısı)
- [Kurulum Adımları (CloudLinux 8.10 / WHM-cPanel)](#kurulum-adımları-cloudlinux-810--whm-cpanel)
- [Harici DNS Sağlayıcıları Nasıl Yönetilir?](#harici-dns-sağlayıcıları-nasıl-yönetilir)
- [Kaldırma](#kaldırma)
- [Doğrulama Durumu](#doğrulama-durumu)

---

## Öne Çıkan Özellikler

- **cPanel Email Kategorisi ve Tüm Hesaplarda Görünürlük:** `install.json` ile Jupiter temasının `email` grubuna eklenir. Kurulum betiği aktif tüm WHM Feature List'lerde (`disabled` hariç) `bimi_manager=1` ayarını mevcut izinleri bozmadan etkinleştirir; kurulum sonrasında tüm cPanel hesaplarında simge görünür.
- **Hesap Bazlı Yetki İzolasyonu (cPanel):** Her cPanel kullanıcısı LiveAPI (`DomainInfo::domains_data`) üzerinden **yalnızca kendi hesabına ait** ana domain, addon, parked ve subdomain kayıtlarını görür ve yönetir.
- **WHM Root Paneli (`Plugins » BIMI Manager`):** AppConfig (`acls=all`, `user=root`) ile korunan WHM arayüzü üzerinden sunucu yöneticisi tüm hesaplardaki tüm domainleri tek tabloda (**Sunucu Genel Bakış**) tarayabilir, logo yükleyebilir ve DNS yönetebilir.
- **SVG Tiny-PS Yükleme, Teknik Doğrulama ve Önizleme:**
  - SVG logosunu doğrudan alan adının kendi document root'una (`<docroot>/.well-known/bimi/`) `Fileman::save_file_content` ile kaydeder.
  - Resmi BIMI SVG Tiny-PS kurallarını denetler: `version="1.2"`, `baseProfile="tiny-ps"`, kare (`1:1`) `viewBox`, `<title>` etiketi, maksimum **32 KB (32.768 bayt)** boyut, root `x`/`y` yasağı; `<!DOCTYPE>`, `<script>`, `<style>`, `<foreignObject>`, `<image>`, SMIL animasyon, `on*` event nitelikleri ve harici URI yasağı.
  - İsteğe bağlı güvenli normalizasyon ile Illustrator/Figma SVG çıktılarındaki gereksiz editör meta verilerini ve güvenli satır içi stilleri Tiny-PS uyumlu hale getirir; kare ve yuvarlak gelen kutusu avatar önizlemesi sunar.
- **VMC / CMC Sertifika Kontrolü (`a=`):** HTTPS üzerinden PEM sertifika zincirini çeker; OpenSSL ile geçerlilik tarihlerini, SAN alan adı eşleşmesini, BIMI EKU OID (`1.3.6.1.5.5.7.3.31`), Logotype uzantısını (`1.3.6.1.5.5.7.1.12`) ve VMC/CMC mark tipini analiz eder.
- **DMARC / SPF / DKIM Salt Okunur Tanılama:**
  - DMARC kaydının neden BIMI için uygun olmadığını açıkça listeler (kayıt eksikliği, `p=none`, alt alan adında `sp=none`, `pct < 100`, çoklu `v=DMARC1` kaydı, üst alan adı fallback'i).
  - Mevcut SPF ve DKIM kayıtlarını salt okunur denetleyip raporlar.
  - **Mevcut SPF, DKIM ve DMARC kayıtlarına asla dokunmaz, değiştirmez veya silmez.**
- **Otomatik Yerel ve Harici DNS Yönetimi:**
  - Yerel cPanel/WHM DNS bölgelerinde modern `DNS::parse_zone` / `DNS::mass_edit_zone` (ve WHM `parse_dns_zone` / `mass_edit_dns_zone`) ile `_bimi` TXT kayıtlarını otomatik oluşturur, günceller veya siler.
  - Alan adının yetkili NS kayıtlarının harici bir sağlayıcıda olduğunu tespit ettiğinde, yapılandırılmış API anahtarı ile **Cloudflare API v4**, **Hetzner DNS**, **DigitalOcean DNS**, **Bunny.net DNS** veya **Özel HTTPS Webhook** üzerinden kaydı otomatik senkronize eder.
- **cPanel/WHM Güncelleme Kalıcılığı:** Resmi `/usr/local/cpanel/scripts/install_plugin`, `/usr/local/cpanel/bin/register_appconfig` ve `System::upcp` (`post`) hook'u ([hooks/postupcp.sh](bimi-manager-cpanel/hooks/postupcp.sh)) ile `upcp` güncellemelerinden sonra eklenti varlığı korunur.
- **TR / EN Çoklu Dil Desteği:** Arayüz üzerinden tek tıkla Türkçe ve İngilizce arasında geçiş yapılabilir.

---

## Yapılan Geliştirmeler (Prototip → Üretim)

Depodaki ilk prototip ([BIMI-Manager-cPanel-Preview](BIMI-Manager-cPanel-Preview)) incelenip üretim paketi ([bimi-manager-cpanel](bimi-manager-cpanel)) baştan mimarilendirilirken çözülen başlıca sorunlar ve eklenen yetenekler:

1. **LiveAPI `cpanelresult` Ayrıştırma Hatası Düzeltildi:** Prototipte `apiData()` `cpanelresult` zarfını açmadığı için canlı cPanel sunucularında domain listesi ve API 2 yanıtları boş kalıyordu; [CpanelAdapter.php](bimi-manager-cpanel/lib/CpanelAdapter.php) ile UAPI ve API 2 yanıtları doğru biçimde ayrıştırıldı.
2. **POST Doğrulama Akışı ve CSRF Koruması Eklendi:** Geçersiz domain POST'larında `$selected` üzerine yazma hatası giderildi; `cpsrvd` çerez/oturum çakışması yaratmayan zaman ve kullanıcı bağlı HMAC CSRF token mekanizması eklendi.
3. **Deprecated API 2 Yerine Modern UAPI / WHM API 1:** `ZoneEdit::add_zone_record` yerine SOA `serial` kontrollü `DNS::parse_zone` + `DNS::mass_edit_zone` ve WHM `parse_dns_zone` + `mass_edit_dns_zone` kullanıldı; alt alan adları için üst zone çözümleme desteği eklendi.
4. **Tema Bütünlüğü:** İzole HTML sayfası yerine cPanel'de `$cpanel->header('BIMI Manager', 'bimi_manager')` / `$cpanel->footer()`, WHM'de `WHM::header()` / `WHM::footer()` kullanıldı.
5. **Yeni Yetenekler:** WHM Root paneli, SVG Tiny-PS yükleme/doğrulama/normalizasyon, VMC/CMC PEM sertifika kontrolü, DMARC neden analizi, harici DNS sağlayıcı API otomasyonu, 48×48 SVG + PNG ikonlar, CloudLinux 8.10 uyumlu kurulum/kaldırma ve `upcp` kalıcılık hook'u eklendi.

---

## Mimari ve Güvenlik İlkeleri

```mermaid
flowchart LR
    User["cPanel Kullanıcısı (Email > BIMI Manager)"] --> CP["cPanel LiveAPI<br/>CpanelAdapter"]
    Admin["WHM Root (Plugins > BIMI Manager)"] --> WHM["WHM API 1<br/>WhmAdapter"]
    CP --> Core["Paylaşılan Çekirdek<br/>SvgTinyPsValidator · VmcValidator · DnsInspector"]
    WHM --> Core
    Core --> Guard{"Güvenlik Kilidi<br/>Sadece *_bimi* TXT"}
    Guard --> LocalDNS["cPanel / WHM DNS Zone<br/>mass_edit_zone"]
    Guard --> ExtDNS["Harici DNS API<br/>Cloudflare · Hetzner · DO · Bunny · Webhook"]
    Core --> Fileman["cPanel Fileman API<br/>Hesap Document Root (.well-known/bimi)"]
```

- **Salt Okunur Auth İlkesi:** [DnsZoneHelper::assertBimiWriteAllowed()](bimi-manager-cpanel/lib/DnsZoneHelper.php) `TXT` dışındaki kayıt tiplerini ve `_bimi` dışındaki tüm host adlarını (`_dmarc`, `_domainkey`, apex SPF vb.) yazma/silme işlemlerinde istisna fırlatarak engeller.
- **Root Symlink Koruması:** WHM root arayüzünden bir müşterinin alan adına SVG kaydederken doğrudan root olarak dosya açmak yerine hedef kullanıcının `Fileman::mkdir` / `Fileman::save_file_content` API'si kullanılır.
- **İzole Sır Saklama:** Harici DNS API anahtarları cPanel kullanıcılarında `~/.bimi_manager/config.json`, WHM'de `/var/cpanel/bimi_manager/config.json` altında `0600` izinle saklanır.
- **PHP Uyumluluğu:** `array_is_list` vb. PHP 8.1+ zorunlu fonksiyonlara bağımlılık olmadan PHP 7.4–8.3+ aralığında çalışır.

---

## Depo Yapısı

```text
.
├── README.md                          # Proje genel dokümantasyonu ve kurulum rehberi
├── bimi-manager-cpanel-v1.0.0.zip     # Doğrudan sunucuya yüklenebilir kurulum ZIP paketi
├── bimi-manager-cpanel/               # Ana üretim eklenti paketi (cPanel + WHM)
│   ├── install.json                   # cPanel Jupiter Email grubu eklenti tanımı
│   ├── install.sh                     # Root kurulum betiği (CloudLinux 8.10 / WHM-cPanel)
│   ├── uninstall.sh                   # Temiz kaldırma betiği
│   ├── bimi_manager.svg               # 48x48 Jupiter SVG ikonu
│   ├── bimi_manager.png               # 48x48 PNG ikonu (Jupiter fallback & WHM)
│   ├── cpanel/
│   │   └── index.live.php             # cPanel kullanıcı arayüzü (LiveAPI)
│   ├── whm/
│   │   ├── bimi_manager.conf          # WHM AppConfig kaydı (root / acls=all)
│   │   └── index.php                  # WHM root yönetici arayüzü
│   ├── lib/                           # Paylaşılan çekirdek PHP modülleri
│   │   ├── AdapterInterface.php
│   │   ├── CpanelAdapter.php
│   │   ├── WhmAdapter.php
│   │   ├── DnsZoneHelper.php
│   │   ├── DnsInspector.php
│   │   ├── ExternalDnsManager.php
│   │   ├── SvgTinyPsValidator.php
│   │   ├── VmcValidator.php
│   │   ├── SettingsStore.php
│   │   ├── UiRenderer.php
│   │   ├── i18n.php
│   │   └── bootstrap.php
│   ├── hooks/
│   │   └── postupcp.sh                # System::upcp güncelleme kalıcılık hook'u
│   ├── scripts/
│   │   ├── sync_features.php          # Tüm Feature List'lerde bimi_manager=1 etkinleştirici
│   │   ├── build_zip.sh               # Linux ZIP paketleyici
│   │   └── build_zip.ps1              # Windows PowerShell LF + ZIP paketleyici
│   └── README.md
└── BIMI-Manager-cPanel-Preview/       # İlk prototip/önizleme sürümü (referans)
```

---

## Kurulum Adımları (CloudLinux 8.10 / WHM-cPanel)

### Yöntem 1: Hazır ZIP Paketi ile Kurulum (Önerilen)

1. Sunucunuza SSH ile `root` olarak bağlanın.
2. [bimi-manager-cpanel-v1.0.0.zip](bimi-manager-cpanel-v1.0.0.zip) dosyasını sunucuya indirin veya yükleyin ve açın:
   ```bash
   cd /root
   curl -L -o bimi-manager-cpanel-v1.0.0.zip \
     https://github.com/serajans/Bimi-Manager-Cpanel/raw/main/bimi-manager-cpanel-v1.0.0.zip
   unzip -o bimi-manager-cpanel-v1.0.0.zip
   cd bimi-manager-cpanel
   bash install.sh
   ```

### Yöntem 2: Git Clone ile Kurulum

```bash
cd /root
git clone https://github.com/serajans/Bimi-Manager-Cpanel.git
cd Bimi-Manager-Cpanel/bimi-manager-cpanel
bash install.sh
```

### Kurulum Betiği Neleri Yapar?

1. Eklenti paketinin kalıcı kopyasını `/var/cpanel/bimi_manager/package/` altına ve resmi eklenti arşivini `/var/cpanel/bimi_manager/bimi_manager.tar.gz` yoluna yerleştirir.
2. cPanel Jupiter arayüz dosyalarını `/usr/local/cpanel/base/frontend/jupiter/bimi_manager/` altına kopyalar ve `/usr/local/cpanel/scripts/install_plugin --theme=jupiter` çalıştırır.
3. WHM Feature Manager'daki aktif tüm özellik listelerinde (`disabled` hariç) `bimi_manager=1` ayarını etkinleştirerek eklentinin tüm cPanel hesaplarında görünmesini sağlar.
4. WHM yönetici arayüzünü `/usr/local/cpanel/whostmgr/docroot/cgi/bimi_manager/` altına kurup `/usr/local/cpanel/bin/register_appconfig` ile kaydeder.
5. cPanel/WHM güncellemelerinde kalıcılık için `System::upcp` (`post`) hook'unu kaydeder.

Kurulum sonrası:
- **cPanel:** Herhangi bir cPanel hesabında **Email → BIMI Manager** altında görünür.
- **WHM:** Root oturumuyla **Plugins → BIMI Manager** altında görünür.

---

## Harici DNS Sağlayıcıları Nasıl Yönetilir?

Bir alan adının yetkili NS kayıtları sunucu dışındaki bir sağlayıcıda (ör. Cloudflare) barınıyorsa, cPanel/WHM API yalnızca sunucudaki yerel DNS bölgesini düzenleyebilir. Eklenti bu durumu otomatik olarak tespit eder ve **Harici DNS Sağlayıcı Otomatik Yönetimi** paneli üzerinden desteklenen sağlayıcılara doğrudan API ile `_bimi` TXT kaydını yazar:

- **Cloudflare API v4** (`Bearer API Token` veya `Global Key + Email`)
- **Hetzner DNS API** (`Auth-API-Token`)
- **DigitalOcean DNS API** (`Bearer Token`)
- **Bunny.net DNS API** (`AccessKey`)
- **Özel HTTPS Webhook** (`JSON POST`: `action`, `domain`, `selector`, `fqdn`, `record_type`, `value`, `ttl`)

---

## Kaldırma

Sunucuda `root` olarak kurulum dizininde veya kalıcı paket dizininde çalıştırın:

```bash
bash /var/cpanel/bimi_manager/package/uninstall.sh
```

> Kaldırma betiği cPanel/WHM arayüz kayıtlarını, AppConfig'i ve `upcp` hook'unu kaldırır; alan adlarına eklenmiş BIMI DNS TXT kayıtlarını ve yüklenmiş SVG logolarını silmez.

---

## Doğrulama Durumu

- Tüm PHP dosyalarında `php -l` sözdizimi denetimi başarılıdır.
- Mock'lı LiveAPI, `whmapi1`, DNS, SVG Tiny-PS, VMC PEM, harici DNS API ve CSRF testlerinde **44 doğrulama** geçmiştir (yerel Windows PHP CLI'da `php_openssl.dll` bulunmadığı için canlı anahtar üretme adımı atlanmıştır).
- ZIP arşivi ve tüm betiklerde Unix LF (`\n`) satır sonu kullanıldığı doğrulanmıştır; canlı CloudLinux 8.10 + cPanel/WHM sunucusunda kurulum ve gerçek DNS/VMC API çağrıları sunucuda test edilmelidir.
