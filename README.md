# BIMI Manager for cPanel & WHM (v1.2.1)

CloudLinux 8.10 ve modern cPanel/WHM (Jupiter teması) sunucuları için geliştirilmiş; hem **cPanel hesap kullanıcılarının** hem de **WHM root yöneticisinin** kullanabildiği kurumsal **BIMI (Brand Indicators for Message Identification)** yönetim eklentisi.

---

## İçindekiler

- [Öne Çıkan Özellikler](#öne-çıkan-özellikler)
- [Güvenlik ve Mimari Sürüm Notları (v1.1.0–v1.2.1)](#v110-güvenlik-ve-mimari-iyileştirmeleri)
- [Mimari ve Güvenlik İlkeleri](#mimari-ve-güvenlik-ilkeleri)
- [Depo Yapısı](#depo-yapısı)
- [Kurulum Adımları (CloudLinux 8.10 / WHM-cPanel)](#kurulum-adımları-cloudlinux-810--whm-cpanel)
- [Harici DNS Sağlayıcıları Nasıl Yönetilir?](#harici-dns-sağlayıcıları-nasıl-yönetilir)
- [Kaldırma](#kaldırma)
- [Otomatik Testler ve CI](#otomatik-testler-ve-ci)
- Detaylı sürüm geçmişi için [CHANGELOG.md](CHANGELOG.md) dosyasına bakın.

---

## Öne Çıkan Özellikler

- **cPanel Email Kategorisi ve Tüm Hesaplarda Görünürlük:** `install.json` ile Jupiter temasının `email` grubuna eklenir. Kurulum betiği aktif tüm WHM Feature List'lerde (`disabled` hariç) `bimi_manager=1` ayarını mevcut izinleri bozmadan etkinleştirir ve hata durumunda sessizce geçmez.
- **Hesap Bazlı Yetki İzolasyonu (cPanel):** Her cPanel kullanıcısı LiveAPI (`DomainInfo::domains_data`) üzerinden **yalnızca kendi hesabına ait** ana domain, addon, parked ve subdomain kayıtlarını görür ve yönetir.
- **WHM Root Paneli (`Plugins » BIMI Manager`):** AppConfig (`acls=all`, `user=root`) ile korunan WHM arayüzü üzerinden sunucu yöneticisi tüm hesaplardaki tüm domainleri arama ve sayfalama ile (`25/50/100` sayfa başı, sınır olmadan) denetleyebilir.
- **SVG Tiny-PS Yükleme, Doğrulama ve Canlı SHA-256 Doğrulaması:**
  - SVG logosunu alan adının kendi document root'una (`<docroot>/.well-known/bimi/`) `Fileman::save_file_content` ile kaydeder ve yüklenen dosya ile canlı HTTPS URL içeriğinin SHA-256 özetini karşılaştırır.
  - Resmi BIMI SVG Tiny-PS kurallarını DOM XML ayrıştırıcı (`LIBXML_NONET`) ile denetler: `version="1.2"`, `baseProfile="tiny-ps"`, kare (`1:1`) `viewBox`, `<title>` etiketi, maksimum **32 KB**, root `x`/`y` yasağı; `<!DOCTYPE>`, `<script>`, `<style>`, `<foreignObject>`, `<image>`, SMIL animasyon, `on*` olay nitelikleri ve harici URI yasağı.
- **Sıkı VMC / CMC Sertifika Doğrulaması (`a=`):** PEM sertifika zincirini çeker; tarih geçerliliği, SAN eşleşmesi, zorunlu BIMI EKU OID (`1.3.6.1.5.5.7.3.31`), zorunlu PKIX Logotype uzantısı (`1.3.6.1.5.5.7.1.12`) ve güvenilir CA kök zincirini (`openssl_x509_checkpurpose` / `openssl_x509_verify`) doğrular. Kendinden imzalı veya sıradan TLS sertifikalarını kesin olarak reddeder.
- **DMARC Üst + Alt Alan Adı Enforcement Analizi:** BIMI Group kılavuzuna uygun olarak hem gönderen alt alan adının `_dmarc` kaydını hem de organizasyon (üst) alan adının (`_dmarc.<org-domain>`, `sp=`, `pct=100`, çoklu ccTLD desteği dahil) politikasını denetler. **Mevcut SPF, DKIM ve DMARC kayıtlarına asla dokunmaz.**
- **Otomatik Yerel ve Harici DNS Yönetimi:** Yerel DNS'te `DNS::parse_zone` / `DNS::mass_edit_zone` ve WHM `parse_dns_zone` / `mass_edit_dns_zone`; harici DNS'te Cloudflare, Hetzner, DigitalOcean, Bunny.net ve Özel HTTPS Webhook desteği sunar.
- **Audit Log & Şifreli Sır Saklama:** İşlemler `audit.log` içinde tutulur; API anahtarları symlink kontrollü `0700` dizin içinde atomik yazımla `libsodium` / `AES-256-GCM` ile şifreli saklanır.

---

## v1.1.0 Güvenlik ve Mimari İyileştirmeleri

- **SSRF ve DNS Rebinding Koruması:** `bimi_http_get()` ve `ExternalDnsManager` içindeki tüm giden HTTPS isteklerinde `CURLOPT_FOLLOWLOCATION` kapatıldı; özel/rezerve IPv4/IPv6 blokları (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:...`) engellendi, her yönlendirme adımı ayrı doğrulanıp `CURLOPT_RESOLVE` ile IP sabitlendi. Webhook ve dış DNS çağrılarında yönlendirme tamamen yasaklandı.
- **Fail-Closed CSRF:** Deterministik yedek anahtar kaldırıldı; güvenli rastgele anahtar yazılamadığında değişiklik işlemleri (`POST`) durdurulur.
- **Sıkı VMC/CMC Zincir Doğrulaması:** Eksik BIMI EKU / Logotype veya doğrulanamayan CA zinciri artık uyarı değil kesin hata olarak reddedilir.
- **DMARC Organizasyon Domain Kontrolü:** Alt alan adının kendi DMARC kaydı olsa bile üst organizasyon domaininin enforcement (`quarantine`/`reject`, `pct=100`) durumu ayrıca doğrulanır.
- **WHM 150 Domain Sınırı Kaldırıldı:** Sunucu genel bakış ekranına arama filtresi, sayfalama (`25/50/100`) ve isteğe bağlı canlı genel DNS sorgu anahtarı eklendi.
- **Kurulum/Kaldırma Sertleştirmesi:** `sync_features.php` hatasında kurulum sessizce devam etmez; `uninstall.sh` Feature Manager listelerinden `bimi_manager` iznini temizler (`--purge-config` seçeneği ile WHM sır/yapılandırma dosyalarını da kaldırır); ZIP paketleri için `.sha256` doğrulama dosyası üretilir.
- **Tekrar Çalıştırılabilir Test Paketi ve GitHub Actions CI:** `tests/run.php` ve `.github/workflows/ci.yml` eklendi.
- **v1.1.1 Ek Sertleştirmeleri:** `WhmAdapter::mass_edit_dns_zone` için resmi `whmapi1` CLI argüman sırası birincil hale getirildi; `CpanelAdapter` ve `WhmAdapter` `saveLogoFile()` için ortak `bimi_save_docroot_svg()` symlink/`realpath` koruması eklendi; `WhmAdapter` kullanıcı adı doğrulaması (`^[a-z0-9][a-z0-9_-]{0,31}$`) ve `listaccts` homedir güvenliği sıkılaştırıldı; `CpanelAdapter` domain/homedir önbellekleme ve API2 fail-closed `event.result` kontrolü eklendi; `bimi_is_blocked_ip` içine `fec0::/10`, Teredo (`2001::/32`), 6to4 (`2002::/16`) ve NAT64 (`64:ff9b::/96`) eklendi; literal IP'lerde `CURLOPT_RESOLVE` atlandı.
- **v1.1.2 Entrypoint & Hook Sertleştirmeleri:** `cpanel/index.live.php` ve `whm/index.php` içinde `header()`/`footer()` `try/catch/finally` içine alındı, ham istisna detayları `error_log` ile sunucu loguna yönlendirildi, `is_readable()` kontrolü eklendi; `SettingsStore::forCpanelUser()` geçersiz/boş home dizininde `/tmp` yerine fail-closed hata veriyor; `hooks/postupcp.sh` `lib/` dizinini tam yeniliyor, `WHM` `lib/` eksikliğini de denetliyor ve hataları `logger` ile syslog'a kaydediyor.
- **v1.2.0 Güvenilirlik, Yetki ve Doğrulama Güncellemeleri:**
  - WHM root modundan cPanel hesap depolarına yazarken `chownToOwner()` ile dizin/dosyalar ilgili cPanel kullanıcısına atanır (`root:root` kilitlenmesi önlenir) ve hesap ev dizinleri önbelleğe alınır.
  - `UiRenderer` içinde global harici DNS kaydı artık seçili cPanel kullanıcısına değil WHM genel deposuna yazılır; `GET` isteklerinde `config.json` yazılmaz ve sayfa yüklenirken senkron uzaktan SVG HTTP indirmesi yapılmaz (`<img loading="lazy">`).
  - `SettingsStore::encryptToken()` fail-closed hale getirildi (desteklenen cipher yoksa düz metne düşmez) ve Webhook URL'leri için HTTPS zorunlu doğrulaması eklendi.
  - `bimi_sanitize_rel_dir()` geçersiz karakter ve `..` geçişlerinde sessizce temizlemek yerine açık hata ile reddeder.
  - `VmcValidator` tek seviyeli joker SAN eşleşmesi, `try/finally` geçici dosya temizliği ve `/var/cpanel/bimi_manager/vmc-roots.pem` önceliklendirmesi eklendi; `DnsInspector` alt alan adı yerel zone'larının üst organizasyon domain DMARC denetimini gizlemesi düzeltildi.
  - `ExternalDnsManager` Cloudflare/Hetzner/DigitalOcean için tam sayfalama (`pagination`) ve çift kayıt temizliği eklendi; `SvgTinyPsValidator` UTF-8 `<title>` kesmesi ve satır içi `style="fill:url(#id)"` desteği kazandı; `WhmAdapter::execBin()` `stream_select()` ile büyük STDOUT/STDERR deadlock riskinden arındırıldı; `install.sh` kendi paket dizininden çalışırken kendini silme hatası ve `uninstall.sh --purge-config` hesap bazlı `~/.bimi_manager` temizliği düzeltildi; eksik EN çeviri anahtarları tamamlandı.
- **v1.2.1 BIMI/DMARC/VMC Standartları, TXT Koruması ve Kapsamlı Test Paketi (ayrıntılar için [CHANGELOG.md](CHANGELOG.md)):**
  - **BIMI Dışı TXT Koruması:** cPanel, WHM, Cloudflare, Hetzner, DigitalOcean ve Bunny.net üzerinde yalnızca `DnsZoneHelper::validateBimiTxt()` doğrulamasını geçen gerçek BIMI kayıtları güncellenir veya silinir; aynı `_bimi` adresindeki doğrulama TXT kayıtlarına dokunulmaz.
  - **Katı BIMI TXT & PSL DMARC Motoru:** `v=BIMI1` ilk etiket zorunluluğu, yineleme/URL denetimi, çevrimdışı + `/var/cpanel/bimi_manager/public_suffix_list.dat` üzerinden güncellenebilir Public Suffix List çözümlemesi (`scripts/update_psl.php`), geçersiz `p=`/`sp=`/`pct=` ve yinelenen DMARC etiket tespiti eklendi.
  - **MVA Kök Ayrımı, Gömülü SVG Logotype ve CRL/OCSP:** Genel sistem CA zinciri ile yetkili BIMI MVA kök paketi (`/var/cpanel/bimi_manager/vmc-roots.pem`) ayrıldı; `1.3.6.1.5.5.7.1.12` içindeki gömülü SVG (`SVG`/`SVGZ`) doğrulanır; `1.3.6.1.4.1.53087.1.13` OID ile VMC/CMC ayrımı ve SSRF korumalı OCSP/CRL iptal kontrolü yapılır (kontrol edilemediğinde `unchecked` uyarısı gösterilir).
  - **SVG Tiny-PS Kapalı İzin Listesi & Kilitli Depo:** Kapalı element izin listesi (`<clipPath>`/`<filter>`/`<a>` vb. engelli), `install.sh` PHP eklenti (`dom`, `curl`, `openssl`, `json`) ve yazılabilir dizin ön kontrolleri, `hooks/postupcp.sh` içinde `sync_features.php` kontrolü, `SettingsStore` `flock()` eşzamanlı yazma kilidi ve bağımsız `tests/suites/` test paketleri eklendi.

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
    Guard --> ExtDNS["Harici DNS API (SSRF Korumalı)<br/>Cloudflare · Hetzner · DO · Bunny · Webhook"]
    Core --> Fileman["cPanel Fileman API<br/>Hesap Document Root (.well-known/bimi)"]
```

---

## Depo Yapısı

```text
.
├── README.md                              # Ana dokümantasyon ve kurulum rehberi
├── CHANGELOG.md                           # Sürüm değişiklik günlüğü
├── .github/workflows/ci.yml               # PHP 8.1/8.2/8.3 lint, bash -n, LF ve test CI akışı
├── tests/
│   ├── run.php                            # Tüm test gruplarını çalıştıran ana koşucu
│   ├── lib/TestHarness.php                # Ortak doğrulama yardımcıları
│   └── suites/                            # Bağımsız DNS, DMARC, Sertifika, SVG ve Güvenlik testleri
├── bimi-manager-cpanel-v1.2.1.zip         # Doğrudan sunucuya yüklenebilir kurulum ZIP paketi
├── bimi-manager-cpanel-v1.2.1.zip.sha256  # SHA-256 bütünlük doğrulama dosyası
├── bimi-manager-cpanel/                   # Ana üretim eklenti paketi (cPanel + WHM)
│   ├── install.json
│   ├── install.sh
│   ├── uninstall.sh
│   ├── bimi_manager.svg
│   ├── bimi_manager.png
│   ├── cpanel/index.live.php
│   ├── whm/{bimi_manager.conf,index.php}
│   ├── lib/                               # Paylaşılan çekirdek PHP modülleri & veri (PSL)
│   ├── hooks/postupcp.sh
│   ├── scripts/{sync_features.php,update_psl.php,build_zip.sh,build_zip.ps1}
│   └── README.md
└── BIMI-Manager-cPanel-Preview/           # İlk prototip/önizleme sürümü (referans)
```

---

## Kurulum Adımları (CloudLinux 8.10 / WHM-cPanel)

### Yöntem 1: SHA-256 Doğrulamalı Hazır ZIP Paketi (Önerilen)

```bash
cd /root
curl -fsSLO https://github.com/serajans/Bimi-Manager-Cpanel/raw/main/bimi-manager-cpanel-v1.2.1.zip
curl -fsSLO https://github.com/serajans/Bimi-Manager-Cpanel/raw/main/bimi-manager-cpanel-v1.2.1.zip.sha256
sha256sum -c bimi-manager-cpanel-v1.2.1.zip.sha256
unzip -o bimi-manager-cpanel-v1.2.1.zip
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

Kurulum sonrası:
- **cPanel:** Tüm cPanel hesaplarında **Email → BIMI Manager** altında görünür.
- **WHM:** Root oturumuyla **Plugins → BIMI Manager** altında görünür.

---

## Harici DNS Sağlayıcıları Nasıl Yönetilir?

Yetkili NS kayıtları harici bir DNS sağlayıcısında barınan domainler için **Harici DNS Sağlayıcı Otomatik Yönetimi** bölümünden API anahtarı tanımlanabilir:
- **Cloudflare API v4**, **Hetzner DNS API**, **DigitalOcean DNS API**, **Bunny.net DNS API** ve **Özel HTTPS Webhook** (SSRF IP/redirect korumalı).

---

## Kaldırma

```bash
bash /var/cpanel/bimi_manager/package/uninstall.sh
# Yapılandırma ve şifreli anahtar dosyalarını da temizlemek için:
bash /var/cpanel/bimi_manager/package/uninstall.sh --purge-config
```

---

## Otomatik Testler ve CI

Yerel ortamda veya sunucuda testleri bağımsız çalıştırmak için:

```bash
php tests/run.php
```

GitHub Actions ([ci.yml](.github/workflows/ci.yml)) her push ve PR'da PHP 8.1, 8.2 ve 8.3 üzerinde `php -l`, `bash -n`, LF satır sonu denetimi ve `php tests/run.php` testlerini (gerçek OpenSSL CA/VMC/TLS sertifika zinciri testleri dahil) otomatik çalıştırır.
*(Not: Gerçek cPanel LiveAPI, `whmapi1`, CloudLinux CageFS ve canlı harici DNS API çağrıları hedef cPanel/WHM sunucusunda doğrulanmalıdır.)*
