# Changelog

Bu dosya **BIMI Manager for cPanel & WHM** eklentisinin sürüm geçmişini belgelemektedir.

## [1.2.1] - 2026-12-01

### Güvenlik ve Kritik Düzeltmeler
- **BIMI Dışı TXT Kayıtlarını Koruma (`CpanelAdapter`, `WhmAdapter`, `ExternalDnsManager`):** Yerel cPanel/WHM DNS bölgelerinde ve harici DNS sağlayıcılarında (Cloudflare, Hetzner, DigitalOcean, Bunny.net) aynı `_bimi` adresinde bulunan doğrulama TXT kayıtları (`google-site-verification=...` vb.) artık güncellenmez, üzerine yazılmaz veya silinmez. Yalnızca `DnsZoneHelper::isBimiTxtRecord()` ile geçerli BIMI TXT olarak doğrulanan kayıtlar işlenir ve yinelenen BIMI kopyaları temizlenir.
- **Sağlayıcı API Hata ve Bunny.net Tam Bölge Kontrolü:** Cloudflare, Hetzner, DigitalOcean ve Bunny.net kayıt listeleme aşaması başarısız olduğunda ekleme/güncelleme işlemi durdurulur; Bunny.net `GET /dnszone/{id}` üzerinden tam `Records` listesini alır (`201`/`204` durumlarını doğrular, BIMI çift kayıtlarını temizler); Webhook JSON içinde dönen `ok=false` / `success=false` yanıtları da hata olarak raporlanır.
- **Katı BIMI TXT Ayrıştırıcısı (`DnsZoneHelper::validateBimiTxt`):** IETF `draft-blank-ietf-bimi` standardına uygun olarak `v=BIMI1` etiketinin kesin biçimde ilk sırada bulunması zorunlu tutuldu; yinelenen etiketler, bozuk sözdizimi, geçersiz/HTTPS olmayan `l=` ve `a=` adresleri (`javascript:` dahil) ve boş `l=` ile dolu `a=` kombinasyonu reddedildi; tanınmayan geçerli ek etiketler standart gereği güvenle yok sayılır.
- **SSRF Sertleştirmesi (`bootstrap.php`):** `bimi_valid_https_url()` üzerinde yetkisiz alt portlar ve yönetim/veritabanı portları (`2083`, `2087`, `3306`, `5432`, `6379` vb.) engellendi; X.509 CRL/OCSP istekleri için port `80`/`443` ve özel IP/yönlendirme engelli `bimi_crl_http_fetch()` eklendi.
- **Depolama Eşzamanlılığı (`SettingsStore`):** `config.json`, `.csrf_secret` ve `.enc_key` yazma/güncelleme adımları `.store.lock` üzerinde `flock(LOCK_EX)` ile serileştirildi; sahipsiz eski `*.tmp.*` dosyaları temizlenir ve `appendAudit()` içinde `Bearer` token kalıpları maskelenir.

### DMARC, VMC/CMC ve SVG Standart Güncellemeleri
- **Çevrimdışı & Güncellenebilir PSL + DMARC Doğrulama (`PublicSuffixList`, `DnsInspector`):** Çok seviyeli `lib/data/public_suffix_list.dat` (wildcards `*` ve istisna `!` kuralları dahil), `/var/cpanel/bimi_manager/public_suffix_list.dat` geçersiz kılma yolu ve `scripts/update_psl.php` güncelleyici betiği eklendi. `parseDmarcTags()` artık eksik `p=`, geçersiz `sp=`, `0–100` dışı/sayısal olmayan `pct=`, yinelenen etiket ve yanlış sıra hatalarını yakalar; alt alan adının kendi politikası ile organizasyonel `p=` / `sp=` mirasını net olarak ayırır.
- **MVA Kök Ayrımı, Gömülü Logotype SVG ve CRL/OCSP (`X509Asn1Helper`, `VmcValidator`):** Genel işletim sistemi CA doğrulaması ile yetkili BIMI MVA kök doğrulaması (`/var/cpanel/bimi_manager/vmc-roots.pem`) ayrıldı; MVA kökü olmadan sertifika kesin geçerli olarak işaretlenmez. `1.3.6.1.5.5.7.1.12` Logotype içindeki ham veya gzip (`SVGZ`) gömülü SVG ayıklanarak `SvgTinyPsValidator` üzerinden doğrulanır. VMC vs CMC ayrımı Subject `1.3.6.1.4.1.53087.1.13` (`markType`) OID değerine göre yapılır. OCSP (AIA) ve CRL iptal kontrolü eklendi; kontrol yapılamadığında durum `unchecked` olarak uyarılarla raporlanır.
- **SVG Tiny-PS Kapalı İzin Listesi (`SvgTinyPsValidator`):** Kara liste yerine `draft-ietf-bimi-svg-tiny-ps` kapalı öğe izin listesine geçildi (`<clipPath>`, `<mask>`, `<filter>`, `<foreignObject>`, `<a>`, `<image>`, yabancı ad alanları reddedilir). `<text>`/`<tspan>` ve >65 karakter `<title>` tavsiye uyarıları verir.

### cPanel/WHM Uyumluluğu, Kurulum ve Test Altyapısı
- **Kontrollü API Geri Dönüşleri & Arayüz Bildirimleri:** `CpanelAdapter` yalnızca `DNS::mass_edit_zone` API'si desteklenmediğinde `ZoneEdit::fetchzone` üzerinden BIMI doğrulanmış satırlara kontrollü fallback yapar (`serial`/yetki hatalarında DNS verisini riske atmaz). Harici DNS ve VMC hataları `UiRenderer` içinde açık hata bildirimi olarak gösterilir.
- **Kurulum/Güncelleme Ön Kontrolleri:** `install.sh` kurulum öncesi `dom`, `curl`, `openssl`, `json` PHP eklentilerini ve yazılabilir sistem dizinlerini denetler; `hooks/postupcp.sh` güncelleme sonrası `sync_features.php` entegrasyonunu da doğrular ve syslog'a kaydeder.
- **Kategorize Test Paketi (`tests/suites/`):** DNS (`01_dns_tests.php`), DMARC/PSL (`02_dmarc_tests.php`), VMC/CMC Sertifika (`03_certificate_tests.php`), SVG Tiny-PS (`04_svg_tests.php`) ve Güvenlik/SSRF/Arayüz (`05_security_ui_tests.php`) bağımsız ve ana çalıştırıcı (`tests/run.php`) üzerinden çalıştırılabilir hale getirildi.

---

## [1.2.0] - 2026-12-01
- WHM root oturumundan cPanel hesap depolarına yazarken `chownToOwner()` sahiplik düzeltmesi ve ev dizini önbellekleme.
- WHM global harici DNS kayıt hedefi düzeltmesi, GET dil değişikliğinde `config.json` mutasyonunun kaldırılması ve tembel tarayıcı SVG önizleme.
- Fail-closed API token şifrelemesi, HTTPS webhook doğrulaması ve `bimi_sanitize_rel_dir()` yol geçişi reddi.
- Tek seviyeli joker SAN eşleşmesi, `vmc-roots.pem` önceliği, Cloudflare/Hetzner/DigitalOcean sayfalama/tekilleştirme, UTF-8 `<title>` kesme, `url(#id)` stil desteği ve `execBin()` `stream_select()` iyileştirmesi.

## [1.1.2] - 2026-12-01
- `cpanel/index.live.php` ve `whm/index.php` entrypoint hata/footer dayanıklılığı, `/tmp` fallback kaldırma ve `hooks/postupcp.sh` tam `lib/` yenilemesi.

## [1.1.1] - 2026-12-01
- `WhmAdapter::mass_edit_dns_zone` CLI argüman sırası, ortak `bimi_save_docroot_svg()` symlink koruması, `fec0::/10`/Teredo/6to4/NAT64 IPv6 SSRF blokları ve literal IP `CURLOPT_RESOLVE` iyileştirmesi.

## [1.1.0] - 2026-12-01
- SSRF hop doğrulama, fail-closed CSRF, katı VMC EKU/Logotype kontrolleri, WHM 150+ domain sayfalama, Feature Manager temizliği ve GitHub Actions CI.

## [1.0.0] - 2026-12-01
- İlk üretim sürümü (cPanel Jupiter + WHM Root çift arayüzü).
