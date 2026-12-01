<?php
declare(strict_types=1);

class BimiI18n
{
    private string $lang;

    public function __construct(string $lang = 'tr')
    {
        $this->lang = in_array($lang, ['tr', 'en'], true) ? $lang : 'tr';
    }

    public function getLang(): string
    {
        return $this->lang;
    }

    public function t(string $key, array $vars = []): string
    {
        $dict = self::messages();
        $text = $dict[$this->lang][$key] ?? $dict['en'][$key] ?? $key;
        foreach ($vars as $k => $v) {
            $text = str_replace('{' . $k . '}', (string)$v, $text);
        }
        return $text;
    }

    public static function detectLang(string $requested = '', string $preferred = '', string $cpanelLocale = ''): string
    {
        foreach ([$requested, $preferred, $cpanelLocale] as $candidate) {
            $c = strtolower(trim($candidate));
            if ($c === '') {
                continue;
            }
            if (bimi_starts_with($c, 'tr')) {
                return 'tr';
            }
            if (bimi_starts_with($c, 'en')) {
                return 'en';
            }
        }
        return 'tr';
    }

    private static function messages(): array
    {
        return [
            'tr' => [
                'app_title' => 'BIMI Manager',
                'app_subtitle_cpanel' => 'Hesabınızdaki alan adları için BIMI SVG Tiny-PS logosu, VMC/CMC sertifikası ve DNS TXT yönetimi',
                'app_subtitle_whm' => 'Tüm sunucu ve hesaplar genelinde merkezi BIMI logo, VMC/CMC ve DNS yönetimi (WHM Root)',
                'whm_badge' => 'WHM Root Yönetimi',
                'cpanel_badge' => 'cPanel Hesabı',
                'domain_select' => 'Alan Adı Seçimi',
                'search_domain' => 'Alan adı veya hesap ara...',
                'no_domains' => 'Bu bağlamda yönetilebilir alan adı bulunamadı.',
                'account_owner' => 'Hesap Sahibi',
                'docroot' => 'Kök Dizin (Document Root)',
                'zone_name' => 'Yetkili cPanel DNS Bölgesi',
                'external_dns_detected' => 'Harici DNS Tespit Edildi',
                'local_dns_detected' => 'Yerel / cPanel DNS',
                'nameservers' => 'Yetkili NS Kayıtları',
                'read_only_notice' => 'Güvenlik İlkesi: Bu eklenti mevcut SPF, DKIM ve DMARC kayıtlarını asla değiştirmez, silmez veya otomatik yükseltmez; yalnızca okur ve raporlar.',
                'auth_status_title' => 'E-posta Kimlik Doğrulama ve BIMI Hazırlık Durumu',
                'dmarc_policy' => 'DMARC Politikası',
                'dmarc_ok' => 'BIMI için uygun',
                'dmarc_not_ready' => 'BIMI için uygun değil',
                'dmarc_missing' => 'DMARC kaydı bulunamadı',
                'dmarc_reasons_title' => 'DMARC Neden Uygun Değil?',
                'spf_status' => 'SPF Kaydı (Salt Okunur)',
                'dkim_status' => 'DKIM Kaydı (Salt Okunur)',
                'bimi_dns_status' => 'BIMI DNS TXT Kaydı',
                'local_zone_record' => 'Yerel cPanel Zone',
                'public_dns_record' => 'Canlı Genel DNS',
                'external_provider_status' => 'Harici DNS Sağlayıcısı',
                'found' => 'Bulundu',
                'not_found' => 'Bulunamadı',
                'sync_mismatch' => 'Yerel zone ile canlı DNS farklı',
                'selector_label' => 'BIMI Seçici (Selector)',
                'svg_section_title' => '1. SVG Tiny-PS Logo Yükleme ve Teknik Doğrulama',
                'svg_upload_file' => 'SVG Dosyası Yükle (.svg, maks. 32 KB)',
                'svg_upload_dir' => 'Kaydedilecek Klasör (alan adı dizini içinde)',
                'svg_upload_filename' => 'Dosya Adı',
                'svg_auto_fix' => 'Güvenli otomatik düzeltme uygula (version="1.2", baseProfile="tiny-ps", x/y temizliği, eksikse <title>)',
                'svg_validate_only' => 'Sadece Doğrula',
                'svg_upload_save' => 'Doğrula ve Hesaba Yükle',
                'svg_url_label' => 'SVG Logo HTTPS URL Adresi (l=)',
                'svg_url_test' => 'URL Üzerinden SVG Doğrula',
                'svg_preview_title' => 'Gelen Kutusu Önizleme',
                'svg_preview_square' => 'Kare',
                'svg_preview_circle' => 'Yuvarlak',
                'vmc_section_title' => '2. VMC / CMC Sertifika Kontrolü (a=)',
                'vmc_url_label' => 'VMC / CMC PEM Sertifika HTTPS URL (isteğe bağlı)',
                'vmc_check_btn' => 'Sertifikayı Kontrol Et',
                'vmc_hint' => 'Gmail, Apple Mail vb. sağlayıcılarda logo gösterimi için yetkili CA tarafından verilmiş VMC veya CMC PEM sertifikası gerekir. Boş bırakılırsa kayıtta a= boş yayınlanır.',
                'dns_section_title' => '3. BIMI DNS TXT Kaydı Oluşturma ve Güncelleme',
                'ttl_label' => 'TTL (saniye)',
                'sync_local_cpanel' => 'cPanel / WHM yerel DNS bölgesini otomatik oluştur/güncelle',
                'sync_external_dns' => 'Yapılandırılmış harici DNS sağlayıcısını otomatik oluştur/güncelle',
                'btn_save_bimi' => 'BIMI DNS Kaydını Kaydet / Güncelle',
                'btn_delete_bimi' => 'Mevcut BIMI Kaydını Sil',
                'confirm_delete' => 'Seçili alan adı ve selector için BIMI TXT kaydı silinsin mi? (SPF/DKIM/DMARC kayıtlarına dokunulmaz.)',
                'manual_dns_title' => 'Harici DNS Sağlayıcılar İçin Manuel Kopyalama Bilgisi',
                'ext_dns_settings_title' => 'Harici DNS Sağlayıcı Otomatik Yönetimi (API Ayarları)',
                'ext_provider' => 'Sağlayıcı',
                'ext_provider_none' => 'Kapalı / Sadece cPanel DNS',
                'ext_provider_cloudflare' => 'Cloudflare API v4',
                'ext_provider_hetzner' => 'Hetzner DNS API',
                'ext_provider_digitalocean' => 'DigitalOcean DNS API',
                'ext_provider_bunny' => 'Bunny.net DNS API',
                'ext_provider_webhook' => 'Özel REST Webhook',
                'ext_token' => 'API Token / Anahtar (boş bırakılırsa mevcut korunur)',
                'ext_email' => 'Hesap E-postası (yalnızca Cloudflare Global Key için)',
                'ext_webhook_url' => 'Webhook URL (yalnızca Özel Webhook için)',
                'ext_clear_token' => 'Kayıtlı API anahtarını sil',
                'ext_save_settings' => 'Harici DNS Ayarlarını Kaydet',
                'ext_token_saved' => 'Kayıtlı anahtar mevcut: {mask}',
                'csrf_failed' => 'Güvenlik doğrulaması (CSRF) başarısız oldu. Lütfen sayfayı yenileyip tekrar deneyin.',
                'invalid_domain' => 'Geçersiz veya yetkiniz dışındaki alan adı.',
                'invalid_selector' => 'Geçersiz BIMI selector (yalnızca küçük harf, rakam, tire ve alt çizgi; varsayılan: default).',
                'invalid_logo_url' => 'Logo URL adresi geçerli bir HTTPS adresi olmalıdır.',
                'invalid_vmc_url' => 'VMC/CMC URL adresi geçerli bir HTTPS adresi olmalıdır.',
                'settings_saved' => 'Harici DNS sağlayıcı ayarları güvenli şekilde kaydedildi.',
                'ext_save_failed' => 'Ayarlar dosyası kaydedilemedi (geçersiz HTTPS Webhook URL, şifreleme modülü eksik veya izin hatası).',
                'dmarc_example_hint' => 'Örnek BIMI uyumlu DMARC kaydı (manuel yayınlanmalıdır)',
                'page_label' => 'Sayfa',
                'per_page_suffix' => '/ sayfa',
                'ext_zone_id_label' => 'Zone ID (opsiyonel / Cloudflare)',
                'tab_manage' => 'Alan Adı Yönetimi',
                'tab_overview' => 'Sunucu Genel Bakış (Tüm Domainler)',
                'col_domain' => 'Alan Adı',
                'col_user' => 'Hesap',
                'col_dmarc' => 'DMARC',
                'col_bimi' => 'BIMI Kaydı',
                'col_ns' => 'DNS Konumu',
                'col_action' => 'İşlem',
                'btn_manage' => 'Yönet',
                'audit_title' => 'Son İşlem Kayıtları (Audit Log)',
                'overview_showing' => 'Gösterilen: {from}–{to} / Toplam {total} alan adı',
                'prev_page' => 'Önceki',
                'next_page' => 'Sonraki',
                'filter_btn' => 'Filtrele',
                'include_pub_dns' => 'Canlı genel DNS kontrolü (sayfa başına)',
                'csrf_storage_error' => 'Güvenli CSRF anahtar deposu oluşturulamadı; güvenlik nedeniyle değişiklik işlemleri devre dışı bırakıldı.',
            ],
            'en' => [
                'app_title' => 'BIMI Manager',
                'app_subtitle_cpanel' => 'Manage BIMI SVG Tiny-PS logos, VMC/CMC certificates, and BIMI DNS TXT records for your account domains',
                'app_subtitle_whm' => 'Server-wide BIMI logo, VMC/CMC certificate, and DNS management across all accounts (WHM Root)',
                'whm_badge' => 'WHM Root Admin',
                'cpanel_badge' => 'cPanel Account',
                'domain_select' => 'Domain Selection',
                'search_domain' => 'Search domain or account...',
                'no_domains' => 'No manageable domains found in this context.',
                'account_owner' => 'Account Owner',
                'docroot' => 'Document Root',
                'zone_name' => 'cPanel DNS Zone',
                'external_dns_detected' => 'External DNS Detected',
                'local_dns_detected' => 'Local / cPanel DNS',
                'nameservers' => 'Authoritative Nameservers',
                'read_only_notice' => 'Safety Policy: This plugin never creates, modifies, or deletes SPF, DKIM, or DMARC records; it inspects them read-only.',
                'auth_status_title' => 'Email Authentication & BIMI Readiness',
                'dmarc_policy' => 'DMARC Policy',
                'dmarc_ok' => 'Compliant for BIMI',
                'dmarc_not_ready' => 'Not compliant for BIMI',
                'dmarc_missing' => 'DMARC record missing',
                'dmarc_reasons_title' => 'Why DMARC Is Not Eligible',
                'spf_status' => 'SPF Record (Read-only)',
                'dkim_status' => 'DKIM Record (Read-only)',
                'bimi_dns_status' => 'BIMI DNS TXT Record',
                'local_zone_record' => 'Local cPanel Zone',
                'public_dns_record' => 'Live Public DNS',
                'external_provider_status' => 'External DNS Provider',
                'found' => 'Found',
                'not_found' => 'Not found',
                'sync_mismatch' => 'Local zone differs from public DNS',
                'selector_label' => 'BIMI Selector',
                'svg_section_title' => '1. SVG Tiny-PS Logo Upload & Technical Validation',
                'svg_upload_file' => 'Upload SVG File (.svg, max 32 KB)',
                'svg_upload_dir' => 'Target Directory (inside domain document root)',
                'svg_upload_filename' => 'Filename',
                'svg_auto_fix' => 'Apply safe Tiny-PS normalization (version="1.2", baseProfile="tiny-ps", strip x/y, add <title> if missing)',
                'svg_validate_only' => 'Validate Only',
                'svg_upload_save' => 'Validate & Save to Account',
                'svg_url_label' => 'SVG Logo HTTPS URL (l=)',
                'svg_url_test' => 'Validate Remote SVG URL',
                'svg_preview_title' => 'Inbox Avatar Preview',
                'svg_preview_square' => 'Square',
                'svg_preview_circle' => 'Circle',
                'vmc_section_title' => '2. VMC / CMC Certificate Verification (a=)',
                'vmc_url_label' => 'VMC / CMC PEM Certificate HTTPS URL (optional)',
                'vmc_check_btn' => 'Inspect Certificate',
                'vmc_hint' => 'Providers like Gmail and Apple Mail require a CA-issued VMC or CMC PEM certificate. Leave empty to publish a= empty.',
                'dns_section_title' => '3. Create & Update BIMI DNS TXT Record',
                'ttl_label' => 'TTL (seconds)',
                'sync_local_cpanel' => 'Automatically create/update local cPanel / WHM DNS zone',
                'sync_external_dns' => 'Automatically create/update configured external DNS provider',
                'btn_save_bimi' => 'Create / Update BIMI DNS Record',
                'btn_delete_bimi' => 'Delete Current BIMI Record',
                'confirm_delete' => 'Delete BIMI TXT record for the selected domain and selector? (SPF/DKIM/DMARC are untouched.)',
                'manual_dns_title' => 'Manual Copy Record for External DNS',
                'ext_dns_settings_title' => 'External DNS Provider Automation (API Settings)',
                'ext_provider' => 'Provider',
                'ext_provider_none' => 'Disabled / cPanel DNS Only',
                'ext_provider_cloudflare' => 'Cloudflare API v4',
                'ext_provider_hetzner' => 'Hetzner DNS API',
                'ext_provider_digitalocean' => 'DigitalOcean DNS API',
                'ext_provider_bunny' => 'Bunny.net DNS API',
                'ext_provider_webhook' => 'Custom REST Webhook',
                'ext_token' => 'API Token / Key (leave empty to keep current)',
                'ext_email' => 'Account Email (Cloudflare Global Key only)',
                'ext_webhook_url' => 'Webhook URL (Custom Webhook only)',
                'ext_clear_token' => 'Clear saved API key',
                'ext_save_settings' => 'Save External DNS Settings',
                'ext_token_saved' => 'Saved token configured: {mask}',
                'csrf_failed' => 'Security validation (CSRF) failed. Please refresh and try again.',
                'invalid_domain' => 'Invalid domain or outside your authorized scope.',
                'invalid_selector' => 'Invalid BIMI selector (lowercase letters, digits, hyphens, underscores; default: default).',
                'invalid_logo_url' => 'Logo URL must be a valid HTTPS URL.',
                'invalid_vmc_url' => 'VMC/CMC URL must be a valid HTTPS URL.',
                'settings_saved' => 'External DNS provider settings saved securely.',
                'ext_save_failed' => 'Could not save settings file (invalid HTTPS Webhook URL, cipher unavailable, or permission error).',
                'dmarc_example_hint' => 'Example BIMI-ready DMARC record (publish manually)',
                'page_label' => 'Page',
                'per_page_suffix' => '/ page',
                'ext_zone_id_label' => 'Zone ID (optional / Cloudflare)',
                'tab_manage' => 'Manage Domain',
                'tab_overview' => 'Server Overview (All Domains)',
                'col_domain' => 'Domain',
                'col_user' => 'Account',
                'col_dmarc' => 'DMARC',
                'col_bimi' => 'BIMI Record',
                'col_ns' => 'DNS Location',
                'col_action' => 'Action',
                'btn_manage' => 'Manage',
                'audit_title' => 'Recent Audit Log',
                'overview_showing' => 'Showing {from}–{to} of {total} domains',
                'prev_page' => 'Previous',
                'next_page' => 'Next',
                'filter_btn' => 'Filter',
                'include_pub_dns' => 'Include live public DNS lookup (per page)',
                'csrf_storage_error' => 'Could not initialize secure CSRF secret storage; write operations are disabled for safety.',
            ],
        ];
    }
}
