<?php
declare(strict_types=1);

/**
 * Shared controller & UI renderer embedded cleanly inside both cPanel Jupiter and WHM chrome.
 */
class UiRenderer
{
    public static function handleRequest(AdapterInterface $adapter, SettingsStore $store): void
    {
        $allDomains = $adapter->listDomains();
        $domainMap = [];
        foreach ($allDomains as $d) {
            $domainMap[$d['domain']] = $d;
        }

        $lang = self::resolveLanguage($store, $adapter);
        $i18n = new BimiI18n($lang);
        $csrfContext = $adapter->getMode() . ':' . $adapter->getOperatorName();

        $selectedDomain = strtolower(trim((string)($_POST['domain'] ?? $_GET['domain'] ?? ($allDomains[0]['domain'] ?? ''))));
        if (!isset($domainMap[$selectedDomain])) {
            $selectedDomain = $allDomains[0]['domain'] ?? '';
        }

        $selector = strtolower(trim((string)($_POST['selector'] ?? $_GET['selector'] ?? 'default')));
        if (!bimi_valid_selector($selector)) {
            $selector = 'default';
        }

        $activeTab = (string)($_GET['tab'] ?? $_POST['tab'] ?? 'manage');
        if (!in_array($activeTab, ['manage', 'overview'], true) || $adapter->getMode() !== 'whm') {
            $activeTab = 'manage';
        }

        $state = [
            'selectedDomain' => $selectedDomain,
            'selector' => $selector,
            'notices' => [],
            'svgReport' => null,
            'vmcReport' => null,
            'previewSvgDataUri' => '',
            'logoUrlInput' => trim((string)($_POST['logo_url'] ?? '')),
            'vmcUrlInput' => trim((string)($_POST['vmc_url'] ?? '')),
        ];

        $csrfToken = '';
        try {
            $csrfToken = bimi_csrf_token($store, $csrfContext);
        } catch (Throwable $e) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('csrf_storage_error')];
        }

        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            self::handlePost($adapter, $store, $domainMap, $i18n, $csrfContext, $state);
        }

        $selectedDomain = $state['selectedDomain'];
        $selector = $state['selector'];

        $inspector = new DnsInspector();
        $localZone = ($selectedDomain !== '' && $activeTab === 'manage') ? $adapter->parseLocalZone($selectedDomain) : null;
        $inspection = ($selectedDomain !== '' && $activeTab === 'manage') ? $inspector->inspectDomain($selectedDomain, $selector, $localZone, $lang, true) : null;

        if ($inspection !== null) {
            $activeBimi = $inspection['bimi']['local'] ?? $inspection['bimi']['public'] ?? null;
            if ($_SERVER['REQUEST_METHOD'] !== 'POST' && is_array($activeBimi)) {
                if ($state['logoUrlInput'] === '' && !empty($activeBimi['l'])) {
                    $state['logoUrlInput'] = (string)$activeBimi['l'];
                }
                if ($state['vmcUrlInput'] === '' && !empty($activeBimi['a'])) {
                    $state['vmcUrlInput'] = (string)$activeBimi['a'];
                }
            }
        }

        $selectedMeta = $domainMap[$selectedDomain] ?? null;
        $extCfg = self::resolveExternalDnsConfig($adapter, $store, $selectedMeta, $selectedDomain);

        // Paginated & searchable WHM server overview across ALL domains (no 150 cap)
        $rawPerPage = (int)($_GET['per_page'] ?? 50);
        $overview = [
            'rows' => [],
            'query' => trim((string)($_GET['q'] ?? '')),
            'page' => max(1, (int)($_GET['page'] ?? 1)),
            'per_page' => in_array($rawPerPage, [25, 50, 100], true) ? $rawPerPage : 50,
            'pub_dns' => !empty($_GET['pubdns']),
            'total' => 0,
            'total_pages' => 1,
            'from' => 0,
            'to' => 0,
        ];

        if ($activeTab === 'overview' && $adapter->getMode() === 'whm') {
            $qLower = strtolower($overview['query']);
            $filtered = $qLower === '' ? $allDomains : array_values(array_filter($allDomains, static function (array $d) use ($qLower): bool {
                return strpos(strtolower($d['domain']), $qLower) !== false || strpos(strtolower($d['user']), $qLower) !== false;
            }));

            $overview['total'] = count($filtered);
            $overview['total_pages'] = max(1, (int)ceil($overview['total'] / $overview['per_page']));
            if ($overview['page'] > $overview['total_pages']) {
                $overview['page'] = $overview['total_pages'];
            }
            $offset = ($overview['page'] - 1) * $overview['per_page'];
            $pageSlice = array_slice($filtered, $offset, $overview['per_page']);
            $overview['from'] = $overview['total'] > 0 ? ($offset + 1) : 0;
            $overview['to'] = $offset + count($pageSlice);

            foreach ($pageSlice as $d) {
                $lz = $adapter->parseLocalZone($d['domain']);
                $overview['rows'][] = [
                    'meta' => $d,
                    'ins' => $inspector->inspectDomain($d['domain'], 'default', $lz, $lang, $overview['pub_dns']),
                ];
            }
        }

        self::renderHtml([
            'adapter' => $adapter,
            'i18n' => $i18n,
            'lang' => $lang,
            'allDomains' => $allDomains,
            'selectedDomain' => $selectedDomain,
            'selectedMeta' => $selectedMeta,
            'selector' => $selector,
            'activeTab' => $activeTab,
            'notices' => $state['notices'],
            'localZone' => $localZone,
            'inspection' => $inspection,
            'svgReport' => $state['svgReport'],
            'vmcReport' => $state['vmcReport'],
            'previewSvgDataUri' => $state['previewSvgDataUri'],
            'logoUrlInput' => $state['logoUrlInput'],
            'vmcUrlInput' => $state['vmcUrlInput'],
            'extCfg' => $extCfg,
            'csrfToken' => $csrfToken,
            'overview' => $overview,
            'auditEntries' => $store->readRecentAudit(10),
        ]);
    }

    private static function resolveLanguage(SettingsStore $store, AdapterInterface $adapter): string
    {
        $requestedLang = (string)($_POST['lang'] ?? $_GET['lang'] ?? '');
        $cfgAll = $store->load();
        return BimiI18n::detectLang($requestedLang, (string)($cfgAll['lang'] ?? ''), $adapter->getLocale());
    }

    private static function handlePost(
        AdapterInterface $adapter,
        SettingsStore $store,
        array $domainMap,
        BimiI18n $i18n,
        string $csrfContext,
        array &$state
    ): void {
        $lang = $i18n->getLang();
        $submittedToken = (string)($_POST['csrf_token'] ?? '');
        if (!bimi_verify_csrf($store, $csrfContext, $submittedToken)) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('csrf_failed')];
            return;
        }

        $postedLang = (string)($_POST['lang'] ?? '');
        if (in_array($postedLang, ['tr', 'en'], true)) {
            $cfgAll = $store->load();
            if (($cfgAll['lang'] ?? '') !== $postedLang) {
                $cfgAll['lang'] = $postedLang;
                $store->save($cfgAll);
            }
        }

        $postedDomain = strtolower(trim((string)($_POST['domain'] ?? '')));
        $postedSelector = strtolower(trim((string)($_POST['selector'] ?? 'default')));
        $domainValid = ($postedDomain !== '' && isset($domainMap[$postedDomain]));
        $operator = $adapter->getOperatorName();

        if (isset($_POST['action_save_ext_dns'])) {
            $scopeDomain = (!empty($_POST['scope_domain_only']) && $domainValid) ? $postedDomain : '';
            $targetStore = ($scopeDomain !== '')
                ? self::resolveDomainStore($adapter, $store, $domainMap[$postedDomain] ?? null)
                : $store;
            $ok = $targetStore->saveExternalDnsConfig($_POST, $scopeDomain);
            $store->appendAudit($operator, $scopeDomain ?: '*', 'save_external_dns', $ok, (string)($_POST['provider'] ?? 'none'));
            $state['notices'][] = [
                'type' => $ok ? 'success' : 'error',
                'text' => $ok ? $i18n->t('settings_saved') : $i18n->t('ext_save_failed'),
            ];
            if ($domainValid) {
                $state['selectedDomain'] = $postedDomain;
            }
            return;
        }

        if (!$domainValid) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('invalid_domain')];
            return;
        }
        $state['selectedDomain'] = $postedDomain;

        if (!bimi_valid_selector($postedSelector)) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('invalid_selector')];
            return;
        }
        $state['selector'] = $postedSelector;
        $domainMeta = $domainMap[$postedDomain];

        if (isset($_POST['action_upload_svg']) || isset($_POST['action_validate_svg_only'])) {
            self::handleSvgUpload($adapter, $store, $operator, $postedDomain, isset($_POST['action_validate_svg_only']), $lang, $state);
        } elseif (isset($_POST['action_validate_svg_url'])) {
            self::handleSvgUrlValidation($i18n, $lang, $state);
        } elseif (isset($_POST['action_check_vmc'])) {
            self::handleVmcCheck($postedDomain, $lang, $state);
        } elseif (isset($_POST['action_save_bimi'])) {
            self::handleSaveBimi($adapter, $store, $operator, $domainMeta, $postedDomain, $postedSelector, $i18n, $lang, $state);
        } elseif (isset($_POST['action_delete_bimi'])) {
            self::handleDeleteBimi($adapter, $store, $operator, $domainMeta, $postedDomain, $postedSelector, $state);
        }
    }

    private static function handleSvgUpload(
        AdapterInterface $adapter,
        SettingsStore $store,
        string $operator,
        string $domain,
        bool $validateOnly,
        string $lang,
        array &$state
    ): void {
        if (empty($_FILES['svg_file']) || !is_array($_FILES['svg_file']) || ($_FILES['svg_file']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
            $state['notices'][] = ['type' => 'error', 'text' => $lang === 'en' ? 'Please choose a valid .svg file to upload.' : 'Lütfen yüklenecek geçerli bir .svg dosyası seçin.'];
            return;
        }
        $tmpFile = (string)$_FILES['svg_file']['tmp_name'];
        $origName = (string)($_FILES['svg_file']['name'] ?? 'logo.svg');
        $rawSize = (int)($_FILES['svg_file']['size'] ?? 0);
        if ($rawSize > 524288) {
            $state['notices'][] = ['type' => 'error', 'text' => $lang === 'en' ? 'Uploaded file exceeds 512 KB upload limit.' : 'Yüklenen dosya 512 KB yükleme sınırını aşıyor.'];
            return;
        }

        $svgContent = (string)@file_get_contents($tmpFile);
        $changes = [];
        if (!empty($_POST['svg_auto_fix'])) {
            $norm = SvgTinyPsValidator::normalizeToTinyPs($svgContent, $domain, $lang);
            $svgContent = $norm['svg'];
            $changes = $norm['changes'];
            $svgReport = $norm['validation'];
        } else {
            $svgReport = SvgTinyPsValidator::validate($svgContent, $lang);
        }
        $state['svgReport'] = $svgReport;

        if (!$svgReport['ok']) {
            $store->appendAudit($operator, $domain, 'validate_svg', false, implode('; ', $svgReport['errors']));
            $state['notices'][] = ['type' => 'error', 'text' => $lang === 'en' ? 'SVG failed Tiny-PS validation. See technical errors below.' : 'SVG, Tiny-PS teknik doğrulamasından geçemedi. Ayrıntılar aşağıda listelendi.'];
            return;
        }

        $state['previewSvgDataUri'] = 'data:image/svg+xml;base64,' . base64_encode($svgContent);
        if (!empty($changes)) {
            $state['notices'][] = ['type' => 'info', 'text' => ($lang === 'en' ? 'Normalized SVG Tiny-PS attributes: ' : 'SVG Tiny-PS uyumluluğu için otomatik düzeltmeler uygulandı: ') . implode(', ', $changes)];
        }
        if ($validateOnly) {
            $store->appendAudit($operator, $domain, 'validate_svg', true, 'sha256=' . $svgReport['info']['sha256']);
            $state['notices'][] = ['type' => 'success', 'text' => $lang === 'en' ? 'SVG Tiny-PS validation passed.' : 'SVG Tiny-PS teknik doğrulaması başarılı.'];
            return;
        }

        $targetDir = trim((string)($_POST['svg_dir'] ?? '.well-known/bimi'));
        $targetName = trim((string)($_POST['svg_filename'] ?? $origName));
        if ($targetName === '') {
            $targetName = $origName;
        }
        $saveRes = $adapter->saveLogoFile($domain, $targetDir, $targetName, $svgContent);
        $store->appendAudit($operator, $domain, 'upload_svg', $saveRes['ok'], $saveRes['ok'] ? $saveRes['url'] : $saveRes['message']);

        if (!$saveRes['ok']) {
            $state['notices'][] = ['type' => 'error', 'text' => $saveRes['message']];
            return;
        }

        $state['logoUrlInput'] = $saveRes['url'];
        $state['notices'][] = ['type' => 'success', 'text' => ($lang === 'en' ? 'SVG saved to account: ' : 'SVG hesaba kaydedildi: ') . $saveRes['path'] . ' (' . $saveRes['url'] . ')'];

        // Verify live published URL matches uploaded SHA-256 & MIME type
        $liveCheck = bimi_http_get($saveRes['url'], 65536, 8);
        if (!$liveCheck['ok']) {
            $state['notices'][] = ['type' => 'warning', 'text' => ($lang === 'en' ? 'Uploaded file is not yet reachable at HTTPS URL: ' : 'Yüklenen dosya henüz HTTPS URL üzerinden doğrulanamadı: ') . $liveCheck['error']];
        } elseif (hash('sha256', $liveCheck['body']) !== $svgReport['info']['sha256']) {
            $state['notices'][] = ['type' => 'warning', 'text' => $lang === 'en'
                ? 'Published HTTPS file content differs from uploaded SVG (possible CDN cache or rewrite).'
                : 'Canlı HTTPS adresindeki dosya içeriği yüklenen SVG ile farklı (CDN önbelleği veya yönlendirme olabilir).'];
        } else {
            $state['notices'][] = ['type' => 'success', 'text' => $lang === 'en'
                ? 'Live HTTPS publication verified (SHA-256 matches uploaded SVG).'
                : 'Canlı HTTPS yayını doğrulandı (SHA-256 yüklenen SVG ile birebir eşleşiyor).'];
        }
    }

    private static function handleSvgUrlValidation(BimiI18n $i18n, string $lang, array &$state): void
    {
        $url = $state['logoUrlInput'];
        if (!bimi_valid_https_url($url)) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('invalid_logo_url')];
            return;
        }
        $http = bimi_http_get($url, 65536, 10);
        if (!$http['ok']) {
            $state['notices'][] = ['type' => 'error', 'text' => ($lang === 'en' ? 'Could not fetch logo URL: ' : 'Logo URL indirilemedi: ') . $http['error']];
            return;
        }
        $svgReport = SvgTinyPsValidator::validate($http['body'], $lang);
        if ($http['content_type'] !== '' && stripos($http['content_type'], 'image/svg+xml') === false) {
            $svgReport['warnings'][] = ($lang === 'en' ? 'Unexpected Content-Type header: ' : 'Beklenmeyen Content-Type başlığı: ') . $http['content_type'] . ($lang === 'en' ? ' (image/svg+xml recommended)' : ' (image/svg+xml önerilir)');
        }
        $state['svgReport'] = $svgReport;
        if ($svgReport['ok']) {
            $state['previewSvgDataUri'] = 'data:image/svg+xml;base64,' . base64_encode($http['body']);
            $state['notices'][] = ['type' => 'success', 'text' => $lang === 'en' ? 'Remote SVG passed Tiny-PS validation.' : 'Uzak URL üzerindeki SVG Tiny-PS doğrulamasından geçti.'];
        } else {
            $state['notices'][] = ['type' => 'error', 'text' => $lang === 'en' ? 'Remote SVG failed Tiny-PS validation.' : 'Uzak SVG, Tiny-PS doğrulamasından geçemedi.'];
        }
    }

    private static function handleVmcCheck(string $domain, string $lang, array &$state): void
    {
        $vmcReport = VmcValidator::validateUrl($state['vmcUrlInput'], $domain, $lang);
        $state['vmcReport'] = $vmcReport;
        if (!$vmcReport['ok']) {
            $state['notices'][] = ['type' => 'error', 'text' => implode(' ', $vmcReport['errors'])];
            return;
        }
        if ($vmcReport['status'] === 'empty') {
            $state['notices'][] = ['type' => 'warning', 'text' => $vmcReport['warnings'][0] ?? ''];
            return;
        }
        $revGood = (($vmcReport['cert']['revocation_status'] ?? '') === 'good');
        $okText = $revGood
            ? ($lang === 'en'
                ? 'VMC/CMC certificate, MVA trust chain, and revocation status verified.'
                : 'VMC/CMC sertifikası, MVA güven zinciri ve iptal durumu doğrulandı.')
            : ($lang === 'en'
                ? 'VMC/CMC certificate and MVA trust chain verified (revocation status unchecked — see warnings).'
                : 'VMC/CMC sertifikası ve MVA güven zinciri doğrulandı (iptal kontrolü yapılamadı — uyarılara bakın).');
        $state['notices'][] = ['type' => 'success', 'text' => $okText];
    }

    private static function handleSaveBimi(
        AdapterInterface $adapter,
        SettingsStore $store,
        string $operator,
        array $domainMeta,
        string $domain,
        string $selector,
        BimiI18n $i18n,
        string $lang,
        array &$state
    ): void {
        if (!bimi_valid_https_url($state['logoUrlInput'])) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('invalid_logo_url')];
            return;
        }
        if ($state['vmcUrlInput'] !== '' && !bimi_valid_https_url($state['vmcUrlInput'])) {
            $state['notices'][] = ['type' => 'error', 'text' => $i18n->t('invalid_vmc_url')];
            return;
        }

        $ttl = max(60, min(86400, (int)($_POST['ttl'] ?? 3600)));
        $txtVal = DnsZoneHelper::buildBimiTxtValue($state['logoUrlInput'], $state['vmcUrlInput']);
        $didWork = false;

        if (!empty($_POST['sync_local_cpanel'])) {
            $didWork = true;
            $localRes = $adapter->upsertBimiTxtRecord($domain, $selector, $txtVal, $ttl);
            $store->appendAudit($operator, $domain, 'upsert_local_bimi', $localRes['ok'], $selector . ': ' . $localRes['message']);
            $state['notices'][] = ['type' => $localRes['ok'] ? 'success' : 'error', 'text' => $localRes['message']];
        }
        if (!empty($_POST['sync_external_dns'])) {
            $didWork = true;
            $extCfg = self::resolveExternalDnsConfig($adapter, $store, $domainMeta, $domain);
            $extRes = (new ExternalDnsManager())->upsertBimiRecord($extCfg, $domain, $selector, $txtVal, $ttl);
            $store->appendAudit($operator, $domain, 'upsert_external_bimi', $extRes['ok'], ($extCfg['provider'] ?? 'none') . ': ' . $extRes['message']);
            $state['notices'][] = ['type' => $extRes['ok'] ? 'success' : 'error', 'text' => $extRes['message']];
        }
        if (!$didWork) {
            $state['notices'][] = ['type' => 'warning', 'text' => $lang === 'en' ? 'No DNS target selected.' : 'Herhangi bir DNS hedefi seçilmedi.'];
        }
    }

    private static function handleDeleteBimi(
        AdapterInterface $adapter,
        SettingsStore $store,
        string $operator,
        array $domainMeta,
        string $domain,
        string $selector,
        array &$state
    ): void {
        if (!empty($_POST['sync_local_cpanel'])) {
            $delRes = $adapter->deleteBimiTxtRecord($domain, $selector);
            $store->appendAudit($operator, $domain, 'delete_local_bimi', $delRes['ok'], $selector . ': ' . $delRes['message']);
            $state['notices'][] = ['type' => $delRes['ok'] ? 'success' : 'error', 'text' => $delRes['message']];
        }
        if (!empty($_POST['sync_external_dns'])) {
            $extCfg = self::resolveExternalDnsConfig($adapter, $store, $domainMeta, $domain);
            $extDel = (new ExternalDnsManager())->deleteBimiRecord($extCfg, $domain, $selector);
            $store->appendAudit($operator, $domain, 'delete_external_bimi', $extDel['ok'], ($extCfg['provider'] ?? 'none') . ': ' . $extDel['message']);
            $state['notices'][] = ['type' => $extDel['ok'] ? 'success' : 'error', 'text' => $extDel['message']];
        }
    }

    private static function resolveDomainStore(AdapterInterface $adapter, SettingsStore $fallbackStore, ?array $domainMeta): SettingsStore
    {
        if ($adapter instanceof WhmAdapter && is_array($domainMeta) && !empty($domainMeta['user'])) {
            $accStore = $adapter->getAccountSettingsStore((string)$domainMeta['user']);
            if ($accStore !== null) {
                return $accStore;
            }
        }
        return $fallbackStore;
    }

    private static function resolveExternalDnsConfig(AdapterInterface $adapter, SettingsStore $fallbackStore, ?array $domainMeta, string $domain): array
    {
        $domainStore = self::resolveDomainStore($adapter, $fallbackStore, $domainMeta);
        $extCfg = $domain !== '' ? $domainStore->getExternalDnsConfig($domain) : $fallbackStore->getExternalDnsConfig('');
        if (($extCfg['provider'] ?? 'none') === 'none' && $adapter->getMode() === 'whm') {
            $extCfg = $fallbackStore->getExternalDnsConfig($domain);
        }
        return $extCfg;
    }

    private static function renderHtml(array $v): void
    {
        /** @var AdapterInterface $adapter */
        $adapter = $v['adapter'];
        /** @var BimiI18n $i18n */
        $i18n = $v['i18n'];
        $lang = $v['lang'];
        $allDomains = $v['allDomains'];
        $selectedDomain = $v['selectedDomain'];
        $selectedMeta = $v['selectedMeta'];
        $selector = $v['selector'];
        $activeTab = $v['activeTab'];
        $notices = $v['notices'];
        $localZone = $v['localZone'];
        $inspection = $v['inspection'];
        $svgReport = $v['svgReport'];
        $vmcReport = $v['vmcReport'];
        $previewSvgDataUri = $v['previewSvgDataUri'];
        $logoUrlInput = $v['logoUrlInput'];
        $vmcUrlInput = $v['vmcUrlInput'];
        $extCfg = $v['extCfg'];
        $csrfToken = $v['csrfToken'];
        $overview = $v['overview'];
        $auditEntries = $v['auditEntries'];
        $isWhm = $adapter->getMode() === 'whm';
        $exampleTxt = DnsZoneHelper::buildBimiTxtValue(
            $logoUrlInput !== '' ? $logoUrlInput : ('https://' . ($selectedDomain ?: 'example.com') . '/.well-known/bimi/logo.svg'),
            $vmcUrlInput
        );
        ?>
<style>
.bm-wrap{max-width:1180px;margin:12px auto 32px;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1e293b;line-height:1.5}
.bm-wrap *{box-sizing:border-box}
.bm-header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:18px;padding:18px 22px;background:linear-gradient(135deg,#0f4c81,#1769aa);color:#fff;border-radius:12px}
.bm-title{margin:0;font-size:22px;font-weight:700;display:flex;align-items:center;gap:10px}
.bm-sub{margin:4px 0 0;opacity:.9;font-size:13px}
.bm-badges{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.bm-pill{display:inline-flex;align-items:center;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600;background:rgba(255,255,255,.18);color:#fff;text-decoration:none}
.bm-pill.active{background:#fff;color:#0f4c81}
.bm-card{background:#fff;border:1px solid #dbe2ea;border-radius:10px;padding:18px 20px;margin-bottom:16px;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.bm-card h2{margin:0 0 12px;font-size:17px;color:#0f172a;border-bottom:1px solid #eef2f6;padding-bottom:8px}
.bm-grid-2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.bm-grid-4{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}
.bm-stat{border:1px solid #e2e8f0;border-radius:8px;padding:12px 14px;background:#f8fafc}
.bm-stat small{display:block;color:#64748b;font-size:12px;margin-bottom:4px}
.bm-stat .val{font-weight:700;font-size:14px;word-break:break-word}
.bm-ok{color:#15803d}.bm-warn{color:#b45309}.bm-bad{color:#b91c1c}
.bm-notice{padding:11px 14px;border-radius:8px;margin-bottom:12px;border:1px solid #cbd5e1;background:#f1f5f9;font-size:13.5px}
.bm-notice.success{background:#ecfdf5;border-color:#a7f3d0;color:#065f46}
.bm-notice.warning{background:#fffbeb;border-color:#fde68a;color:#92400e}
.bm-notice.error{background:#fef2f2;border-color:#fecaca;color:#991b1b}
.bm-notice.info{background:#eff6ff;border-color:#bfdbfe;color:#1e40af}
.bm-label{display:block;font-weight:600;font-size:13px;margin:10px 0 5px;color:#334155}
.bm-input,.bm-select{width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:7px;font-size:14px;background:#fff;color:#0f172a}
.bm-row{display:flex;gap:12px;flex-wrap:wrap;align-items:flex-end}
.bm-col{flex:1 1 220px}
.bm-btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:9px 15px;border-radius:7px;border:1px solid transparent;font-weight:600;font-size:13.5px;cursor:pointer;text-decoration:none}
.bm-btn-primary{background:#1769aa;color:#fff}
.bm-btn-secondary{background:#f1f5f9;color:#1e293b;border-color:#cbd5e1}
.bm-btn-danger{background:#dc2626;color:#fff}
.bm-hint{font-size:12px;color:#64748b;margin-top:5px}
.bm-code{display:block;background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:7px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;overflow-x:auto;word-break:break-all;margin-top:6px}
.bm-list{margin:8px 0 0 18px;padding:0;font-size:13px}
.bm-preview-box{display:flex;gap:18px;align-items:center;flex-wrap:wrap;padding:12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;margin-top:10px}
.bm-avatar-sq{width:64px;height:64px;border-radius:12px;border:1px solid #cbd5e1;background:#fff;display:flex;align-items:center;justify-content:center;overflow:hidden;padding:4px}
.bm-avatar-ci{width:64px;height:64px;border-radius:50%;border:1px solid #cbd5e1;background:#fff;display:flex;align-items:center;justify-content:center;overflow:hidden;padding:4px}
.bm-avatar-sq img,.bm-avatar-ci img{max-width:100%;max-height:100%;object-fit:contain}
.bm-tabs{display:flex;gap:8px;margin-bottom:14px}
.bm-table{width:100%;border-collapse:collapse;font-size:13px}
.bm-table th,.bm-table td{padding:9px 10px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}
.bm-table th{background:#f8fafc;font-weight:700;color:#475569}
.bm-check{display:flex;align-items:center;gap:8px;margin-top:10px;font-size:13px;font-weight:500;cursor:pointer}
.bm-check input{width:auto}
.bm-pager{display:flex;justify-content:space-between;align-items:center;margin-top:12px;gap:10px;flex-wrap:wrap}
@media(max-width:860px){.bm-grid-4{grid-template-columns:repeat(2,minmax(0,1fr))}.bm-grid-2{grid-template-columns:1fr}}
@media(max-width:520px){.bm-grid-4{grid-template-columns:1fr}}
</style>

<div class="bm-wrap">
  <div class="bm-header">
    <div>
      <h1 class="bm-title"><?=bimi_h($i18n->t('app_title'))?> v<?=bimi_h(BIMI_MANAGER_VERSION)?> <span class="bm-pill"><?=bimi_h($isWhm ? $i18n->t('whm_badge') : $i18n->t('cpanel_badge'))?> (<?=bimi_h($adapter->getOperatorName())?>)</span></h1>
      <div class="bm-sub"><?=bimi_h($isWhm ? $i18n->t('app_subtitle_whm') : $i18n->t('app_subtitle_cpanel'))?></div>
    </div>
    <div class="bm-badges">
      <a class="bm-pill <?=$lang==='tr'?'active':''?>" href="?domain=<?=rawurlencode($selectedDomain)?>&amp;selector=<?=rawurlencode($selector)?>&amp;tab=<?=rawurlencode($activeTab)?>&amp;lang=tr">TR</a>
      <a class="bm-pill <?=$lang==='en'?'active':''?>" href="?domain=<?=rawurlencode($selectedDomain)?>&amp;selector=<?=rawurlencode($selector)?>&amp;tab=<?=rawurlencode($activeTab)?>&amp;lang=en">EN</a>
    </div>
  </div>

  <?php if ($isWhm): ?>
  <div class="bm-tabs">
    <a class="bm-btn <?=$activeTab==='manage'?'bm-btn-primary':'bm-btn-secondary'?>" href="?domain=<?=rawurlencode($selectedDomain)?>&amp;tab=manage&amp;lang=<?=bimi_h($lang)?>"><?=bimi_h($i18n->t('tab_manage'))?></a>
    <a class="bm-btn <?=$activeTab==='overview'?'bm-btn-primary':'bm-btn-secondary'?>" href="?domain=<?=rawurlencode($selectedDomain)?>&amp;tab=overview&amp;lang=<?=bimi_h($lang)?>"><?=bimi_h($i18n->t('tab_overview'))?> (<?=count($allDomains)?>)</a>
  </div>
  <?php endif; ?>

  <div class="bm-notice info"><?=bimi_h($i18n->t('read_only_notice'))?></div>

  <?php foreach ($notices as $n): ?>
    <div class="bm-notice <?=bimi_h($n['type'])?>"><?=bimi_h($n['text'])?></div>
  <?php endforeach; ?>

  <?php if ($activeTab === 'overview' && $isWhm): ?>
  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('tab_overview'))?></h2>
    <form method="get" class="bm-row" style="margin-bottom:12px">
      <input type="hidden" name="tab" value="overview">
      <input type="hidden" name="lang" value="<?=bimi_h($lang)?>">
      <div class="bm-col">
        <input type="text" name="q" class="bm-input" value="<?=bimi_h($overview['query'])?>" placeholder="<?=bimi_h($i18n->t('search_domain'))?>">
      </div>
      <div class="bm-col" style="max-width:130px">
        <select name="per_page" class="bm-select">
          <?php foreach ([25, 50, 100] as $pp): ?>
            <option value="<?=$pp?>" <?=$overview['per_page']===$pp?'selected':''?>><?=$pp?> <?=bimi_h($i18n->t('per_page_suffix'))?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <label class="bm-check" style="margin-top:0"><input type="checkbox" name="pubdns" value="1" <?=$overview['pub_dns']?'checked':''?>> <?=bimi_h($i18n->t('include_pub_dns'))?></label>
      <button type="submit" class="bm-btn bm-btn-primary"><?=bimi_h($i18n->t('filter_btn'))?></button>
    </form>

    <div class="bm-hint" style="margin-bottom:8px"><?=bimi_h($i18n->t('overview_showing', ['from' => $overview['from'], 'to' => $overview['to'], 'total' => $overview['total']]))?></div>

    <div style="overflow-x:auto">
      <table class="bm-table" id="bm-overview-table">
        <thead>
          <tr>
            <th><?=bimi_h($i18n->t('col_domain'))?></th>
            <th><?=bimi_h($i18n->t('col_user'))?></th>
            <th><?=bimi_h($i18n->t('col_dmarc'))?></th>
            <th><?=bimi_h($i18n->t('col_bimi'))?></th>
            <th><?=bimi_h($i18n->t('col_ns'))?></th>
            <th><?=bimi_h($i18n->t('col_action'))?></th>
          </tr>
        </thead>
        <tbody>
          <?php foreach ($overview['rows'] as $row):
            $m = $row['meta'];
            $ins = $row['ins'];
            $hasBimi = ($ins['bimi']['local'] !== null || $ins['bimi']['public'] !== null);
          ?>
          <tr>
            <td><strong><?=bimi_h($m['domain'])?></strong><div class="bm-hint"><?=bimi_h($m['type'])?></div></td>
            <td><?=bimi_h($m['user'])?></td>
            <td><span class="<?=$ins['dmarc']['ok']?'bm-ok':'bm-bad'?>"><?=bimi_h($ins['dmarc']['ok'] ? ('p='.$ins['dmarc']['effective_policy'].'; pct='.$ins['dmarc']['pct']) : ($ins['dmarc']['status']==='missing'?'Missing':'p='.$ins['dmarc']['effective_policy']))?></span></td>
            <td><span class="<?=$hasBimi?'bm-ok':'bm-warn'?>"><?=$hasBimi ? bimi_h($i18n->t('found')) : bimi_h($i18n->t('not_found'))?></span></td>
            <td><?=$ins['ns']['is_external'] ? bimi_h($i18n->t('external_dns_detected')) : bimi_h($i18n->t('local_dns_detected'))?></td>
            <td><a class="bm-btn bm-btn-secondary" href="?domain=<?=rawurlencode($m['domain'])?>&amp;tab=manage&amp;lang=<?=bimi_h($lang)?>"><?=bimi_h($i18n->t('btn_manage'))?></a></td>
          </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </div>

    <div class="bm-pager">
      <div class="bm-hint"><?=bimi_h($i18n->t('page_label'))?> <?=bimi_h((string)$overview['page'])?> / <?=bimi_h((string)$overview['total_pages'])?></div>
      <div class="bm-row">
        <?php if ($overview['page'] > 1): ?>
          <a class="bm-btn bm-btn-secondary" href="?tab=overview&amp;q=<?=rawurlencode($overview['query'])?>&amp;per_page=<?=$overview['per_page']?>&amp;pubdns=<?=$overview['pub_dns']?1:0?>&amp;page=<?=$overview['page']-1?>&amp;lang=<?=bimi_h($lang)?>"><?=bimi_h($i18n->t('prev_page'))?></a>
        <?php endif; ?>
        <?php if ($overview['page'] < $overview['total_pages']): ?>
          <a class="bm-btn bm-btn-secondary" href="?tab=overview&amp;q=<?=rawurlencode($overview['query'])?>&amp;per_page=<?=$overview['per_page']?>&amp;pubdns=<?=$overview['pub_dns']?1:0?>&amp;page=<?=$overview['page']+1?>&amp;lang=<?=bimi_h($lang)?>"><?=bimi_h($i18n->t('next_page'))?></a>
        <?php endif; ?>
      </div>
    </div>
  </div>
  <?php else: ?>

  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('domain_select'))?></h2>
    <?php if (empty($allDomains)): ?>
      <p class="bm-bad"><?=bimi_h($i18n->t('no_domains'))?></p>
    <?php else: ?>
      <form method="get" class="bm-row">
        <input type="hidden" name="lang" value="<?=bimi_h($lang)?>">
        <div class="bm-col">
          <label class="bm-label" for="bm-domain"><?=bimi_h($i18n->t('col_domain'))?></label>
          <select id="bm-domain" name="domain" class="bm-select" onchange="this.form.submit()">
            <?php foreach ($allDomains as $d): ?>
              <option value="<?=bimi_h($d['domain'])?>" <?=$selectedDomain===$d['domain']?'selected':''?>>
                <?=bimi_h($d['domain'])?><?=$isWhm && $d['user']!=='' ? ' [' . bimi_h($d['user']) . ']' : ''?> (<?=bimi_h($d['type'])?>)
              </option>
            <?php endforeach; ?>
          </select>
        </div>
        <div class="bm-col" style="max-width:220px">
          <label class="bm-label" for="bm-sel"><?=bimi_h($i18n->t('selector_label'))?></label>
          <input id="bm-sel" name="selector" type="text" class="bm-input" value="<?=bimi_h($selector)?>" placeholder="default">
        </div>
        <div>
          <button type="submit" class="bm-btn bm-btn-secondary">OK</button>
        </div>
      </form>
      <?php if ($selectedMeta !== null): ?>
      <div class="bm-grid-4" style="margin-top:12px">
        <div class="bm-stat"><small><?=bimi_h($i18n->t('account_owner'))?></small><div class="val"><?=bimi_h($selectedMeta['user'] ?: $adapter->getOperatorName())?></div></div>
        <div class="bm-stat"><small><?=bimi_h($i18n->t('docroot'))?></small><div class="val"><?=bimi_h($selectedMeta['docroot'] ?: '—')?></div></div>
        <div class="bm-stat"><small><?=bimi_h($i18n->t('zone_name'))?></small><div class="val"><?=bimi_h(!empty($localZone['zone']) ? $localZone['zone'] : '—')?></div></div>
        <div class="bm-stat"><small><?=bimi_h($i18n->t('nameservers'))?></small><div class="val <?=!empty($inspection['ns']['is_external'])?'bm-warn':'bm-ok'?>">
          <?=!empty($inspection['ns']['is_external']) ? bimi_h($i18n->t('external_dns_detected')) : bimi_h($i18n->t('local_dns_detected'))?>
          <?php if (!empty($inspection['ns']['detected_provider'])): ?> (<?=bimi_h(strtoupper($inspection['ns']['detected_provider']))?>)<?php endif; ?>
        </div></div>
      </div>
      <div class="bm-hint">
        <?php if (!empty($inspection['ns']['local_ns'])): ?><div><strong>cPanel Zone NS:</strong> <?=bimi_h(implode(', ', $inspection['ns']['local_ns']))?></div><?php endif; ?>
        <?php if (!empty($inspection['ns']['public_ns'])): ?><div><strong>Public NS:</strong> <?=bimi_h(implode(', ', $inspection['ns']['public_ns']))?></div><?php endif; ?>
      </div>
      <?php endif; ?>
    <?php endif; ?>
  </div>

  <?php if ($selectedDomain !== '' && $inspection !== null): ?>
  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('auth_status_title'))?></h2>
    <div class="bm-grid-4">
      <div class="bm-stat">
        <small><?=bimi_h($i18n->t('dmarc_policy'))?></small>
        <div class="val <?=$inspection['dmarc']['ok']?'bm-ok':'bm-bad'?>">
          <?=$inspection['dmarc']['ok'] ? bimi_h($i18n->t('dmarc_ok')) : bimi_h($i18n->t('dmarc_not_ready'))?>
        </div>
        <div class="bm-hint"><?=bimi_h($inspection['dmarc']['record'] ?: $inspection['dmarc']['host'])?></div>
        <?php if (!empty($inspection['dmarc']['org_record']) && $inspection['dmarc']['org_domain'] !== $selectedDomain): ?>
          <div class="bm-hint">Org (<?=bimi_h($inspection['dmarc']['org_host'])?>): <?=bimi_h($inspection['dmarc']['org_record'])?></div>
        <?php endif; ?>
      </div>
      <div class="bm-stat">
        <small><?=bimi_h($i18n->t('spf_status'))?></small>
        <div class="val <?=$inspection['spf']['ok']?'bm-ok':'bm-warn'?>"><?=$inspection['spf']['record']!=='' ? bimi_h($i18n->t('found')) : bimi_h($i18n->t('not_found'))?></div>
        <div class="bm-hint"><?=bimi_h($inspection['spf']['record'] ?: $inspection['spf']['note'])?></div>
      </div>
      <div class="bm-stat">
        <small><?=bimi_h($i18n->t('dkim_status'))?></small>
        <div class="val <?=$inspection['dkim']['ok']?'bm-ok':'bm-warn'?>"><?=$inspection['dkim']['ok'] ? bimi_h($i18n->t('found')) : bimi_h($i18n->t('not_found'))?></div>
        <div class="bm-hint"><?=bimi_h($inspection['dkim']['note'])?></div>
      </div>
      <div class="bm-stat">
        <small><?=bimi_h($i18n->t('bimi_dns_status'))?> (<?=bimi_h($inspection['bimi']['host'])?>)</small>
        <div class="val <?=($inspection['bimi']['local']||$inspection['bimi']['public'])?'bm-ok':'bm-warn'?>">
          <?=bimi_h($i18n->t('local_zone_record'))?>: <?=$inspection['bimi']['local'] ? bimi_h($i18n->t('found')) : bimi_h($i18n->t('not_found'))?><br>
          <?=bimi_h($i18n->t('public_dns_record'))?>: <?=$inspection['bimi']['public'] ? bimi_h($i18n->t('found')) : bimi_h($i18n->t('not_found'))?>
        </div>
      </div>
    </div>

    <?php if (!$inspection['dmarc']['ok']): ?>
    <div class="bm-notice warning" style="margin-top:12px">
      <strong><?=bimi_h($i18n->t('dmarc_reasons_title'))?></strong>
      <ul class="bm-list">
        <?php foreach ($inspection['dmarc']['reasons'] as $reason): ?>
          <li><?=bimi_h($reason)?></li>
        <?php endforeach; ?>
      </ul>
      <div class="bm-hint" style="margin-top:6px"><?=bimi_h($i18n->t('dmarc_example_hint'))?>: <code>v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@<?=bimi_h($selectedDomain)?></code></div>
    </div>
    <?php endif; ?>

    <?php if ($inspection['bimi']['local'] !== null || $inspection['bimi']['public'] !== null): ?>
      <div class="bm-hint" style="margin-top:8px">
        <?php if ($inspection['bimi']['local'] !== null): ?>
          <div><strong><?=bimi_h($i18n->t('local_zone_record'))?>:</strong> <code><?=bimi_h($inspection['bimi']['local']['raw'])?></code></div>
        <?php endif; ?>
        <?php if ($inspection['bimi']['public'] !== null): ?>
          <div><strong><?=bimi_h($i18n->t('public_dns_record'))?>:</strong> <code><?=bimi_h($inspection['bimi']['public']['raw'])?></code></div>
        <?php endif; ?>
        <?php if ($inspection['bimi']['local'] !== null && $inspection['bimi']['public'] !== null && !$inspection['bimi']['in_sync']): ?>
          <div class="bm-warn"><strong><?=bimi_h($i18n->t('sync_mismatch'))?></strong></div>
        <?php endif; ?>
      </div>
    <?php endif; ?>
  </div>

  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('svg_section_title'))?></h2>
    <form method="post" enctype="multipart/form-data">
      <input type="hidden" name="csrf_token" value="<?=bimi_h($csrfToken)?>">
      <input type="hidden" name="domain" value="<?=bimi_h($selectedDomain)?>">
      <input type="hidden" name="selector" value="<?=bimi_h($selector)?>">
      <input type="hidden" name="lang" value="<?=bimi_h($lang)?>">
      <div class="bm-row">
        <div class="bm-col">
          <label class="bm-label" for="bm-svg-file"><?=bimi_h($i18n->t('svg_upload_file'))?></label>
          <input id="bm-svg-file" name="svg_file" type="file" accept=".svg,image/svg+xml" class="bm-input">
        </div>
        <div class="bm-col" style="max-width:220px">
          <label class="bm-label" for="bm-svg-dir"><?=bimi_h($i18n->t('svg_upload_dir'))?></label>
          <input id="bm-svg-dir" name="svg_dir" type="text" class="bm-input" value=".well-known/bimi">
        </div>
        <div class="bm-col" style="max-width:200px">
          <label class="bm-label" for="bm-svg-name"><?=bimi_h($i18n->t('svg_upload_filename'))?></label>
          <input id="bm-svg-name" name="svg_filename" type="text" class="bm-input" value="logo.svg">
        </div>
      </div>
      <label class="bm-check"><input type="checkbox" name="svg_auto_fix" value="1" checked> <?=bimi_h($i18n->t('svg_auto_fix'))?></label>
      <div class="bm-row" style="margin-top:12px">
        <button type="submit" name="action_upload_svg" value="1" class="bm-btn bm-btn-primary" <?=$csrfToken===''?'disabled':''?>><?=bimi_h($i18n->t('svg_upload_save'))?></button>
        <button type="submit" name="action_validate_svg_only" value="1" class="bm-btn bm-btn-secondary" <?=$csrfToken===''?'disabled':''?>><?=bimi_h($i18n->t('svg_validate_only'))?></button>
      </div>
    </form>

    <?php if ($svgReport !== null): ?>
      <div class="bm-notice <?=$svgReport['ok']?'success':'error'?>" style="margin-top:12px">
        <strong>SVG Tiny-PS: <?=$svgReport['ok']?'PASS':'FAIL'?></strong>
        (<?=bimi_h((string)$svgReport['info']['bytes'])?> bytes | version=<?=bimi_h($svgReport['info']['version'] ?: '—')?> | baseProfile=<?=bimi_h($svgReport['info']['baseProfile'] ?: '—')?> | viewBox=<?=bimi_h($svgReport['info']['viewBox'] ?: '—')?>)
        <?php if (!empty($svgReport['errors'])): ?>
          <ul class="bm-list"><?php foreach ($svgReport['errors'] as $e): ?><li><?=bimi_h($e)?></li><?php endforeach; ?></ul>
        <?php endif; ?>
        <?php if (!empty($svgReport['warnings'])): ?>
          <ul class="bm-list"><?php foreach ($svgReport['warnings'] as $w): ?><li><?=bimi_h($w)?></li><?php endforeach; ?></ul>
        <?php endif; ?>
      </div>
    <?php endif; ?>

    <?php
      $previewSrc = $previewSvgDataUri !== ''
        ? $previewSvgDataUri
        : (bimi_valid_https_url($logoUrlInput) ? $logoUrlInput : '');
    ?>
    <?php if ($previewSrc !== ''): ?>
      <div class="bm-preview-box">
        <div>
          <div class="bm-avatar-sq"><img src="<?=bimi_h($previewSrc)?>" alt="Square BIMI Preview" loading="lazy" referrerpolicy="no-referrer"></div>
          <div class="bm-hint" style="text-align:center"><?=bimi_h($i18n->t('svg_preview_square'))?></div>
        </div>
        <div>
          <div class="bm-avatar-ci"><img src="<?=bimi_h($previewSrc)?>" alt="Circle BIMI Preview" loading="lazy" referrerpolicy="no-referrer"></div>
          <div class="bm-hint" style="text-align:center"><?=bimi_h($i18n->t('svg_preview_circle'))?></div>
        </div>
        <div class="bm-hint"><strong><?=bimi_h($i18n->t('svg_preview_title'))?></strong></div>
      </div>
    <?php endif; ?>
  </div>

  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('vmc_section_title'))?> &amp; <?=bimi_h($i18n->t('dns_section_title'))?></h2>
    <form method="post">
      <input type="hidden" name="csrf_token" value="<?=bimi_h($csrfToken)?>">
      <input type="hidden" name="domain" value="<?=bimi_h($selectedDomain)?>">
      <input type="hidden" name="lang" value="<?=bimi_h($lang)?>">

      <div class="bm-row">
        <div class="bm-col">
          <label class="bm-label" for="bm-logo-url"><?=bimi_h($i18n->t('svg_url_label'))?></label>
          <input id="bm-logo-url" name="logo_url" type="url" class="bm-input" value="<?=bimi_h($logoUrlInput)?>" placeholder="https://<?=bimi_h($selectedDomain)?>/.well-known/bimi/logo.svg">
        </div>
        <div>
          <button type="submit" name="action_validate_svg_url" value="1" class="bm-btn bm-btn-secondary" <?=$csrfToken===''?'disabled':''?>><?=bimi_h($i18n->t('svg_url_test'))?></button>
        </div>
      </div>

      <div class="bm-row" style="margin-top:8px">
        <div class="bm-col">
          <label class="bm-label" for="bm-vmc-url"><?=bimi_h($i18n->t('vmc_url_label'))?></label>
          <input id="bm-vmc-url" name="vmc_url" type="url" class="bm-input" value="<?=bimi_h($vmcUrlInput)?>" placeholder="https://<?=bimi_h($selectedDomain)?>/.well-known/bimi/vmc.pem">
        </div>
        <div>
          <button type="submit" name="action_check_vmc" value="1" class="bm-btn bm-btn-secondary" <?=$csrfToken===''?'disabled':''?>><?=bimi_h($i18n->t('vmc_check_btn'))?></button>
        </div>
      </div>
      <div class="bm-hint"><?=bimi_h($i18n->t('vmc_hint'))?></div>

      <?php if ($vmcReport !== null && is_array($vmcReport['cert'])): $c = $vmcReport['cert']; ?>
        <div class="bm-notice <?=$vmcReport['ok']?'success':'error'?>" style="margin-top:10px">
          <strong><?=bimi_h($c['mark_type'])?></strong> — CN: <?=bimi_h($c['subject_cn'])?> | Org: <?=bimi_h($c['subject_o'])?> | Issuer: <?=bimi_h($c['issuer_o'])?> |
          <?=bimi_h($c['valid_from'])?> → <?=bimi_h($c['valid_to'])?> (<?=bimi_h((string)$c['days_remaining'])?>d) |
          SAN: <?=bimi_h(implode(', ', $c['san_domains']) ?: '—')?> |
          BIMI EKU: <?=$c['has_bimi_eku']?'OK':'FAIL'?> | Logotype SVG: <?=!empty($c['embedded_svg_valid'])?'OK':'FAIL'?> | MVA Chain: <?=!empty($c['mva_verified'])?'VERIFIED':'UNVERIFIED'?> | Revocation: <?=bimi_h(strtoupper((string)($c['revocation_status'] ?? 'unchecked')))?>
          <?php if (!empty($vmcReport['errors'])): ?>
            <ul class="bm-list"><?php foreach ($vmcReport['errors'] as $e): ?><li><?=bimi_h($e)?></li><?php endforeach; ?></ul>
          <?php endif; ?>
          <?php if (!empty($vmcReport['warnings'])): ?>
            <ul class="bm-list"><?php foreach ($vmcReport['warnings'] as $w): ?><li><?=bimi_h($w)?></li><?php endforeach; ?></ul>
          <?php endif; ?>
        </div>
      <?php endif; ?>

      <div class="bm-row" style="margin-top:10px">
        <div class="bm-col" style="max-width:200px">
          <label class="bm-label" for="bm-sel-post"><?=bimi_h($i18n->t('selector_label'))?></label>
          <input id="bm-sel-post" name="selector" type="text" class="bm-input" value="<?=bimi_h($selector)?>">
        </div>
        <div class="bm-col" style="max-width:160px">
          <label class="bm-label" for="bm-ttl"><?=bimi_h($i18n->t('ttl_label'))?></label>
          <input id="bm-ttl" name="ttl" type="number" min="60" max="86400" class="bm-input" value="<?=bimi_h((string)($inspection['bimi']['local_ttl'] ?? 3600))?>">
        </div>
      </div>

      <label class="bm-check"><input type="checkbox" name="sync_local_cpanel" value="1" checked> <?=bimi_h($i18n->t('sync_local_cpanel'))?></label>
      <label class="bm-check"><input type="checkbox" name="sync_external_dns" value="1" <?=(($extCfg['provider'] ?? 'none') !== 'none') ? 'checked' : ''?>> <?=bimi_h($i18n->t('sync_external_dns'))?> (<?=bimi_h($extCfg['provider'] ?? 'none')?>)</label>

      <div class="bm-row" style="margin-top:14px">
        <button type="submit" name="action_save_bimi" value="1" class="bm-btn bm-btn-primary" <?=$csrfToken===''?'disabled':''?>><?=bimi_h($i18n->t('btn_save_bimi'))?></button>
        <?php if ($inspection['bimi']['local'] !== null || ($extCfg['provider'] ?? 'none') !== 'none'): ?>
          <button type="submit" name="action_delete_bimi" value="1" class="bm-btn bm-btn-danger" <?=$csrfToken===''?'disabled':''?> onclick="return confirm('<?=bimi_h($i18n->t('confirm_delete'))?>');"><?=bimi_h($i18n->t('btn_delete_bimi'))?></button>
        <?php endif; ?>
      </div>
    </form>

    <div style="margin-top:14px">
      <div class="bm-hint"><strong><?=bimi_h($i18n->t('manual_dns_title'))?></strong> (Host: <code><?=bimi_h($selector)?>._bimi.<?=bimi_h($selectedDomain)?></code> | Type: <code>TXT</code>)</div>
      <code class="bm-code"><?=bimi_h($exampleTxt)?></code>
    </div>
  </div>

  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('ext_dns_settings_title'))?></h2>
    <form method="post">
      <input type="hidden" name="csrf_token" value="<?=bimi_h($csrfToken)?>">
      <input type="hidden" name="domain" value="<?=bimi_h($selectedDomain)?>">
      <input type="hidden" name="selector" value="<?=bimi_h($selector)?>">
      <input type="hidden" name="lang" value="<?=bimi_h($lang)?>">
      <div class="bm-grid-2">
        <div>
          <label class="bm-label" for="bm-ext-prov"><?=bimi_h($i18n->t('ext_provider'))?></label>
          <select id="bm-ext-prov" name="provider" class="bm-select">
            <option value="none" <?=($extCfg['provider']??'')==='none'?'selected':''?>><?=bimi_h($i18n->t('ext_provider_none'))?></option>
            <option value="cloudflare" <?=($extCfg['provider']??'')==='cloudflare'?'selected':''?>><?=bimi_h($i18n->t('ext_provider_cloudflare'))?></option>
            <option value="hetzner" <?=($extCfg['provider']??'')==='hetzner'?'selected':''?>><?=bimi_h($i18n->t('ext_provider_hetzner'))?></option>
            <option value="digitalocean" <?=($extCfg['provider']??'')==='digitalocean'?'selected':''?>><?=bimi_h($i18n->t('ext_provider_digitalocean'))?></option>
            <option value="bunny" <?=($extCfg['provider']??'')==='bunny'?'selected':''?>><?=bimi_h($i18n->t('ext_provider_bunny'))?></option>
            <option value="webhook" <?=($extCfg['provider']??'')==='webhook'?'selected':''?>><?=bimi_h($i18n->t('ext_provider_webhook'))?></option>
          </select>
        </div>
        <div>
          <label class="bm-label" for="bm-ext-tok"><?=bimi_h($i18n->t('ext_token'))?></label>
          <input id="bm-ext-tok" name="api_token" type="password" autocomplete="new-password" class="bm-input" placeholder="••••••••">
          <?php if (!empty($extCfg['api_token'])): ?>
            <div class="bm-hint"><?=bimi_h($i18n->t('ext_token_saved', ['mask' => SettingsStore::maskSecret((string)$extCfg['api_token'])]))?></div>
          <?php endif; ?>
        </div>
        <div>
          <label class="bm-label" for="bm-ext-email"><?=bimi_h($i18n->t('ext_email'))?></label>
          <input id="bm-ext-email" name="email" type="email" class="bm-input" value="<?=bimi_h($extCfg['email'] ?? '')?>">
        </div>
        <div>
          <label class="bm-label" for="bm-ext-hook"><?=bimi_h($i18n->t('ext_webhook_url'))?></label>
          <input id="bm-ext-hook" name="webhook_url" type="url" class="bm-input" value="<?=bimi_h($extCfg['webhook_url'] ?? '')?>" placeholder="https://dns-automation.example.com/bimi">
        </div>
      </div>
      <div class="bm-row" style="margin-top:8px">
        <div class="bm-col" style="max-width:300px">
          <label class="bm-label" for="bm-ext-zoneid"><?=bimi_h($i18n->t('ext_zone_id_label'))?></label>
          <input id="bm-ext-zoneid" name="zone_id" type="text" class="bm-input" value="<?=bimi_h($extCfg['zone_id'] ?? '')?>">
        </div>
      </div>
      <label class="bm-check"><input type="checkbox" name="scope_domain_only" value="1"> <?=bimi_h($lang==='en' ? 'Apply only to ' . $selectedDomain : 'Yalnızca ' . $selectedDomain . ' alan adına uygula')?></label>
      <label class="bm-check"><input type="checkbox" name="clear_token" value="1"> <?=bimi_h($i18n->t('ext_clear_token'))?></label>
      <div style="margin-top:12px">
        <button type="submit" name="action_save_ext_dns" value="1" class="bm-btn bm-btn-secondary" <?=$csrfToken===''?'disabled':''?>><?=bimi_h($i18n->t('ext_save_settings'))?></button>
      </div>
    </form>
  </div>

  <?php if (!empty($auditEntries)): ?>
  <div class="bm-card">
    <h2><?=bimi_h($i18n->t('audit_title'))?></h2>
    <div style="overflow-x:auto">
      <table class="bm-table">
        <thead><tr><th>UTC</th><th>Operator</th><th>Domain</th><th>Action</th><th>Result</th></tr></thead>
        <tbody>
          <?php foreach ($auditEntries as $au): ?>
          <tr>
            <td><?=bimi_h((string)($au['ts'] ?? ''))?></td>
            <td><?=bimi_h((string)($au['operator'] ?? ''))?></td>
            <td><?=bimi_h((string)($au['domain'] ?? ''))?></td>
            <td><?=bimi_h((string)($au['action'] ?? ''))?></td>
            <td><span class="<?=!empty($au['ok'])?'bm-ok':'bm-bad'?>"><?=!empty($au['ok'])?'OK':'FAIL'?></span> — <?=bimi_h((string)($au['detail'] ?? ''))?></td>
          </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
  <?php endif; ?>
  <?php endif; ?>
  <?php endif; ?>
</div>
<?php
    }
}
