<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/TestHarness.php';

echo "=== [Group E] Security, SSRF, Storage, CSRF & UI Localization Tests ===\n";

// 1. Domain, Selector, and URL Validation
t_assert(bimi_valid_domain('example.com'), 'Valid apex domain');
t_assert(bimi_valid_domain('mail.sub.example.com'), 'Valid subdomain');
t_assert(bimi_valid_domain('xn--bcher-kva.example'), 'Valid Punycode IDN domain');
t_assert(!bimi_valid_domain('bad..example.com'), 'Reject traversal domain');
t_assert(bimi_valid_selector('default'), 'Valid selector default');
t_assert(bimi_valid_selector('brand_2026-eu'), 'Valid custom selector');
t_assert(!bimi_valid_selector('bad.sel'), 'Reject selector with dot');
t_assert(bimi_valid_https_url('https://example.com/.well-known/bimi/logo.svg'), 'Valid HTTPS URL');
t_assert(bimi_valid_https_url('https://hooks.example.com:8443/bimi'), 'Valid HTTPS webhook URL on 8443');
t_assert(!bimi_valid_https_url('http://example.com/logo.svg'), 'Reject HTTP URL');
t_assert(!bimi_valid_https_url('https://user:pass@example.com/logo.svg'), 'Reject URL with embedded credentials');
t_assert(!bimi_valid_https_url('https://example.com:22/hook'), 'Reject privileged non-HTTPS port :22');
t_assert(!bimi_valid_https_url('https://example.com:6379/hook'), 'Reject blocked service port :6379');
t_assert(!bimi_valid_https_url('https://example.com:2087/hook'), 'Reject WHM service port :2087');

// 2. SSRF IP Blocking & Redirect Hop Verification
$blockedIps = [
    '127.0.0.1', '10.0.0.1', '172.16.5.4', '192.168.1.1',
    '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1',
    '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1',
    'fec0::1', '2001::1', '2002:7f00:1::', '2002:0a00:0001::', '2001:db8::1', '100::1',
    '64:ff9b::127.0.0.1', '64:ff9b::10.0.0.1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
];
foreach ($blockedIps as $ip) {
    t_assert(bimi_is_blocked_ip($ip), 'SSRF blocks restricted IP: ' . $ip);
}
foreach (['93.184.216.34', '1.1.1.1', '2606:2800:220:1:248:1893:25c8:1946'] as $pubIp) {
    t_assert(!bimi_is_blocked_ip($pubIp), 'SSRF allows public IP: ' . $pubIp);
}

t_assert(!bimi_resolve_safe_host('localhost')['ok'], 'SSRF blocks localhost hostname');

$redirectBlocked = bimi_http_get(
    'https://public.example/logo.svg',
    65536,
    5,
    static function (string $host): array {
        if ($host === 'public.example') {
            return ['93.184.216.34'];
        }
        if ($host === 'internal.example') {
            return ['10.20.30.40'];
        }
        return [];
    },
    static function (string $method, string $url): array {
        if ($url === 'https://public.example/logo.svg') {
            return ['status' => 302, 'location' => 'https://internal.example/secret', 'body' => '', 'content_type' => '', 'error' => ''];
        }
        return ['status' => 200, 'location' => '', 'body' => 'SHOULD_NOT_REACH', 'content_type' => 'text/plain', 'error' => ''];
    }
);
t_assert(!$redirectBlocked['ok'] && stripos($redirectBlocked['error'], 'restricted') !== false, 'bimi_http_get blocks SSRF on redirect hop');

// CRL/OCSP transport SSRF protection
$crlSsrf = bimi_crl_http_fetch('GET', 'http://127.0.0.1/crl.der');
t_assert(!$crlSsrf['ok'], 'bimi_crl_http_fetch blocks loopback IP');
$crlScheme = bimi_crl_http_fetch('GET', 'file:///etc/passwd');
t_assert(!$crlScheme['ok'], 'bimi_crl_http_fetch blocks non-HTTP(S) scheme');
$crlPort = bimi_crl_http_fetch('GET', 'http://crl.example.com:8080/crl.der');
t_assert(!$crlPort['ok'], 'bimi_crl_http_fetch blocks disallowed port :8080');

// Webhook SSRF blocking + explicit JSON failure check
$extSsrf = new ExternalDnsManager(
    static fn (): array => ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''],
    static fn (): array => ['10.0.0.5']
);
$hookRes = $extSsrf->upsertBimiRecord(['provider' => 'webhook', 'webhook_url' => 'https://hook.internal.example/dns'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/a.svg; a=');
t_assert(!$hookRes['ok'] && stripos($hookRes['message'], 'SSRF') !== false, 'Webhook SSRF blocks private IP resolution');

$extWebhookFailJson = new ExternalDnsManager(
    static fn (): array => ['ok' => true, 'status' => 200, 'body' => json_encode(['ok' => false, 'error' => 'Zone rejected']), 'error' => ''],
    static fn (): array => ['93.184.216.34']
);
$hookJsonErr = $extWebhookFailJson->upsertBimiRecord(['provider' => 'webhook', 'webhook_url' => 'https://hook.public.example/dns'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/a.svg; a=');
t_assert(!$hookJsonErr['ok'] && strpos($hookJsonErr['message'], 'Zone rejected') !== false, 'Webhook reports failure when JSON payload sets ok=false');

// 3. Relative path sanitization & Symlink docroot protection
t_assert(
    bimi_sanitize_rel_dir('..') === null
    && bimi_sanitize_rel_dir('../.well-known/bimi') === null
    && bimi_sanitize_rel_dir('a/b/..') === null
    && bimi_sanitize_rel_dir('bad dir/!@#') === null
    && bimi_sanitize_rel_dir('.well-known/bimi') === '.well-known/bimi'
    && bimi_sanitize_rel_dir('') === '',
    'bimi_sanitize_rel_dir rejects traversal/unsafe chars and preserves valid relative dirs'
);

$secWorkDir = dirname(__DIR__) . '/.tmp_sec_' . uniqid();
@mkdir($secWorkDir, 0700, true);

$symDoc = $secWorkDir . '/sym_test/public_html';
@mkdir($symDoc . '/.well-known', 0755, true);
$outsideDir = $secWorkDir . '/outside';
@mkdir($outsideDir, 0755, true);
if (@symlink($outsideDir, $symDoc . '/.well-known/bimi')) {
    $symBlocked = bimi_save_docroot_svg(
        'alice.com',
        $symDoc,
        '.well-known/bimi',
        'logo.svg',
        '<svg/>',
        static fn (): array => ['ok' => true],
        static fn (): array => ['ok' => true]
    );
    t_assert(!$symBlocked['ok'] && stripos($symBlocked['message'], 'symlink') !== false, 'bimi_save_docroot_svg blocks symlinked subdirectory');
} else {
    t_skip('OS symlink creation requires elevated privilege on Windows');
}

// 4. SettingsStore (encryption fail-closed vs active cipher, lock, stale tmp cleanup, webhook HTTPS, audit redaction, CSRF)
$tmpStoreDir = $secWorkDir . '/store';
$store = new SettingsStore($tmpStoreDir);
@mkdir($tmpStoreDir, 0700, true);
$staleTmp = $tmpStoreDir . '/config.json.tmp.deadbeef01';
file_put_contents($staleTmp, 'stale');
@touch($staleTmp, time() - 600);

$hasTokenCipher = function_exists('sodium_crypto_secretbox')
    || (function_exists('openssl_encrypt') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true));
if ($hasTokenCipher) {
    $s1 = $store->saveExternalDnsConfig(['provider' => 'cloudflare', 'api_token' => 'cf_super_secret_token']);
    $s2 = $store->saveExternalDnsConfig(['provider' => 'cloudflare', 'api_token' => '']);
    $loaded = $store->getExternalDnsConfig('example.com');
    $rawCfg = (string)@file_get_contents($tmpStoreDir . '/config.json');
    t_assert($s1 && $s2 && $loaded['api_token'] === 'cf_super_secret_token', 'SettingsStore encrypts and preserves existing API token when blank');
    t_assert(strpos($rawCfg, 'cf_super_secret_token') === false && strpos($rawCfg, 'enc:') !== false, 'SettingsStore never persists plaintext API token on disk');
} else {
    $failSave = $store->saveExternalDnsConfig(['provider' => 'cloudflare', 'api_token' => 'cf_super_secret_token']);
    t_assert(!$failSave, 'SettingsStore fails closed when no encryption cipher is available');
    t_skip('Live token encryption roundtrip requires libsodium or OpenSSL AES-256-GCM');
}

t_assert(!$store->saveExternalDnsConfig(['provider' => 'webhook', 'webhook_url' => 'http://plain.example/hook']), 'SettingsStore rejects non-HTTPS webhook_url');
t_assert($store->saveExternalDnsConfig(['provider' => 'webhook', 'webhook_url' => 'https://hooks.example.com/bimi']), 'SettingsStore accepts valid HTTPS webhook_url');
clearstatcache(true, $staleTmp);
t_assert(!is_file($staleTmp), 'SettingsStore cleans up orphaned stale *.tmp.* files during writeAtomic');
t_assert(SettingsStore::maskSecret('cf_super_secret_token') === 'cf_************ken', 'SettingsStore masks secrets cleanly');

$store->appendAudit('alice', 'example.com', 'upsert_external_bimi', false, 'Auth Bearer secret_abc_12345 failed');
$audits = $store->readRecentAudit(5);
t_assert(count($audits) === 1 && strpos((string)$audits[0]['detail'], 'secret_abc_12345') === false, 'SettingsStore scrubs Bearer token secrets from audit logs');

$tok = bimi_csrf_token($store, 'cpanel:alice');
t_assert(bimi_verify_csrf($store, 'cpanel:alice', $tok), 'Valid CSRF token verifies');
t_assert(!bimi_verify_csrf($store, 'cpanel:bob', $tok), 'CSRF token bound to operator rejects cross-user use');

$blockedPath = $secWorkDir . '/not_a_dir';
file_put_contents($blockedPath, 'x');
$brokenStore = new SettingsStore($blockedPath);
$csrfFailedClosed = false;
try {
    bimi_csrf_token($brokenStore, 'cpanel:alice');
} catch (RuntimeException $e) {
    $csrfFailedClosed = true;
}
t_assert($csrfFailedClosed && !bimi_verify_csrf($brokenStore, 'cpanel:alice', $tok), 'CSRF fails closed when secure secret cannot be stored');

$badHomeRejected = false;
try {
    SettingsStore::forCpanelUser($secWorkDir . '/missing_home_dir');
} catch (RuntimeException $e) {
    $badHomeRejected = true;
}
t_assert($badHomeRejected, 'SettingsStore::forCpanelUser rejects missing home dir instead of using /tmp');

// 5. User Isolation & UiRenderer End-to-End (cPanel, WHM >150 pagination, GET immutability, global vs scoped DNS save, error notices)
$acctHome1 = $secWorkDir . '/home_u1';
$acctHome2 = $secWorkDir . '/home_u2';
@mkdir($acctHome1, 0700, true);
@mkdir($acctHome2, 0700, true);
$acctSummaryCalls = 0;

$manyDomains = [];
for ($i = 1; $i <= 199; $i++) {
    $manyDomains[] = ['domain' => "dom{$i}.example", 'user' => 'u' . (($i % 4) + 1), 'domain_type' => 'main', 'docroot' => $acctHome1 . '/public_html'];
}
$manyDomains[] = ['domain' => 'u2.example', 'user' => 'u2', 'domain_type' => 'main', 'docroot' => $acctHome2 . '/public_html'];

$whmUiMock = new WhmAdapter(static function (string $bin, array $args) use (&$acctSummaryCalls, $acctHome1, $acctHome2, $manyDomains): array {
    $joined = implode(' ', $args);
    if (strpos($joined, 'get_domain_info') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['domains' => $manyDomains]])];
    }
    if (strpos($joined, 'accountsummary') !== false) {
        $acctSummaryCalls++;
        $home = strpos($joined, 'user=u2') !== false ? $acctHome2 : $acctHome1;
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['acct' => [['homedir' => $home]]]])];
    }
    return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['payload' => []]])];
});

$sU1a = $whmUiMock->getAccountSettingsStore('u1');
$sU1b = $whmUiMock->getAccountSettingsStore('u1');
$ownerProp = new ReflectionProperty(SettingsStore::class, 'ownerUser');
$ownerProp->setAccessible(true);
t_assert(
    $sU1a instanceof SettingsStore && $sU1b instanceof SettingsStore && $acctSummaryCalls === 1 && $ownerProp->getValue($sU1a) === 'u1',
    'WhmAdapter::getAccountSettingsStore caches account homedir and passes ownerUser'
);

$mockCpanelUi = new class {
    public function uapi(string $module, string $func, array $args = []): array
    {
        if ($module === 'Variables' && $func === 'get_user_information') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => ['user' => 'alice', 'home' => sys_get_temp_dir(), 'locale' => 'tr']]]];
        }
        if ($module === 'DomainInfo' && $func === 'domains_data') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => [
                ['domain' => 'alice.com', 'user' => 'alice', 'type' => 'main_domain', 'documentroot' => '/home/alice/public_html'],
            ]]]];
        }
        if ($module === 'DNS' && $func === 'parse_zone') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => [
                ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 5, 'dname_b64' => base64_encode('_dmarc.alice.com.'), 'data_b64' => [base64_encode('v=DMARC1; p=reject; pct=100')]],
            ]]]];
        }
        return ['cpanelresult' => ['result' => ['status' => 1, 'data' => []]]];
    }
    public function api2(string $module, string $func, array $args = []): array
    {
        return ['cpanelresult' => ['event' => ['result' => 1], 'data' => []]];
    }
};

$cpUi = new CpanelAdapter($mockCpanelUi);
$uiStore = new SettingsStore($secWorkDir . '/ui_store');
$_SERVER['REQUEST_METHOD'] = 'GET';
$_GET = ['domain' => 'alice.com', 'lang' => 'tr'];
$_POST = [];
ob_start();
UiRenderer::handleRequest($cpUi, $uiStore);
$cpHtml = (string)ob_get_clean();
t_assert(strpos($cpHtml, 'alice.com') !== false && strpos($cpHtml, 'BIMI Manager') !== false, 'UiRenderer renders cPanel Jupiter TR view cleanly');

$_GET = ['domain' => 'alice.com', 'lang' => 'en'];
ob_start();
UiRenderer::handleRequest($cpUi, $uiStore);
$enHtml = (string)ob_get_clean();
t_assert(
    !is_file($secWorkDir . '/ui_store/config.json')
    && strpos($enHtml, 'Zone ID (optional / Cloudflare)') !== false
    && strpos($enHtml, 'Domain Selection') !== false
    && strpos($enHtml, 'Sayfa ') === false,
    'UiRenderer does not mutate config.json on GET lang switch and renders clean EN labels'
);

$_GET = ['tab' => 'overview', 'page' => '4', 'per_page' => '50', 'lang' => 'en'];
ob_start();
UiRenderer::handleRequest($whmUiMock, $uiStore);
$whmPage4 = (string)ob_get_clean();
t_assert(strpos($whmPage4, 'Showing 151–200 of 200 domains') !== false && strpos($whmPage4, '/ page') !== false && strpos($whmPage4, 'Page 4 / 4') !== false, 'UiRenderer WHM overview paginates beyond 150 domains in EN');

$_GET = ['tab' => 'overview', 'q' => 'dom199', 'lang' => 'en'];
ob_start();
UiRenderer::handleRequest($whmUiMock, $uiStore);
$whmSearch = (string)ob_get_clean();
t_assert(strpos($whmSearch, 'dom199.example') !== false && strpos($whmSearch, 'of 1 domains') !== false, 'UiRenderer WHM overview filters across all 200 domains');

$whmGlobStore = new SettingsStore($secWorkDir . '/whm_glob_store');
$csrfWhm = bimi_csrf_token($whmGlobStore, 'whm:root');
$_SERVER['REQUEST_METHOD'] = 'POST';
$_GET = ['lang' => 'en'];
$_POST = [
    'action_save_ext_dns' => '1',
    'csrf_token' => $csrfWhm,
    'domain' => 'u2.example',
    'lang' => 'en',
    'provider' => 'cloudflare',
    'api_token' => '',
    'zone_id' => 'z_global',
];
ob_start();
UiRenderer::handleRequest($whmUiMock, $whmGlobStore);
ob_end_clean();
$globLoaded = $whmGlobStore->getExternalDnsConfig('');
$userAcctLoaded = (new SettingsStore($acctHome2 . '/.bimi_manager'))->getExternalDnsConfig('u2.example');
t_assert(
    $globLoaded['provider'] === 'cloudflare' && $globLoaded['zone_id'] === 'z_global' && $userAcctLoaded['provider'] === 'none',
    'UiRenderer WHM global external DNS save writes to WHM store when scope_domain_only is unchecked'
);

$_POST['scope_domain_only'] = '1';
$_POST['zone_id'] = 'z_user_only';
ob_start();
UiRenderer::handleRequest($whmUiMock, $whmGlobStore);
ob_end_clean();
$userAcctLoaded2 = (new SettingsStore($acctHome2 . '/.bimi_manager'))->getExternalDnsConfig('u2.example');
$globLoaded2 = $whmGlobStore->getExternalDnsConfig('');
t_assert(
    $userAcctLoaded2['provider'] === 'cloudflare' && $userAcctLoaded2['zone_id'] === 'z_user_only' && $globLoaded2['zone_id'] === 'z_global',
    'UiRenderer WHM scoped external DNS save isolates settings to user store when scope_domain_only is checked'
);

// Failed VMC check must never display a success badge/notice
$_POST = [
    'action_check_vmc' => '1',
    'csrf_token' => $csrfWhm,
    'domain' => 'u2.example',
    'lang' => 'en',
    'vmc_url' => 'http://invalid.example/cert.pem',
];
ob_start();
UiRenderer::handleRequest($whmUiMock, $whmGlobStore);
$vmcErrHtml = (string)ob_get_clean();
t_assert(strpos($vmcErrHtml, 'bm-notice error') !== false && strpos($vmcErrHtml, 'verified') === false, 'UiRenderer displays error notice when VMC URL validation fails');

$_SERVER['REQUEST_METHOD'] = 'GET';
$_GET = ['domain' => 'u2.example', 'lang' => 'en'];
$_POST = [];
ob_start();
UiRenderer::handleRequest($whmUiMock, $whmGlobStore);
$whmEnManage = (string)ob_get_clean();
t_assert(strpos($whmEnManage, 'Example BIMI-ready DMARC record') !== false, 'UiRenderer renders localized EN DMARC example hint when DMARC is invalid');
$_GET = [];

t_rm_dir($secWorkDir);
t_finish_if_standalone(__FILE__);
