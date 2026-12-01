<?php
declare(strict_types=1);

$base = dirname(__DIR__) . '/bimi-manager-cpanel';
require_once $base . '/lib/bootstrap.php';

$passed = 0;
$failed = 0;
$skipped = 0;

function t_assert(bool $cond, string $label): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
        echo "[PASS] {$label}\n";
    } else {
        $failed++;
        echo "[FAIL] {$label}\n";
    }
}

function t_skip(string $label): void
{
    global $skipped;
    $skipped++;
    echo "[SKIP] {$label}\n";
}

function t_rm_dir(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    foreach (scandir($dir) ?: [] as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $p = $dir . DIRECTORY_SEPARATOR . $item;
        if (is_dir($p) && !is_link($p)) {
            t_rm_dir($p);
        } else {
            @unlink($p);
        }
    }
    @rmdir($dir);
}

// 1. Domain / Selector / URL helpers
t_assert(bimi_valid_domain('example.com'), 'Valid apex domain');
t_assert(bimi_valid_domain('mail.sub.example.com'), 'Valid subdomain');
t_assert(bimi_valid_domain('xn--bcher-kva.xn--p1ai'), 'Valid Punycode IDN domain');
t_assert(!bimi_valid_domain('../evil.com'), 'Reject traversal domain');
t_assert(bimi_valid_selector('default'), 'Valid selector default');
t_assert(bimi_valid_selector('brand_2026-a'), 'Valid custom selector');
t_assert(!bimi_valid_selector('bad.selector'), 'Reject selector with dot');
t_assert(bimi_valid_https_url('https://example.com/.well-known/bimi/logo.svg'), 'Valid HTTPS URL');
t_assert(!bimi_valid_https_url('http://example.com/logo.svg'), 'Reject HTTP URL');
t_assert(!bimi_valid_https_url('https://user:pass@example.com/logo.svg'), 'Reject URL with embedded credentials');

// 2. SSRF IP & Redirect Protection
foreach ([
    '127.0.0.1', '10.0.0.1', '172.16.5.4', '192.168.1.1',
    '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1',
    '::1', '::', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'fec0::1',
    '2001::1', '2002:7f00:1::', '2002:0a00:0001::', '2001:db8::1', '100::1',
    '64:ff9b::127.0.0.1', '64:ff9b::10.0.0.1',
    '::ffff:127.0.0.1', '::ffff:10.0.0.1'
] as $blockedIp) {
    t_assert(bimi_is_blocked_ip($blockedIp), 'SSRF blocks restricted IP: ' . $blockedIp);
}
foreach (['93.184.216.34', '1.1.1.1', '2606:2800:220:1:248:1893:25c8:1946'] as $publicIp) {
    t_assert(!bimi_is_blocked_ip($publicIp), 'SSRF allows public IP: ' . $publicIp);
}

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
        return ['ok' => false, 'status' => 302, 'content_type' => '', 'body' => '', 'location' => 'https://internal.example/secret', 'error' => ''];
    }
);
t_assert(!$redirectBlocked['ok'] && stripos($redirectBlocked['error'], 'restricted') !== false, 'bimi_http_get blocks SSRF on redirect hop');

$webhookMgr = new ExternalDnsManager(
    static function (): array {
        return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
    },
    static function (string $host): array {
        return $host === 'evil-internal.example' ? ['192.168.10.10'] : ['93.184.216.34'];
    }
);
$ssrfHook = $webhookMgr->upsertBimiRecord(
    ['provider' => 'webhook', 'webhook_url' => 'https://evil-internal.example/hook', 'api_token' => 'tok_secret_99'],
    'example.com',
    'default',
    'v=BIMI1; l=https://example.com/logo.svg; a='
);
t_assert(!$ssrfHook['ok'] && stripos($ssrfHook['message'], 'SSRF') !== false, 'Webhook SSRF blocks private IP resolution');

// 3. Safety guard against touching SPF / DKIM / DMARC
foreach (['_dmarc', '_dmarc.example.com', 'default._domainkey', 'example.com.', '@'] as $blockedHost) {
    $blocked = false;
    try {
        DnsZoneHelper::assertBimiWriteAllowed($blockedHost, 'TXT');
    } catch (RuntimeException $e) {
        $blocked = true;
    }
    t_assert($blocked, 'Safety guard blocks non-BIMI host: ' . $blockedHost);
}
$nonTxtBlocked = false;
try {
    DnsZoneHelper::assertBimiWriteAllowed('default._bimi', 'A');
} catch (RuntimeException $e) {
    $nonTxtBlocked = true;
}
t_assert($nonTxtBlocked, 'Safety guard blocks non-TXT record type');

// 4. CpanelAdapter (mocked CPANEL LiveAPI)
$mockCpanel = new class {
    public bool $hasExistingBimi = false;
    public int $domainsDataCalls = 0;
    public bool $api2MissingEvent = false;
    public function uapi(string $module, string $func, array $args = []): array
    {
        if ($module === 'Variables' && $func === 'get_user_information') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => ['user' => 'alice', 'home' => sys_get_temp_dir(), 'locale' => 'tr']]]];
        }
        if ($module === 'DomainInfo' && $func === 'domains_data') {
            $this->domainsDataCalls++;
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => [
                ['domain' => 'alice.com', 'user' => 'alice', 'type' => 'main_domain', 'documentroot' => '/home/alice/public_html'],
                ['domain' => 'mail.alice.com', 'user' => 'alice', 'type' => 'sub_domain', 'documentroot' => '/home/alice/mail'],
            ]]]];
        }
        if ($module === 'DNS' && $func === 'parse_zone') {
            if ($args['zone'] === 'mail.alice.com') {
                return ['cpanelresult' => ['result' => ['status' => 0, 'errors' => ['Zone does not exist']]]];
            }
            $rows = [
                ['type' => 'record', 'record_type' => 'SOA', 'line_index' => 1, 'dname_b64' => base64_encode('alice.com.'), 'data_b64' => [base64_encode('ns1.host.com.'), base64_encode('admin.host.com.'), base64_encode('2026120105')]],
                ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 5, 'dname_b64' => base64_encode('_dmarc.alice.com.'), 'data_b64' => [base64_encode('v=DMARC1; p=reject; pct=100')]],
            ];
            if ($this->hasExistingBimi) {
                $rows[] = ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 9, 'dname_b64' => base64_encode('default._bimi.mail.alice.com.'), 'data_b64' => [base64_encode('v=BIMI1; l=https://mail.alice.com/old.svg; a=')]];
            }
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => $rows]]];
        }
        if ($module === 'DNS' && $func === 'mass_edit_zone') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => ['new_serial' => '2026120106']]]];
        }
        if ($module === 'Fileman' && $func === 'save_file_content') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => []]]];
        }
        return ['cpanelresult' => ['result' => ['status' => 0, 'errors' => ['Unexpected call']]]];
    }
    public function api2(string $module, string $func, array $args = []): array
    {
        if ($this->api2MissingEvent) {
            return ['cpanelresult' => ['data' => []]];
        }
        return ['cpanelresult' => ['event' => ['result' => 1], 'data' => []]];
    }
};

$cp = new CpanelAdapter($mockCpanel);
$cpDomains = $cp->listDomains();
$cpDomains2 = $cp->listDomains();
t_assert(count($cpDomains) === 2 && $cpDomains[0]['domain'] === 'alice.com' && $mockCpanel->domainsDataCalls === 1, 'CpanelAdapter unwraps cpanelresult, lists domains, and caches listDomains()');
t_assert($cp->getHomeDir() === sys_get_temp_dir(), 'CpanelAdapter caches account home directory from loadUserInfo()');
$denied = $cp->upsertBimiTxtRecord('bob.org', 'default', 'v=BIMI1; l=https://bob.org/a.svg; a=');
t_assert(!$denied['ok'], 'CpanelAdapter rejects domain outside user account');
$createSub = $cp->upsertBimiTxtRecord('mail.alice.com', 'default', 'v=BIMI1; l=https://mail.alice.com/logo.svg; a=');
t_assert($createSub['ok'] && $createSub['action'] === 'created', 'CpanelAdapter creates BIMI TXT in parent zone for subdomain');
$mockCpanel->hasExistingBimi = true;
$updateSub = $cp->upsertBimiTxtRecord('mail.alice.com', 'default', 'v=BIMI1; l=https://mail.alice.com/logo2.svg; a=');
t_assert($updateSub['ok'] && $updateSub['action'] === 'updated', 'CpanelAdapter updates existing BIMI TXT via mass_edit_zone');
$badDirSave = $cp->saveLogoFile('alice.com', '../.well-known/bimi', 'evil.svg', '<svg/>');
t_assert(!$badDirSave['ok'], 'CpanelAdapter rejects directory traversal in svg_dir');
$saveSvg = $cp->saveLogoFile('alice.com', '.well-known/bimi', '../evil.svg', '<svg/>');
t_assert($saveSvg['ok'] && $saveSvg['url'] === 'https://alice.com/.well-known/bimi/evil.svg', 'CpanelAdapter saves valid dir and sanitizes filename traversal');

// API2 missing event.result must fail closed
$mockCpanel->api2MissingEvent = true;
$refCallApi2 = new ReflectionMethod(CpanelAdapter::class, 'callApi2');
$refCallApi2->setAccessible(true);
$api2MissingRes = $refCallApi2->invoke($cp, 'Fileman', 'mkdir', []);
$mockCpanel->api2MissingEvent = false;
t_assert(!$api2MissingRes['ok'], 'CpanelAdapter::callApi2 fails closed when event.result is missing');

// Symlink protection test for bimi_save_docroot_svg()
$symWorkDir = dirname(__DIR__) . '/tests/.tmp_sym_' . uniqid();
$realDoc = $symWorkDir . '/public_html';
@mkdir($realDoc . '/.well-known', 0755, true);
$outsideDir = $symWorkDir . '/outside';
@mkdir($outsideDir, 0755, true);
$symlinkCreated = @symlink($outsideDir, $realDoc . '/.well-known/bimi');
if ($symlinkCreated) {
    $symBlocked = bimi_save_docroot_svg(
        'alice.com',
        $realDoc,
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
t_rm_dir($symWorkDir);

// 5. WhmAdapter + >150 Domains Pagination
$manyDomains = [];
for ($i = 1; $i <= 200; $i++) {
    $manyDomains[] = ['domain' => "dom{$i}.example", 'user' => 'u' . (($i % 5) + 1), 'domain_type' => 'main', 'docroot' => '/home/u1/public_html'];
}
$whm = new WhmAdapter(static function (string $bin, array $args) use ($manyDomains): array {
    $joined = implode(' ', $args);
    if (strpos($joined, 'get_domain_info') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['domains' => $manyDomains]])];
    }
    if (strpos($joined, 'parse_dns_zone') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode([
            'metadata' => ['result' => 1],
            'data' => ['payload' => [
                ['type' => 'record', 'record_type' => 'SOA', 'line_index' => 1, 'dname_b64' => base64_encode('dom1.example.'), 'data_b64' => [base64_encode('ns1'), base64_encode('admin'), base64_encode('2026120101')]],
                ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 8, 'dname_b64' => base64_encode('default._bimi.dom1.example.'), 'data_b64' => [base64_encode('v=BIMI1; l=https://dom1.example/old.svg; a=')]],
            ]],
        ])];
    }
    if (strpos($joined, 'mass_edit_dns_zone') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => []])];
    }
    if (strpos($bin, 'cpapi2') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['cpanelresult' => ['event' => ['result' => 1], 'data' => []]])];
    }
    if (strpos($bin, 'uapi') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['result' => ['status' => 1, 'data' => []]])];
    }
    return ['code' => 1, 'stderr' => 'unknown', 'stdout' => ''];
});

$whmDomains = $whm->listDomains();
t_assert(count($whmDomains) === 200, 'WhmAdapter lists all 200 domains across accounts');
$whmUpd = $whm->upsertBimiTxtRecord('dom1.example', 'default', 'v=BIMI1; l=https://dom1.example/new.svg; a=');
t_assert($whmUpd['ok'] && $whmUpd['action'] === 'updated', 'WhmAdapter updates BIMI record via mass_edit_dns_zone');
$whmDel = $whm->deleteBimiTxtRecord('dom1.example', 'default');
t_assert($whmDel['ok'], 'WhmAdapter deletes BIMI record cleanly');
$whmSave = $whm->saveLogoFile('dom1.example', '.well-known/bimi', 'brand.svg', '<svg/>');
t_assert($whmSave['ok'] && $whmSave['url'] === 'https://dom1.example/.well-known/bimi/brand.svg', 'WhmAdapter saves logo via target user uapi Fileman');

// Verify WhmAdapter rejects invalid cPanel username injection and uses CLI args cleanly for mass_edit_dns_zone
$whmCapturedArgs = [];
$whmGuard = new WhmAdapter(static function (string $bin, array $args) use (&$whmCapturedArgs): array {
    $whmCapturedArgs[] = [$bin, $args];
    $joined = implode(' ', $args);
    if (strpos($joined, 'get_domain_info') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['domains' => [
            ['domain' => 'baduser.example', 'user' => '--help', 'domain_type' => 'main', 'docroot' => '/home/bad/public_html'],
            ['domain' => 'good.example', 'user' => 'gooduser', 'domain_type' => 'main', 'docroot' => '/home/good/public_html'],
        ]]])];
    }
    if (strpos($joined, 'parse_dns_zone') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['payload' => [
            ['type' => 'record', 'record_type' => 'SOA', 'line_index' => 1, 'dname_b64' => base64_encode('good.example.'), 'data_b64' => [base64_encode('ns1'), base64_encode('admin'), base64_encode('2026120101')]],
        ]]])];
    }
    return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => []])];
});
$badUserSave = $whmGuard->saveLogoFile('baduser.example', '.well-known/bimi', 'logo.svg', '<svg/>');
t_assert(!$badUserSave['ok'] && stripos($badUserSave['message'], 'Invalid cPanel account') !== false, 'WhmAdapter blocks invalid/option-injection cPanel usernames');
$whmGuard->upsertBimiTxtRecord('good.example', 'default', 'v=BIMI1; l=https://good.example/logo.svg; a=');
$lastWhmArgs = $whmCapturedArgs[count($whmCapturedArgs) - 1][1] ?? [];
t_assert(in_array('mass_edit_dns_zone', $lastWhmArgs, true) && !in_array('--input=json', $lastWhmArgs, true), 'WhmAdapter calls mass_edit_dns_zone with documented CLI key=value args first');

// 6. DnsInspector DMARC (including organizational domain + sp= + multi-part ccTLDs)
$inspector = new DnsInspector(static function (string $host, int $type): array {
    if ($type === DNS_TXT) {
        if ($host === '_dmarc.none.example') return [['txt' => 'v=DMARC1; p=none; pct=100']];
        if ($host === '_dmarc.pct.example') return [['txt' => 'v=DMARC1; p=quarantine; pct=50']];
        if ($host === '_dmarc.multi.example') return [['txt' => 'v=DMARC1; p=reject'], ['txt' => 'v=DMARC1; p=quarantine']];
        if ($host === '_dmarc.parent.example') return [['txt' => 'v=DMARC1; p=reject; sp=none']];
        if ($host === '_dmarc.weakorg.example') return [['txt' => 'v=DMARC1; p=none; pct=100']];
        if ($host === '_dmarc.sub.weakorg.example') return [['txt' => 'v=DMARC1; p=reject; pct=100']];
        if ($host === '_dmarc.firma.com.tr') return [['txt' => 'v=DMARC1; p=quarantine; pct=100']];
        if ($host === '_dmarc.ready.example') return [['entries' => ['v=DMARC1; ', 'p=quarantine; pct=100']]];
        if ($host === '_dmarc.mail.ready.example') return [['txt' => 'v=DMARC1; p=reject; pct=100']];
        if ($host === 'ready.example') return [['txt' => 'v=spf1 include:_spf.ready.example -all']];
        if ($host === 'default._domainkey.ready.example') return [['txt' => 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhki']];
        if ($host === 'default._bimi.ready.example') return [['txt' => 'v=BIMI1; l=https://ready.example/logo.svg; a=']];
    }
    if ($type === DNS_NS && $host === 'ready.example') {
        return [['target' => 'alla.ns.cloudflare.com'], ['target' => 'bob.ns.cloudflare.com']];
    }
    return [];
});

t_assert(!$inspector->inspectDmarc('missing.example', null, 'tr')['ok'], 'DMARC missing diagnosed');
t_assert(!$inspector->inspectDmarc('none.example', null, 'tr')['ok'], 'DMARC p=none reason reported');
t_assert(!$inspector->inspectDmarc('pct.example', null, 'tr')['ok'], 'DMARC pct<100 reason reported');
t_assert(!$inspector->inspectDmarc('multi.example', null, 'tr')['ok'], 'Multiple DMARC records flagged');
t_assert(!$inspector->inspectDmarc('sub.parent.example', null, 'tr')['ok'], 'Subdomain inherited sp=none flagged');
$weakOrg = $inspector->inspectDmarc('sub.weakorg.example', null, 'tr');
t_assert(!$weakOrg['ok'] && stripos(implode(' ', $weakOrg['reasons']), 'weakorg.example') !== false, 'Subdomain with own reject still flags weak organizational domain p=none');
t_assert($inspector->inspectDmarc('mail.ready.example', null, 'tr')['ok'], 'Subdomain passes when both subdomain and org domain enforce DMARC');
t_assert($inspector->inspectDmarc('firma.com.tr', null, 'tr')['ok'], 'Multi-part ccTLD apex domain (firma.com.tr) resolved correctly');
$fullReady = $inspector->inspectDomain('ready.example', 'default', null, 'tr');
t_assert($fullReady['dmarc']['ok'] && $fullReady['spf']['ok'] && $fullReady['dkim']['ok'], 'Ready domain passes DMARC/SPF/DKIM checks');
t_assert($fullReady['ns']['is_external'] && $fullReady['ns']['detected_provider'] === 'cloudflare', 'External Cloudflare NS detected');

// 7. SvgTinyPsValidator
$validSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><rect width="100" height="100" fill="#1769aa"/></svg>';
$validSvgRes = SvgTinyPsValidator::validate($validSvg, 'tr');
t_assert($validSvgRes['ok'] && strlen((string)$validSvgRes['info']['sha256']) === 64, 'Valid Tiny-PS SVG passes with SHA-256 hash');

$badSvg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 50"><script>alert(1)</script><rect width="100" height="50" onclick="x()"/></svg>';
$badRes = SvgTinyPsValidator::validate($badSvg, 'tr');
t_assert(!$badRes['ok'] && count($badRes['errors']) >= 5, 'Invalid/unsafe SVG rejected with detailed reasons');

$figmaSvg = '<!-- Generated --><svg xmlns="http://www.w3.org/2000/svg" x="0" y="0" width="256px" height="256px"><rect width="256" height="256" style="fill:#1769aa;stroke:none"/></svg>';
$fixed = SvgTinyPsValidator::normalizeToTinyPs($figmaSvg, 'acme.com', 'tr');
t_assert($fixed['ok'], 'Benign Figma/Illustrator SVG normalized to compliant Tiny-PS');

$maliciousNormalize = SvgTinyPsValidator::normalizeToTinyPs('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><script>evil()</script><rect width="100" height="100"/></svg>', 'acme.com', 'tr');
t_assert(!$maliciousNormalize['ok'], 'Normalization never allows SVG with <script>');

// 8. VmcValidator strict enforcement
t_assert(!VmcValidator::validatePemContent('not a cert', 'example.com', 'tr')['ok'], 'VmcValidator rejects non-PEM content');

$testWorkDir = dirname(__DIR__) . '/tests/.tmp_' . uniqid();
@mkdir($testWorkDir, 0700, true);

if (function_exists('openssl_pkey_new') && function_exists('openssl_csr_sign')) {
    $cfgPath = $testWorkDir . '/openssl.cnf';
    $cnf = <<<CNF
[req]
distinguished_name = dn
[dn]
[ca_ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[vmc_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = 1.3.6.1.5.5.7.3.31
subjectAltName = DNS:example.com
1.3.6.1.5.5.7.1.12 = ASN1:SEQUENCE:logotype_seq
[logotype_seq]
dummy = UTF8:bimi-svg
[tls_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
CNF;
    file_put_contents($cfgPath, $cnf);

    $caKey = @openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $cfgPath]);
    if ($caKey !== false) {
        $caCsr = openssl_csr_new(['commonName' => 'Test MVA Root CA', 'organizationName' => 'Test MVA'], $caKey, ['config' => $cfgPath]);
        $caCert = openssl_csr_sign($caCsr, null, $caKey, 365, ['config' => $cfgPath, 'x509_extensions' => 'ca_ext'], 1);
        openssl_x509_export($caCert, $caPem);
        $caFile = $testWorkDir . '/ca.pem';
        file_put_contents($caFile, $caPem);

        // Self-signed leaf must be rejected
        $selfKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $cfgPath]);
        $selfCsr = openssl_csr_new(['commonName' => 'example.com'], $selfKey, ['config' => $cfgPath]);
        $selfCert = openssl_csr_sign($selfCsr, null, $selfKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_ext'], 2);
        openssl_x509_export($selfCert, $selfPem);
        $selfRes = VmcValidator::validatePemContent($selfPem, 'example.com', 'en', [$caFile]);
        t_assert(!$selfRes['ok'], 'VmcValidator strictly rejects self-signed certificate');

        // CA-signed regular TLS cert (missing BIMI EKU & Logotype) must be rejected
        $tlsCsr = openssl_csr_new(['commonName' => 'example.com'], $selfKey, ['config' => $cfgPath]);
        $tlsCert = openssl_csr_sign($tlsCsr, $caCert, $caKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'tls_ext'], 3);
        openssl_x509_export($tlsCert, $tlsPem);
        $tlsRes = VmcValidator::validatePemContent($tlsPem, 'example.com', 'en', [$caFile]);
        t_assert(!$tlsRes['ok'] && !$tlsRes['cert']['has_bimi_eku'] && !$tlsRes['cert']['has_logotype'], 'VmcValidator rejects non-BIMI TLS certificate missing EKU & Logotype');

        // CA-signed VMC cert with BIMI EKU + Logotype + SAN must pass against CA root
        $vmcCsr = openssl_csr_new(['commonName' => 'example.com', 'organizationName' => 'Example Corp'], $selfKey, ['config' => $cfgPath]);
        $vmcCert = openssl_csr_sign($vmcCsr, $caCert, $caKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_ext'], 4);
        openssl_x509_export($vmcCert, $vmcPem);
        $vmcOk = VmcValidator::validatePemContent($vmcPem . "\n" . $caPem, 'example.com', 'en', [$caFile]);
        t_assert($vmcOk['ok'] && $vmcOk['cert']['chain_verified'] && $vmcOk['cert']['has_bimi_eku'] && $vmcOk['cert']['has_logotype'], 'VmcValidator passes valid CA-signed VMC with EKU, Logotype, and verified chain');

        // Valid VMC against wrong domain SAN must fail
        $vmcWrongDom = VmcValidator::validatePemContent($vmcPem, 'other.org', 'en', [$caFile]);
        t_assert(!$vmcWrongDom['ok'], 'VmcValidator rejects SAN mismatch');
    } else {
        t_skip('Local OpenSSL key generation unavailable');
    }
} else {
    t_skip('Local PHP CLI openssl extension not enabled');
}

// 9. ExternalDnsManager Cloudflare + Secret Redaction
$extMgr = new ExternalDnsManager(static function (string $method, string $url): array {
    if (strpos($url, 'api.cloudflare.com') !== false) {
        if ($method === 'GET' && strpos($url, 'zones?name=') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => [['id' => 'z1', 'name' => 'example.com']]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '/dns_records') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => []]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => ['id' => 'r1']]), 'error' => ''];
    }
    return ['ok' => false, 'status' => 500, 'body' => '', 'error' => 'Err tok_123'];
});
$cfRes = $extMgr->upsertBimiRecord(['provider' => 'cloudflare', 'api_token' => 'tok_123'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert($cfRes['ok'], 'ExternalDnsManager creates BIMI record on Cloudflare');
$hookMask = $extMgr->upsertBimiRecord(['provider' => 'hetzner', 'api_token' => 'tok_123'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert(!$hookMask['ok'] && strpos($hookMask['message'], 'tok_123') === false, 'ExternalDnsManager never leaks API token in error messages');

// 10. SettingsStore (atomic, fail-closed encryption, webhook HTTPS validation, audit log) + Fail-Closed CSRF
$tmpStoreDir = $testWorkDir . '/store';
$store = new SettingsStore($tmpStoreDir);
$hasTokenCipher = function_exists('sodium_crypto_secretbox')
    || (function_exists('openssl_encrypt') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true));
if ($hasTokenCipher) {
    $s1 = $store->saveExternalDnsConfig(['provider' => 'cloudflare', 'api_token' => 'cf_super_secret_token']);
    $s2 = $store->saveExternalDnsConfig(['provider' => 'cloudflare', 'api_token' => '']);
    $loaded = $store->getExternalDnsConfig('example.com');
    $rawCfg = (string)@file_get_contents($tmpStoreDir . '/config.json');
    t_assert($s1 && $s2 && $loaded['api_token'] === 'cf_super_secret_token', 'SettingsStore preserves existing API token when blank');
    t_assert(strpos($rawCfg, 'cf_super_secret_token') === false && strpos($rawCfg, 'enc:') !== false, 'SettingsStore encrypts API token and never stores plaintext on disk');
} else {
    $failSave = $store->saveExternalDnsConfig(['provider' => 'cloudflare', 'api_token' => 'cf_super_secret_token']);
    t_assert(!$failSave, 'SettingsStore fails closed when no encryption cipher is available');
    t_skip('Live token encryption roundtrip requires libsodium or OpenSSL AES-256-GCM');
}
t_assert(!$store->saveExternalDnsConfig(['provider' => 'webhook', 'webhook_url' => 'http://plain.example/hook']), 'SettingsStore rejects non-HTTPS webhook_url');
t_assert($store->saveExternalDnsConfig(['provider' => 'webhook', 'webhook_url' => 'https://hooks.example.com/bimi']), 'SettingsStore accepts valid HTTPS webhook_url');
t_assert(SettingsStore::maskSecret('cf_super_secret_token') === 'cf_************ken', 'SettingsStore masks secrets cleanly');
$store->appendAudit('alice', 'example.com', 'upsert_local_bimi', true, 'default updated');
$audits = $store->readRecentAudit(5);
t_assert(count($audits) === 1 && $audits[0]['operator'] === 'alice', 'SettingsStore records and reads audit log');

$tok = bimi_csrf_token($store, 'cpanel:alice');
t_assert(bimi_verify_csrf($store, 'cpanel:alice', $tok), 'Valid CSRF token verifies');
t_assert(!bimi_verify_csrf($store, 'cpanel:bob', $tok), 'CSRF token bound to operator rejects cross-user use');

// Fail-closed CSRF test when secret storage is blocked (existing regular file at baseDir path)
$blockedPath = $testWorkDir . '/not_a_dir';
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
    SettingsStore::forCpanelUser($testWorkDir . '/missing_home_dir');
} catch (RuntimeException $e) {
    $badHomeRejected = true;
}
t_assert($badHomeRejected, 'SettingsStore::forCpanelUser rejects missing home dir instead of using /tmp');

// 11. UiRenderer end-to-end (cPanel + WHM pagination >150 domains + GET immutability + WHM global DNS save scope)
$uiStore = new SettingsStore($testWorkDir . '/ui_store');
$_SERVER['REQUEST_METHOD'] = 'GET';
$_GET = ['domain' => 'alice.com', 'lang' => 'tr'];
$_POST = [];
ob_start();
UiRenderer::handleRequest($cp, $uiStore);
$cpHtml = (string)ob_get_clean();
t_assert(strpos($cpHtml, 'alice.com') !== false && strpos($cpHtml, 'BIMI Manager') !== false, 'UiRenderer renders cPanel Jupiter view cleanly');

$_GET = ['domain' => 'alice.com', 'lang' => 'en'];
ob_start();
UiRenderer::handleRequest($cp, $uiStore);
$enHtml = (string)ob_get_clean();
t_assert(
    !is_file($testWorkDir . '/ui_store/config.json')
    && strpos($enHtml, 'Zone ID (optional / Cloudflare)') !== false
    && strpos($enHtml, 'Domain Selection') !== false
    && strpos($enHtml, 'Sayfa ') === false,
    'UiRenderer does not mutate config.json on GET lang switch and localizes EN labels cleanly'
);

$_GET = ['tab' => 'overview', 'page' => '4', 'per_page' => '50', 'lang' => 'en'];
ob_start();
UiRenderer::handleRequest($whm, $uiStore);
$whmPage4 = (string)ob_get_clean();
t_assert(strpos($whmPage4, 'Showing 151–200 of 200 domains') !== false && strpos($whmPage4, 'dom99.example') !== false && strpos($whmPage4, '/ page') !== false && strpos($whmPage4, 'Page 4 / 4') !== false, 'UiRenderer WHM overview paginates beyond 150 domains in EN');

$_GET = ['tab' => 'overview', 'q' => 'dom199', 'lang' => 'en'];
ob_start();
UiRenderer::handleRequest($whm, $uiStore);
$whmSearch = (string)ob_get_clean();
t_assert(strpos($whmSearch, 'dom199.example') !== false && strpos($whmSearch, 'of 1 domains') !== false, 'UiRenderer WHM overview filters across all domains');

$whmGlobStore = new SettingsStore($testWorkDir . '/whm_glob_store');
$acctHome2 = $testWorkDir . '/home_u2';
@mkdir($acctHome2, 0700, true);
$whmScopeMock = new WhmAdapter(static function (string $bin, array $args) use ($acctHome2): array {
    $joined = implode(' ', $args);
    if (strpos($joined, 'get_domain_info') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['domains' => [['domain' => 'u2.example', 'user' => 'u2', 'domain_type' => 'main', 'docroot' => $acctHome2 . '/public_html']]]])];
    }
    if (strpos($joined, 'accountsummary') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['acct' => [['homedir' => $acctHome2]]]])];
    }
    return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['payload' => []]])];
});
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
UiRenderer::handleRequest($whmScopeMock, $whmGlobStore);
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
UiRenderer::handleRequest($whmScopeMock, $whmGlobStore);
ob_end_clean();
$userAcctLoaded2 = (new SettingsStore($acctHome2 . '/.bimi_manager'))->getExternalDnsConfig('u2.example');
$globLoaded2 = $whmGlobStore->getExternalDnsConfig('');
t_assert(
    $userAcctLoaded2['provider'] === 'cloudflare' && $userAcctLoaded2['zone_id'] === 'z_user_only' && $globLoaded2['zone_id'] === 'z_global',
    'UiRenderer WHM scoped external DNS save targets user store only when scope_domain_only is checked'
);
$_SERVER['REQUEST_METHOD'] = 'GET';
$_GET = ['domain' => 'u2.example', 'lang' => 'en'];
$_POST = [];
ob_start();
UiRenderer::handleRequest($whmScopeMock, $whmGlobStore);
$whmEnManage = (string)ob_get_clean();
t_assert(
    strpos($whmEnManage, 'Example BIMI-ready DMARC record') !== false,
    'UiRenderer renders localized EN DMARC example hint when DMARC is invalid'
);
$_GET = [];

// 12. v1.2.0 Hardening Regression Tests
t_assert(
    bimi_sanitize_rel_dir('..') === null
    && bimi_sanitize_rel_dir('../.well-known/bimi') === null
    && bimi_sanitize_rel_dir('a/b/..') === null
    && bimi_sanitize_rel_dir('bad dir/!@#') === null
    && bimi_sanitize_rel_dir('.well-known/bimi') === '.well-known/bimi'
    && bimi_sanitize_rel_dir('') === '',
    'bimi_sanitize_rel_dir rejects traversal/unsafe chars and preserves valid relative dirs'
);

$acctHomeDir = $testWorkDir . '/home_u1';
@mkdir($acctHomeDir, 0700, true);
$acctSummaryCalls = 0;
$whmOwner = new WhmAdapter(static function (string $bin, array $args) use (&$acctSummaryCalls, $acctHomeDir): array {
    $joined = implode(' ', $args);
    if (strpos($joined, 'accountsummary') !== false) {
        $acctSummaryCalls++;
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['acct' => [['homedir' => $acctHomeDir]]]])];
    }
    return ['code' => 1, 'stderr' => '', 'stdout' => ''];
});
$sU1a = $whmOwner->getAccountSettingsStore('u1');
$sU1b = $whmOwner->getAccountSettingsStore('u1');
$ownerProp = new ReflectionProperty(SettingsStore::class, 'ownerUser');
$ownerProp->setAccessible(true);
t_assert(
    $sU1a instanceof SettingsStore && $sU1b instanceof SettingsStore && $acctSummaryCalls === 1 && $ownerProp->getValue($sU1a) === 'u1',
    'WhmAdapter::getAccountSettingsStore caches account homedir and passes ownerUser'
);

$whmReal = new WhmAdapter(null);
$execMethod = new ReflectionMethod(WhmAdapter::class, 'execBin');
$execMethod->setAccessible(true);
$phpCode = 'fwrite(STDOUT, str_repeat("O", 98304)); fwrite(STDERR, str_repeat("E", 98304));';
$execRes = $execMethod->invoke($whmReal, PHP_BINARY, ['-r', $phpCode], str_repeat('I', 4096));
t_assert(
    $execRes['code'] === 0 && strlen($execRes['stdout']) === 98304 && strlen($execRes['stderr']) === 98304,
    'WhmAdapter::execBin drains large concurrent STDOUT and STDERR without pipe deadlock'
);

$matchMethod = new ReflectionMethod(VmcValidator::class, 'domainMatchesSan');
$matchMethod->setAccessible(true);
t_assert(
    $matchMethod->invoke(null, 'mail.example.com', ['*.example.com']) === true
    && $matchMethod->invoke(null, 'a.b.example.com', ['*.example.com']) === false
    && $matchMethod->invoke(null, 'example.com', ['*.example.com']) === false,
    'VmcValidator enforces single-label wildcard SAN matching'
);

t_assert(
    DnsInspector::resolveOrganizationalDomain('mail.example.com', ['zone' => 'mail.example.com']) === 'example.com'
    && DnsInspector::resolveOrganizationalDomain('mail.corp.example.co.uk', ['zone' => 'mail.corp.example.co.uk']) === 'example.co.uk',
    'DnsInspector::resolveOrganizationalDomain does not let subdomain local zones hide parent org domain DMARC'
);

$extCalls = [];
$extAdv = new ExternalDnsManager(static function (string $method, string $url) use (&$extCalls): array {
    $extCalls[] = $method . ' ' . $url;
    if (strpos($url, 'api.cloudflare.com') !== false) {
        if ($method === 'GET' && strpos($url, 'zones?name=') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => [['id' => 'z1', 'name' => 'example.com']]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '/dns_records') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => [['id' => 'cf1'], ['id' => 'cf2']]]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => ['id' => 'cf1']]), 'error' => ''];
    }
    if (strpos($url, 'dns.hetzner.com') !== false) {
        if ($method === 'GET' && strpos($url, '/zones?name=') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['zones' => [['id' => 'hz1', 'name' => 'example.com']]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '&page=1&') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['records' => [['id' => 'o1', 'type' => 'A', 'name' => '@']], 'meta' => ['pagination' => ['page' => 1, 'next_page' => 2, 'last_page' => 2]]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '&page=2&') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['records' => [['id' => 'hr1', 'type' => 'TXT', 'name' => 'default._bimi'], ['id' => 'hr2', 'type' => 'TXT', 'name' => 'default._bimi']], 'meta' => ['pagination' => ['page' => 2, 'next_page' => null, 'last_page' => 2]]]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
    }
    if (strpos($url, 'api.digitalocean.com') !== false) {
        if ($method === 'GET' && preg_match('#/v2/domains/example\.com$#', $url)) {
            return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, 'page=2') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['domain_records' => [['id' => 902, 'type' => 'TXT', 'name' => 'default._bimi']]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '/records') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['domain_records' => [], 'links' => ['pages' => ['next' => 'https://api.digitalocean.com/v2/domains/example.com/records?page=2&type=TXT&name=default._bimi.example.com&per_page=200']]]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
    }
    return ['ok' => false, 'status' => 404, 'body' => '', 'error' => 'unhandled'];
});
$cfDedup = $extAdv->upsertBimiRecord(['provider' => 'cloudflare', 'api_token' => 't1'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert(
    $cfDedup['ok'] && in_array('PUT https://api.cloudflare.com/client/v4/zones/z1/dns_records/cf1', $extCalls, true)
    && in_array('DELETE https://api.cloudflare.com/client/v4/zones/z1/dns_records/cf2', $extCalls, true),
    'ExternalDnsManager Cloudflare updates first record and removes duplicates'
);
$hzPaged = $extAdv->upsertBimiRecord(['provider' => 'hetzner', 'api_token' => 't2'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert(
    $hzPaged['ok'] && in_array('PUT https://dns.hetzner.com/api/v1/records/hr1', $extCalls, true)
    && in_array('DELETE https://dns.hetzner.com/api/v1/records/hr2', $extCalls, true),
    'ExternalDnsManager Hetzner paginates across pages and deduplicates matching TXT records'
);
$doDel = $extAdv->deleteBimiRecord(['provider' => 'digitalocean', 'api_token' => 't3'], 'example.com', 'default');
$doQueriedFqdn = false;
foreach ($extCalls as $c) {
    if (strpos($c, 'api.digitalocean.com/v2/domains/example.com/records?type=TXT&name=default._bimi.example.com&per_page=200') !== false) {
        $doQueriedFqdn = true;
    }
}
t_assert(
    $doDel['ok'] && $doQueriedFqdn && in_array('DELETE https://api.digitalocean.com/v2/domains/example.com/records/902', $extCalls, true),
    'ExternalDnsManager DigitalOcean filters by FQDN name, paginates links.pages.next, and deletes records'
);

$longTrTitle = 'Şirketimizin Özel Çok Uzun Türkçe Marka Logosu Başlığı Deneme Metni 1234567890';
$gradSvg = '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128"><defs><linearGradient id="g1"><stop offset="0%" stop-color="#0f4c81"/></linearGradient></defs><rect width="128" height="128" style="fill:url(#g1);stroke:#ffffff"/></svg>';
$gradNorm = SvgTinyPsValidator::normalizeToTinyPs($gradSvg, $longTrTitle, 'tr');
t_assert(
    $gradNorm['ok'] && preg_match('//u', $gradNorm['svg']) === 1 && strpos($gradNorm['svg'], 'fill="url(#g1)"') !== false,
    'SvgTinyPsValidator preserves internal url(#id) gradients and safely truncates UTF-8 <title>'
);
$badStyleUrl = SvgTinyPsValidator::normalizeToTinyPs('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><rect width="100" height="100" style="fill:url(https://evil.com/x)"/></svg>', 'evil', 'en');
t_assert(!$badStyleUrl['ok'], 'SvgTinyPsValidator still blocks external url(...) in inline styles');

t_rm_dir($testWorkDir);

echo "\nSummary: {$passed} passed, {$failed} failed, {$skipped} skipped.\n";
exit($failed > 0 ? 1 : 0);
