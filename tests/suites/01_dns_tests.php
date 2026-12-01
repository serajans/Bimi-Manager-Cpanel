<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/TestHarness.php';

echo "=== [Group A] DNS, BIMI Parser & Provider Protection Tests ===\n";

// 1. Strict BIMI TXT Parser (draft-blank-ietf-bimi)
$bimiValid1 = DnsZoneHelper::validateBimiTxt('v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert($bimiValid1['ok'] && $bimiValid1['record']['l'] === 'https://example.com/logo.svg' && $bimiValid1['record']['a'] === '', 'BIMI TXT accepts valid record with empty a=');

$bimiValid2 = DnsZoneHelper::validateBimiTxt('v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem');
t_assert($bimiValid2['ok'] && $bimiValid2['record']['a'] === 'https://example.com/vmc.pem', 'BIMI TXT accepts valid record with l= and a=');

$bimiDeclined = DnsZoneHelper::validateBimiTxt('v=BIMI1; l=; a=');
t_assert($bimiDeclined['ok'] && $bimiDeclined['record']['declined'] === true, 'BIMI TXT accepts declined opt-out assertion (l=; a=)');

$bimiUnknownTag = DnsZoneHelper::validateBimiTxt('v=BIMI1; l=https://example.com/logo.svg; a=; lps=brand');
t_assert($bimiUnknownTag['ok'] && in_array('lps', $bimiUnknownTag['record']['unknown_tags'], true), 'BIMI TXT safely ignores unknown extension tags per spec');

t_assert(DnsZoneHelper::parseBimiTxt('v=BIMI1; l=javascript:alert(1); a=') === null, 'BIMI TXT rejects javascript: URI in l=');
t_assert(DnsZoneHelper::parseBimiTxt('v=BIMI1; l=https://example.com/logo.svg; l=https://other.com/logo.svg; a=') === null, 'BIMI TXT rejects duplicate l= tag');
t_assert(DnsZoneHelper::parseBimiTxt('l=https://example.com/logo.svg; v=BIMI1; a=') === null, 'BIMI TXT rejects record when v=BIMI1 is not first tag');
t_assert(DnsZoneHelper::parseBimiTxt('v=BIMI1; l=; a=https://example.com/vmc.pem') === null, 'BIMI TXT rejects non-empty a= when l= is empty');
t_assert(DnsZoneHelper::parseBimiTxt('v=BIMI1; garbage_no_equals; l=https://example.com/logo.svg') === null, 'BIMI TXT rejects malformed segment without equals sign');
t_assert(DnsZoneHelper::parseBimiTxt('google-site-verification=123456789') === null, 'Non-BIMI verification TXT is not recognized as BIMI');

// 2. Write-Guard Invariant (SPF / DKIM / DMARC strict read-only protection)
foreach (['_dmarc', '_dmarc.example.com', 'default._domainkey', 'example.com.', '@'] as $unsafeHost) {
    $blocked = false;
    try {
        DnsZoneHelper::assertBimiWriteAllowed($unsafeHost, 'TXT');
    } catch (RuntimeException $e) {
        $blocked = true;
    }
    t_assert($blocked, 'Safety guard blocks non-BIMI host: ' . $unsafeHost);
}
$nonTxtBlocked = false;
try {
    DnsZoneHelper::assertBimiWriteAllowed('default._bimi', 'A');
} catch (RuntimeException $e) {
    $nonTxtBlocked = true;
}
t_assert($nonTxtBlocked, 'Safety guard blocks non-TXT record type');

// 3. CpanelAdapter (non-BIMI TXT preservation, controlled ZoneEdit fallback, API error handling)
$mockCpanel = new class {
    public bool $hasExistingBimi = false;
    public bool $hasNonBimiTxtAtBimiHost = true;
    public bool $hasDuplicateBimi = false;
    public bool $massEditUnsupported = false;
    public bool $massEditSerialError = false;
    public int $domainsDataCalls = 0;
    public bool $api2MissingEvent = false;
    public array $capturedUapiCalls = [];
    public array $capturedApi2Calls = [];

    public function uapi(string $module, string $func, array $args = []): array
    {
        $this->capturedUapiCalls[] = [$module, $func, $args];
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
            if ($this->hasNonBimiTxtAtBimiHost) {
                $rows[] = ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 8, 'dname_b64' => base64_encode('default._bimi.mail.alice.com.'), 'data_b64' => [base64_encode('google-site-verification=123456789')]];
                $rows[] = ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 7, 'dname_b64' => base64_encode('default._bimi.alice.com.'), 'data_b64' => [base64_encode('google-site-verification=apexkeep')]];
            }
            if ($this->hasExistingBimi) {
                $rows[] = ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 9, 'dname_b64' => base64_encode('default._bimi.mail.alice.com.'), 'data_b64' => [base64_encode('v=BIMI1; l=https://mail.alice.com/old.svg; a=')]];
            }
            if ($this->hasDuplicateBimi) {
                $rows[] = ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 10, 'dname_b64' => base64_encode('default._bimi.mail.alice.com.'), 'data_b64' => [base64_encode('v=BIMI1; l=https://mail.alice.com/dup.svg; a=')]];
            }
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => $rows]]];
        }
        if ($module === 'DNS' && $func === 'mass_edit_zone') {
            if ($this->massEditUnsupported) {
                return ['cpanelresult' => ['result' => ['status' => 0, 'errors' => ['Unknown module DNS or function mass_edit_zone']]]];
            }
            if ($this->massEditSerialError) {
                return ['cpanelresult' => ['result' => ['status' => 0, 'errors' => ['The zone serial number does not match']]]];
            }
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => ['new_serial' => '2026120106']]]];
        }
        if ($module === 'Fileman' && $func === 'save_file_content') {
            return ['cpanelresult' => ['result' => ['status' => 1, 'data' => []]]];
        }
        return ['cpanelresult' => ['result' => ['status' => 0, 'errors' => ['Unexpected call']]]];
    }

    public function api2(string $module, string $func, array $args = []): array
    {
        $this->capturedApi2Calls[] = [$module, $func, $args];
        if ($this->api2MissingEvent) {
            return ['cpanelresult' => ['data' => []]];
        }
        if ($module === 'ZoneEdit' && $func === 'fetchzone') {
            if (($args['domain'] ?? '') !== 'alice.com') {
                return ['cpanelresult' => ['event' => ['result' => 1], 'data' => []]];
            }
            return ['cpanelresult' => ['event' => ['result' => 1], 'data' => [[
                'record' => [
                    ['line' => 10, 'type' => 'TXT', 'name' => 'default._bimi.mail', 'txtdata' => 'google-site-verification=123456789'],
                    ['line' => 12, 'type' => 'TXT', 'name' => 'default._bimi.mail', 'txtdata' => 'v=BIMI1; l=https://mail.alice.com/old.svg; a='],
                ],
            ]]]];
        }
        return ['cpanelresult' => ['event' => ['result' => 1], 'data' => [['result' => ['status' => 1]]]]];
    }
};

$cp = new CpanelAdapter($mockCpanel);
$cpDomains = $cp->listDomains();
$cpDomains2 = $cp->listDomains();
t_assert(count($cpDomains) === 2 && $cpDomains[0]['domain'] === 'alice.com' && $mockCpanel->domainsDataCalls === 1, 'CpanelAdapter unwraps cpanelresult, lists domains, and caches listDomains()');
t_assert($cp->getHomeDir() === sys_get_temp_dir(), 'CpanelAdapter caches account home directory from loadUserInfo()');

$denied = $cp->upsertBimiTxtRecord('bob.org', 'default', 'v=BIMI1; l=https://bob.org/a.svg; a=');
t_assert(!$denied['ok'], 'CpanelAdapter rejects domain outside user account');

// Create when only non-BIMI verification TXT exists at default._bimi
$createSub = $cp->upsertBimiTxtRecord('mail.alice.com', 'default', 'v=BIMI1; l=https://mail.alice.com/logo.svg; a=');
$lastMassEdit = end($mockCpanel->capturedUapiCalls);
t_assert(
    $createSub['ok'] && $createSub['action'] === 'created' && isset($lastMassEdit[2]['add']) && !isset($lastMassEdit[2]['edit']),
    'CpanelAdapter creates new BIMI record instead of overwriting non-BIMI TXT at same _bimi host'
);

// Update & deduplicate ONLY real BIMI records (never line 8 google-site-verification)
$mockCpanel->hasExistingBimi = true;
$mockCpanel->hasDuplicateBimi = true;
$updateSub = $cp->upsertBimiTxtRecord('mail.alice.com', 'default', 'v=BIMI1; l=https://mail.alice.com/logo2.svg; a=');
$lastMassEdit2 = end($mockCpanel->capturedUapiCalls);
$editDecoded = json_decode((string)($lastMassEdit2[2]['edit'] ?? '{}'), true);
t_assert(
    $updateSub['ok'] && $updateSub['action'] === 'updated'
    && ($editDecoded['line_index'] ?? -1) === 9
    && ($lastMassEdit2[2]['remove'] ?? []) === [10],
    'CpanelAdapter updates line 9 BIMI, deduplicates line 10 BIMI, and leaves line 8 verification TXT untouched'
);

// Delete removes ONLY lines 9 & 10, never line 8
$delSub = $cp->deleteBimiTxtRecord('mail.alice.com', 'default');
$lastMassDel = end($mockCpanel->capturedUapiCalls);
t_assert(
    $delSub['ok'] && ($lastMassDel[2]['remove'] ?? []) === [9, 10],
    'CpanelAdapter delete removes only verified BIMI TXT lines and preserves non-BIMI TXT'
);

// Real zone serial error must NOT invoke legacy ZoneEdit write fallback
$mockCpanel->capturedApi2Calls = [];
$mockCpanel->massEditSerialError = true;
$serialFail = $cp->upsertBimiTxtRecord('mail.alice.com', 'default', 'v=BIMI1; l=https://mail.alice.com/logo3.svg; a=');
$hadZoneEditWrite = false;
foreach ($mockCpanel->capturedApi2Calls as $c) {
    if ($c[0] === 'ZoneEdit' && in_array($c[1], ['edit_zone_record', 'add_zone_record', 'remove_zone_record'], true)) {
        $hadZoneEditWrite = true;
    }
}
t_assert(!$serialFail['ok'] && !$hadZoneEditWrite, 'CpanelAdapter aborts cleanly on serial conflict without risky ZoneEdit fallback');
$mockCpanel->massEditSerialError = false;

// Legacy unsupported DNS::mass_edit_zone triggers controlled ZoneEdit update on line 12 only
$mockCpanel->massEditUnsupported = true;
$mockCpanel->capturedApi2Calls = [];
$legacyUpd = $cp->upsertBimiTxtRecord('mail.alice.com', 'default', 'v=BIMI1; l=https://mail.alice.com/legacy.svg; a=');
$editedApi2 = false;
foreach ($mockCpanel->capturedApi2Calls as $c) {
    if ($c[0] === 'ZoneEdit' && $c[1] === 'edit_zone_record' && ($c[2]['line'] ?? -1) === 12) {
        $editedApi2 = true;
    }
}
t_assert($legacyUpd['ok'] && $legacyUpd['action'] === 'updated' && $editedApi2, 'CpanelAdapter controlled ZoneEdit fallback edits only verified BIMI line 12');
$mockCpanel->massEditUnsupported = false;

// Delete refusal when ONLY non-BIMI TXT exists at _bimi host
$mockCpanel->hasExistingBimi = false;
$mockCpanel->hasDuplicateBimi = false;
$noDel = $cp->deleteBimiTxtRecord('alice.com', 'default');
t_assert(!$noDel['ok'], 'CpanelAdapter refuses to delete when _bimi host holds only non-BIMI TXT records');

// Traversal sanitization checks
$badDirSave = $cp->saveLogoFile('alice.com', '../.well-known/bimi', 'evil.svg', '<svg/>');
t_assert(!$badDirSave['ok'], 'CpanelAdapter rejects directory traversal in svg_dir');
$saveSvg = $cp->saveLogoFile('alice.com', '.well-known/bimi', '../evil.svg', '<svg/>');
t_assert($saveSvg['ok'] && $saveSvg['url'] === 'https://alice.com/.well-known/bimi/evil.svg', 'CpanelAdapter saves valid dir and sanitizes filename traversal');

// API2 missing event.result fails closed
$mockCpanel->api2MissingEvent = true;
$refCallApi2 = new ReflectionMethod(CpanelAdapter::class, 'callApi2');
$refCallApi2->setAccessible(true);
$api2MissingRes = $refCallApi2->invoke($cp, 'Fileman', 'mkdir', []);
$mockCpanel->api2MissingEvent = false;
t_assert(!$api2MissingRes['ok'], 'CpanelAdapter::callApi2 fails closed when event.result is missing');

// 4. WhmAdapter (200 domains, BIMI-only protection, CLI args, execBin deadlock guard, homedir caching)
$manyDomains = [];
for ($i = 1; $i <= 200; $i++) {
    $manyDomains[] = ['domain' => "dom{$i}.example", 'user' => 'u' . (($i % 5) + 1), 'domain_type' => 'main', 'docroot' => '/home/u1/public_html'];
}
$whmCalls = [];
$whm = new WhmAdapter(static function (string $bin, array $args) use ($manyDomains, &$whmCalls): array {
    $whmCalls[] = [$bin, $args];
    $joined = implode(' ', $args);
    if (strpos($joined, 'get_domain_info') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['domains' => $manyDomains]])];
    }
    if (strpos($joined, 'parse_dns_zone') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode([
            'metadata' => ['result' => 1],
            'data' => ['payload' => [
                ['type' => 'record', 'record_type' => 'SOA', 'line_index' => 1, 'dname_b64' => base64_encode('dom1.example.'), 'data_b64' => [base64_encode('ns1'), base64_encode('admin'), base64_encode('2026120101')]],
                ['type' => 'record', 'record_type' => 'TXT', 'line_index' => 7, 'dname_b64' => base64_encode('default._bimi.dom1.example.'), 'data_b64' => [base64_encode('google-site-verification=keep_me_whm')]],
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
$whmEditArg = implode(' ', end($whmCalls)[1] ?? []);
t_assert($whmUpd['ok'] && $whmUpd['action'] === 'updated' && strpos($whmEditArg, '"line_index":8') !== false && strpos($whmEditArg, 'remove=7') === false, 'WhmAdapter updates only line 8 BIMI and protects line 7 non-BIMI TXT');
$whmDel = $whm->deleteBimiTxtRecord('dom1.example', 'default');
$whmDelArgs = end($whmCalls)[1] ?? [];
t_assert($whmDel['ok'] && in_array('remove=8', $whmDelArgs, true) && !in_array('remove=7', $whmDelArgs, true), 'WhmAdapter deletes only line 8 BIMI and preserves line 7 non-BIMI TXT');
$whmSave = $whm->saveLogoFile('dom1.example', '.well-known/bimi', 'brand.svg', '<svg/>');
t_assert($whmSave['ok'] && $whmSave['url'] === 'https://dom1.example/.well-known/bimi/brand.svg', 'WhmAdapter saves logo via target user uapi Fileman');

// Username injection & CLI arg order + error propagation (no blind json fallback on serial error)
$whmCapturedArgs = [];
$whmGuard = new WhmAdapter(static function (string $bin, array $args) use (&$whmCapturedArgs): array {
    $whmCapturedArgs[] = [$bin, $args];
    $joined = implode(' ', $args);
    if (strpos($joined, 'get_domain_info') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['domains' => [
            ['domain' => 'baduser.example', 'user' => '--help', 'domain_type' => 'main', 'docroot' => '/home/bad/public_html'],
            ['domain' => 'good.example', 'user' => 'gooduser', 'domain_type' => 'main', 'docroot' => '/home/good/public_html'],
            ['domain' => 'serialerr.example', 'user' => 'gooduser', 'domain_type' => 'main', 'docroot' => '/home/good/public_html'],
        ]]])];
    }
    if (strpos($joined, 'parse_dns_zone') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => ['payload' => [
            ['type' => 'record', 'record_type' => 'SOA', 'line_index' => 1, 'dname_b64' => base64_encode('good.example.'), 'data_b64' => [base64_encode('ns1'), base64_encode('admin'), base64_encode('2026120101')]],
        ]]])];
    }
    if (strpos($joined, 'serialerr.example') !== false && strpos($joined, 'mass_edit_dns_zone') !== false) {
        return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 0, 'reason' => 'Serial number mismatch']])];
    }
    return ['code' => 0, 'stderr' => '', 'stdout' => json_encode(['metadata' => ['result' => 1], 'data' => []])];
});
$badUserSave = $whmGuard->saveLogoFile('baduser.example', '.well-known/bimi', 'logo.svg', '<svg/>');
t_assert(!$badUserSave['ok'] && stripos($badUserSave['message'], 'Invalid cPanel account') !== false, 'WhmAdapter blocks invalid/option-injection cPanel usernames');
$whmGuard->upsertBimiTxtRecord('good.example', 'default', 'v=BIMI1; l=https://good.example/logo.svg; a=');
$lastWhmArgs = $whmCapturedArgs[count($whmCapturedArgs) - 1][1] ?? [];
t_assert(in_array('mass_edit_dns_zone', $lastWhmArgs, true) && !in_array('--input=json', $lastWhmArgs, true), 'WhmAdapter calls mass_edit_dns_zone with documented CLI key=value args first');
$whmCapturedArgs = [];
$serialFailWhm = $whmGuard->upsertBimiTxtRecord('serialerr.example', 'default', 'v=BIMI1; l=https://serialerr.example/logo.svg; a=');
t_assert(!$serialFailWhm['ok'] && count($whmCapturedArgs) === 2, 'WhmAdapter does not retry --input=json on serial mismatch error');

$whmReal = new WhmAdapter(null);
$execMethod = new ReflectionMethod(WhmAdapter::class, 'execBin');
$execMethod->setAccessible(true);
$phpCode = 'fwrite(STDOUT, str_repeat("O", 98304)); fwrite(STDERR, str_repeat("E", 98304));';
$execRes = $execMethod->invoke($whmReal, PHP_BINARY, ['-r', $phpCode], str_repeat('I', 4096));
t_assert($execRes['code'] === 0 && strlen($execRes['stdout']) === 98304 && strlen($execRes['stderr']) === 98304, 'WhmAdapter::execBin drains large concurrent STDOUT and STDERR without pipe deadlock');

// 5. ExternalDnsManager (Cloudflare, Hetzner, DigitalOcean, Bunny.net: non-BIMI TXT preservation, pagination, dedup, API failure reporting)
$extCalls = [];
$extMgr = new ExternalDnsManager(static function (string $method, string $url) use (&$extCalls): array {
    $extCalls[] = $method . ' ' . $url;
    // Cloudflare
    if (strpos($url, 'api.cloudflare.com') !== false) {
        if ($method === 'GET' && strpos($url, 'zones?name=') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => [['id' => 'z1', 'name' => 'example.com']]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, 'listfail.example') !== false) {
            return ['ok' => false, 'status' => 403, 'body' => json_encode(['success' => false, 'errors' => [['message' => 'Auth error tok_secret']]]), 'error' => 'HTTP 403'];
        }
        if ($method === 'GET' && strpos($url, '/dns_records') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode([
                'success' => true,
                'result_info' => ['total_pages' => 1],
                'result' => [
                    ['id' => 'cf_keep', 'type' => 'TXT', 'name' => 'default._bimi.example.com', 'content' => 'google-site-verification=keep_cf'],
                    ['id' => 'cf_1', 'type' => 'TXT', 'name' => 'default._bimi.example.com', 'content' => 'v=BIMI1; l=https://example.com/old.svg; a='],
                    ['id' => 'cf_2', 'type' => 'TXT', 'name' => 'default._bimi.example.com', 'content' => 'v=BIMI1; l=https://example.com/dup.svg; a='],
                ],
            ]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => json_encode(['success' => true, 'result' => ['id' => 'cf_1']]), 'error' => ''];
    }
    // Hetzner
    if (strpos($url, 'dns.hetzner.com') !== false) {
        if (strpos($url, 'apierr.example') !== false) {
            return ['ok' => false, 'status' => 500, 'body' => '', 'error' => 'Err tok_123'];
        }
        if ($method === 'GET' && strpos($url, '/zones?name=') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['zones' => [['id' => 'hz1', 'name' => 'example.com']]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '&page=1&') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['records' => [['id' => 'hz_keep', 'type' => 'TXT', 'name' => 'default._bimi', 'value' => 'google-site-verification=keep_hz']], 'meta' => ['pagination' => ['page' => 1, 'next_page' => 2, 'last_page' => 2]]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '&page=2&') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['records' => [
                ['id' => 'hr1', 'type' => 'TXT', 'name' => 'default._bimi', 'value' => 'v=BIMI1; l=https://example.com/1.svg; a='],
                ['id' => 'hr2', 'type' => 'TXT', 'name' => 'default._bimi', 'value' => 'v=BIMI1; l=https://example.com/2.svg; a='],
            ], 'meta' => ['pagination' => ['page' => 2, 'next_page' => null, 'last_page' => 2]]]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
    }
    // DigitalOcean
    if (strpos($url, 'api.digitalocean.com') !== false) {
        if ($method === 'GET' && preg_match('#/v2/domains/example\.com$#', $url)) {
            return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, 'page=2') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['domain_records' => [
                ['id' => 901, 'type' => 'TXT', 'name' => 'default._bimi', 'data' => 'google-site-verification=keep_do'],
                ['id' => 902, 'type' => 'TXT', 'name' => 'default._bimi', 'data' => 'v=BIMI1; l=https://example.com/do.svg; a='],
            ]]), 'error' => ''];
        }
        if ($method === 'GET' && strpos($url, '/records') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['domain_records' => [], 'links' => ['pages' => ['next' => 'https://api.digitalocean.com/v2/domains/example.com/records?page=2&type=TXT&name=default._bimi.example.com&per_page=200']]]), 'error' => ''];
        }
        return ['ok' => true, 'status' => 200, 'body' => '{}', 'error' => ''];
    }
    // Bunny.net
    if (strpos($url, 'api.bunny.net') !== false) {
        if ($method === 'GET' && strpos($url, 'dnszone?search=') !== false) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['Items' => [['Id' => 77, 'Domain' => 'example.com']]]), 'error' => ''];
        }
        if ($method === 'GET' && preg_match('#/dnszone/77$#', $url)) {
            return ['ok' => true, 'status' => 200, 'body' => json_encode(['Id' => 77, 'Domain' => 'example.com', 'Records' => [
                ['Id' => 501, 'Type' => 3, 'Name' => 'default._bimi', 'Value' => 'google-site-verification=keep_bunny'],
                ['Id' => 502, 'Type' => 3, 'Name' => 'default._bimi', 'Value' => 'v=BIMI1; l=https://example.com/old.svg; a='],
                ['Id' => 503, 'Type' => 3, 'Name' => 'default._bimi', 'Value' => 'v=BIMI1; l=https://example.com/dup.svg; a='],
            ]]), 'error' => ''];
        }
        if ($method === 'POST' && strpos($url, '/records/502') !== false) {
            return ['ok' => true, 'status' => 204, 'body' => '', 'error' => ''];
        }
        if ($method === 'DELETE' && strpos($url, '/records/503') !== false) {
            return ['ok' => true, 'status' => 204, 'body' => '', 'error' => ''];
        }
        return ['ok' => false, 'status' => 400, 'body' => '', 'error' => 'Unexpected bunny call'];
    }
    return ['ok' => false, 'status' => 404, 'body' => '', 'error' => 'unhandled'];
});

$cfDedup = $extMgr->upsertBimiRecord(['provider' => 'cloudflare', 'api_token' => 't1'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert(
    $cfDedup['ok']
    && in_array('PUT https://api.cloudflare.com/client/v4/zones/z1/dns_records/cf_1', $extCalls, true)
    && in_array('DELETE https://api.cloudflare.com/client/v4/zones/z1/dns_records/cf_2', $extCalls, true)
    && !in_array('PUT https://api.cloudflare.com/client/v4/zones/z1/dns_records/cf_keep', $extCalls, true)
    && !in_array('DELETE https://api.cloudflare.com/client/v4/zones/z1/dns_records/cf_keep', $extCalls, true),
    'Cloudflare updates cf_1, removes duplicate cf_2, and preserves non-BIMI verification TXT cf_keep'
);

$cfListFail = $extMgr->upsertBimiRecord(['provider' => 'cloudflare', 'api_token' => 'tok_secret'], 'listfail.example', 'default', 'v=BIMI1; l=https://listfail.example/logo.svg; a=');
t_assert(!$cfListFail['ok'] && strpos($cfListFail['message'], 'tok_secret') === false, 'Cloudflare aborts on list error without creating duplicate and redacts token');

$hzPaged = $extMgr->upsertBimiRecord(['provider' => 'hetzner', 'api_token' => 't2'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert(
    $hzPaged['ok']
    && in_array('PUT https://dns.hetzner.com/api/v1/records/hr1', $extCalls, true)
    && in_array('DELETE https://dns.hetzner.com/api/v1/records/hr2', $extCalls, true)
    && !in_array('DELETE https://dns.hetzner.com/api/v1/records/hz_keep', $extCalls, true),
    'Hetzner paginates across pages, deduplicates BIMI records, and preserves non-BIMI TXT hz_keep'
);

$hookMask = $extMgr->upsertBimiRecord(['provider' => 'hetzner', 'api_token' => 'tok_123'], 'apierr.example', 'default', 'v=BIMI1; l=https://apierr.example/logo.svg; a=');
t_assert(!$hookMask['ok'] && strpos($hookMask['message'], 'tok_123') === false, 'ExternalDnsManager fails closed and redacts API token on provider error');

$doDel = $extMgr->deleteBimiRecord(['provider' => 'digitalocean', 'api_token' => 't3'], 'example.com', 'default');
$doQueriedFqdn = false;
foreach ($extCalls as $c) {
    if (strpos($c, 'api.digitalocean.com/v2/domains/example.com/records?type=TXT&name=default._bimi.example.com&per_page=200') !== false) {
        $doQueriedFqdn = true;
    }
}
t_assert(
    $doDel['ok'] && $doQueriedFqdn
    && in_array('DELETE https://api.digitalocean.com/v2/domains/example.com/records/902', $extCalls, true)
    && !in_array('DELETE https://api.digitalocean.com/v2/domains/example.com/records/901', $extCalls, true),
    'DigitalOcean filters FQDN, follows links.pages.next, deletes only BIMI 902, and preserves non-BIMI 901'
);

$bunnyUpd = $extMgr->upsertBimiRecord(['provider' => 'bunny', 'api_token' => 'tb'], 'example.com', 'default', 'v=BIMI1; l=https://example.com/logo.svg; a=');
t_assert(
    $bunnyUpd['ok']
    && in_array('POST https://api.bunny.net/dnszone/77/records/502', $extCalls, true)
    && in_array('DELETE https://api.bunny.net/dnszone/77/records/503', $extCalls, true)
    && !in_array('DELETE https://api.bunny.net/dnszone/77/records/501', $extCalls, true),
    'Bunny.net fetches full zone /dnszone/77, updates 502 (HTTP 204), removes duplicate 503, and preserves 501'
);

t_finish_if_standalone(__FILE__);
