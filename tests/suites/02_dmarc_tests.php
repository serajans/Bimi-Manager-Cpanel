<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/TestHarness.php';

echo "=== [Group B] DMARC Policy & Public Suffix List Tests ===\n";

// 1. Offline & Updatable PublicSuffixList Resolution
$psl = PublicSuffixList::getDefault();
t_assert($psl->getRuleCount() > 150, 'Bundled offline PublicSuffixList contains full multi-level rule catalog');
t_assert(DnsInspector::resolveOrganizationalDomain('mail.example.com') === 'example.com', 'PSL resolves apex .com domain');
t_assert(DnsInspector::resolveOrganizationalDomain('mail.firma.com.tr') === 'firma.com.tr', 'PSL resolves multi-part .com.tr domain');
t_assert(DnsInspector::resolveOrganizationalDomain('sub.shop.co.uk') === 'shop.co.uk', 'PSL resolves multi-part .co.uk domain');
t_assert(DnsInspector::resolveOrganizationalDomain('www.school.k12.va.us') === 'school.k12.va.us', 'PSL resolves 3-label k12.va.us domain');
t_assert(
    DnsInspector::resolveOrganizationalDomain('mail.a.ward.kawasaki.jp') === 'a.ward.kawasaki.jp'
    && DnsInspector::resolveOrganizationalDomain('ward.kawasaki.jp') === 'ward.kawasaki.jp',
    'PSL applies wildcard *.kawasaki.jp rule'
);
t_assert(DnsInspector::resolveOrganizationalDomain('a.city.kawasaki.jp') === 'city.kawasaki.jp', 'PSL applies exception !city.kawasaki.jp rule');
t_assert(
    DnsInspector::resolveOrganizationalDomain('mail.example.com', ['zone' => 'mail.example.com']) === 'example.com'
    && DnsInspector::resolveOrganizationalDomain('mail.corp.example.co.uk', ['zone' => 'mail.corp.example.co.uk']) === 'example.co.uk',
    'Subdomain cPanel zone never masks parent organizational domain DMARC lookup'
);

// Custom/updatable PSL override file test
$pslTmpDir = dirname(__DIR__) . '/.tmp_psl_' . uniqid();
@mkdir($pslTmpDir, 0700, true);
$customPslFile = $pslTmpDir . '/custom_psl.dat';
file_put_contents($customPslFile, "// Custom PSL override\ncloud.internal.tld\n");
$customPsl = new PublicSuffixList($customPslFile);
t_assert($customPsl->resolveOrganizationalDomain('app.tenant.cloud.internal.tld') === 'tenant.cloud.internal.tld', 'Custom updatable PSL override file overrides organizational boundary');
t_rm_dir($pslTmpDir);

// 2. Strict DMARC Tag Parser Checks
$tValidQ = DnsInspector::parseDmarcTags('v=DMARC1; p=quarantine; pct=100; rua=mailto:d@example.com');
$tValidR = DnsInspector::parseDmarcTags('v=DMARC1; p=reject; sp=quarantine; pct=100');
$tMissingP = DnsInspector::parseDmarcTags('v=DMARC1; pct=100');
$tInvalidSp = DnsInspector::parseDmarcTags('v=DMARC1; p=reject; sp=allow; pct=100');
$tInvalidPctStr = DnsInspector::parseDmarcTags('v=DMARC1; p=reject; pct=abc');
$tInvalidPctRange = DnsInspector::parseDmarcTags('v=DMARC1; p=reject; pct=150');
$tDupTag = DnsInspector::parseDmarcTags('v=DMARC1; p=none; p=reject');
$tOrderBad = DnsInspector::parseDmarcTags('p=reject; v=DMARC1');

t_assert($tValidQ['ok'] && $tValidQ['p'] === 'quarantine' && $tValidQ['pct'] === 100, 'DMARC parser accepts valid p=quarantine; pct=100');
t_assert($tValidR['ok'] && $tValidR['p'] === 'reject' && $tValidR['sp'] === 'quarantine', 'DMARC parser accepts valid p=reject; sp=quarantine');
t_assert(!$tMissingP['ok'] && in_array('missing_p', $tMissingP['errors'], true), 'DMARC parser flags missing p= tag');
t_assert(!$tInvalidSp['ok'] && in_array('invalid_sp:allow', $tInvalidSp['errors'], true), 'DMARC parser does not silently ignore invalid sp=');
t_assert(!$tInvalidPctStr['ok'] && $tInvalidPctStr['pct'] === null, 'DMARC parser rejects non-numeric pct=abc instead of defaulting to 100');
t_assert(!$tInvalidPctRange['ok'] && $tInvalidPctRange['pct'] === null, 'DMARC parser rejects pct=150 out of 0..100 range');
t_assert(!$tDupTag['ok'] && in_array('p', $tDupTag['duplicate_tags'], true), 'DMARC parser detects duplicate p= tag');
t_assert(!$tOrderBad['ok'] && in_array('version_not_first', $tOrderBad['errors'], true), 'DMARC parser rejects out-of-order v=DMARC1');

// 3. Full DnsInspector DMARC & BIMI Diagnostics
$inspector = new DnsInspector(static function (string $host, int $type): array {
    if ($type === DNS_TXT) {
        $map = [
            '_dmarc.none.example' => [['txt' => 'v=DMARC1; p=none; pct=100']],
            '_dmarc.pct50.example' => [['txt' => 'v=DMARC1; p=quarantine; pct=50']],
            '_dmarc.missingp.example' => [['txt' => 'v=DMARC1; pct=100']],
            '_dmarc.badsp.example' => [['txt' => 'v=DMARC1; p=reject; sp=invalid']],
            '_dmarc.badpct.example' => [['txt' => 'v=DMARC1; p=reject; pct=abc']],
            '_dmarc.duptag.example' => [['txt' => 'v=DMARC1; p=none; p=reject']],
            '_dmarc.multi.example' => [['txt' => 'v=DMARC1; p=reject'], ['txt' => 'v=DMARC1; p=quarantine']],
            '_dmarc.parentspnone.example' => [['txt' => 'v=DMARC1; p=reject; sp=none; pct=100']],
            '_dmarc.parentspq.example' => [['txt' => 'v=DMARC1; p=reject; sp=quarantine; pct=100']],
            '_dmarc.weakorg.example' => [['txt' => 'v=DMARC1; p=none; pct=100']],
            '_dmarc.sub.weakorg.example' => [['txt' => 'v=DMARC1; p=reject; pct=100']],
            '_dmarc.spoverride.example' => [['txt' => 'v=DMARC1; p=reject; sp=none; pct=100']],
            '_dmarc.own.spoverride.example' => [['txt' => 'v=DMARC1; p=quarantine; pct=100']],
            '_dmarc.firma.com.tr' => [['txt' => 'v=DMARC1; p=quarantine; pct=100']],
            '_dmarc.ready.example' => [['entries' => ['v=DMARC1; ', 'p=quarantine; pct=100']]],
            '_dmarc.mail.ready.example' => [['txt' => 'v=DMARC1; p=reject; pct=100']],
            'ready.example' => [['txt' => 'v=spf1 include:_spf.ready.example -all']],
            'default._domainkey.ready.example' => [['txt' => 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhki']],
            'default._bimi.ready.example' => [['txt' => 'v=BIMI1; l=https://ready.example/logo.svg; a='], ['txt' => 'v=BIMI1; l=javascript:bad()']],
        ];
        return $map[$host] ?? [];
    }
    if ($type === DNS_NS && $host === 'ready.example') {
        return [['target' => 'alla.ns.cloudflare.com'], ['target' => 'bob.ns.cloudflare.com']];
    }
    return [];
});

t_assert(!$inspector->inspectDmarc('missing.example', null, 'tr')['ok'], 'DMARC missing record fails');
t_assert(!$inspector->inspectDmarc('none.example', null, 'tr')['ok'], 'DMARC p=none fails');
t_assert(!$inspector->inspectDmarc('pct50.example', null, 'tr')['ok'], 'DMARC pct=50 fails');
t_assert(!$inspector->inspectDmarc('missingp.example', null, 'en')['ok'], 'DMARC missing p= fails');
t_assert(!$inspector->inspectDmarc('badsp.example', null, 'en')['ok'], 'DMARC invalid sp= fails');
t_assert(!$inspector->inspectDmarc('badpct.example', null, 'en')['ok'], 'DMARC invalid pct= fails');
t_assert(!$inspector->inspectDmarc('duptag.example', null, 'en')['ok'], 'DMARC duplicate tag fails');
t_assert(!$inspector->inspectDmarc('multi.example', null, 'tr')['ok'], 'Multiple DMARC records fail');
t_assert(!$inspector->inspectDmarc('sub.parentspnone.example', null, 'tr')['ok'], 'Subdomain inheriting sp=none fails');
$spQRes = $inspector->inspectDmarc('sub.parentspq.example', null, 'en');
t_assert($spQRes['ok'] && $spQRes['effective_policy'] === 'quarantine' && $spQRes['org_policy'] === 'reject', 'Subdomain inheriting sp=quarantine passes and separates org vs effective policy');
$ownOverrideRes = $inspector->inspectDmarc('own.spoverride.example', null, 'en');
t_assert($ownOverrideRes['ok'] && $ownOverrideRes['domain_policy'] === 'quarantine' && $ownOverrideRes['org_policy'] === 'reject', 'Subdomain own DMARC policy overrides org sp=none');
$weakOrg = $inspector->inspectDmarc('sub.weakorg.example', null, 'tr');
t_assert(!$weakOrg['ok'] && stripos(implode(' ', $weakOrg['reasons']), 'weakorg.example') !== false, 'Subdomain with own reject still flags weak organizational domain p=none');
t_assert($inspector->inspectDmarc('mail.ready.example', null, 'tr')['ok'], 'Subdomain passes when both subdomain and org domain enforce DMARC');
t_assert($inspector->inspectDmarc('firma.com.tr', null, 'tr')['ok'], 'Multi-part ccTLD apex domain (firma.com.tr) passes DMARC');

$fullReady = $inspector->inspectDomain('ready.example', 'default', null, 'tr');
t_assert($fullReady['dmarc']['ok'] && $fullReady['spf']['ok'] && $fullReady['dkim']['ok'], 'Ready domain passes DMARC/SPF/DKIM checks');
t_assert($fullReady['ns']['is_external'] && $fullReady['ns']['detected_provider'] === 'cloudflare', 'External Cloudflare NS detected');
t_assert($fullReady['bimi']['public_count'] === 1 && count($fullReady['bimi']['malformed_public']) === 1, 'inspectBimi surfaces malformed BIMI TXT separately from valid BIMI TXT');

t_finish_if_standalone(__FILE__);
