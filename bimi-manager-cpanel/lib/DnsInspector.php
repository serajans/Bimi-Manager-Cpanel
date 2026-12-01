<?php
declare(strict_types=1);

/**
 * Inspects DMARC (including organizational domain + sp= enforcement per BIMI Group rules),
 * SPF, DKIM (strictly read-only!), BIMI TXT records (local zone vs public DNS), and Nameservers.
 */
class DnsInspector
{
    /** @var callable */
    private $dnsQueryFn;
    private PublicSuffixList $psl;

    public function __construct(?callable $dnsQueryFn = null, ?PublicSuffixList $psl = null)
    {
        $this->dnsQueryFn = $dnsQueryFn ?? static function (string $host, int $type): array {
            $records = @dns_get_record($host, $type);
            return is_array($records) ? $records : [];
        };
        $this->psl = $psl ?? PublicSuffixList::getDefault();
    }

    /**
     * @return array<int, string>
     */
    public function queryPublicTxt(string $host): array
    {
        $rows = ($this->dnsQueryFn)($host, DNS_TXT);
        $out = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            if (isset($row['entries']) && is_array($row['entries'])) {
                $val = implode('', array_map('strval', $row['entries']));
            } else {
                $val = (string)($row['txt'] ?? '');
            }
            if ($val !== '') {
                $out[] = $val;
            }
        }
        return $out;
    }

    /**
     * @return array<int, string>
     */
    public function queryPublicNs(string $zone): array
    {
        $rows = ($this->dnsQueryFn)($zone, DNS_NS);
        $ns = [];
        foreach ($rows as $row) {
            if (is_array($row) && !empty($row['target'])) {
                $ns[] = strtolower(rtrim((string)$row['target'], '.'));
            }
        }
        $ns = array_values(array_unique($ns));
        sort($ns);
        return $ns;
    }

    public function inspectDomain(string $domain, string $selector = 'default', ?array $localZone = null, string $lang = 'tr', bool $includePublicDns = true): array
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $selector = strtolower(trim($selector));

        return [
            'domain' => $domain,
            'selector' => $selector,
            'dmarc' => $this->inspectDmarc($domain, $localZone, $lang, $includePublicDns),
            'spf' => $this->inspectSpf($domain, $localZone, $lang, $includePublicDns),
            'dkim' => $this->inspectDkim($domain, $localZone, $lang, $includePublicDns),
            'bimi' => $this->inspectBimi($domain, $selector, $localZone, $includePublicDns),
            'ns' => $this->inspectNameservers($domain, $localZone, $includePublicDns),
        ];
    }

    /**
     * Determines the organizational domain (eTLD+1) using offline/updatable Public Suffix List rules,
     * never allowing a subdomain zone to mask organizational DMARC enforcement.
     */
    public static function resolveOrganizationalDomain(string $domain, ?array $localZone = null, ?PublicSuffixList $psl = null): string
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $resolved = ($psl ?? PublicSuffixList::getDefault())->resolveOrganizationalDomain($domain);
        if (is_array($localZone) && !empty($localZone['zone'])) {
            $z = strtolower(rtrim((string)$localZone['zone'], '.'));
            if ($z === $resolved) {
                return $z;
            }
        }
        return $resolved;
    }

    /**
     * Evaluates DMARC compliance per RFC 7489 & BIMI Group guidelines:
     * Validates DMARC tag grammar strictly (v=DMARC1 first, required p=, valid sp=, valid pct= 0..100, no duplicates)
     * and keeps organizational domain policy distinct from sending subdomain policy.
     */
    public function inspectDmarc(string $domain, ?array $localZone = null, string $lang = 'tr', bool $includePublicDns = true): array
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $checkedHost = '_dmarc.' . $domain;
        $orgDomain = self::resolveOrganizationalDomain($domain, $localZone, $this->psl);
        $isSubdomain = ($orgDomain !== $domain);

        $domainRecords = self::filterDmarcCandidates($this->getTxtValuesForHost($checkedHost, $localZone, $includePublicDns));
        $orgHost = '_dmarc.' . $orgDomain;
        $orgRecords = $isSubdomain
            ? self::filterDmarcCandidates($this->getTxtValuesForHost($orgHost, $localZone, $includePublicDns))
            : $domainRecords;

        $reasons = [];
        $parsedDomain = null;
        $parsedOrg = null;

        if (!empty($domainRecords)) {
            if (count($domainRecords) > 1) {
                $reasons[] = $lang === 'en'
                    ? 'Multiple v=DMARC1 TXT records exist at ' . $checkedHost . ' (' . count($domainRecords) . ').'
                    : $checkedHost . ' adresinde birden fazla v=DMARC1 TXT kaydı var (' . count($domainRecords) . ' adet).';
            }
            $parsedDomain = self::parseDmarcTags($domainRecords[0]);
            foreach ($parsedDomain['errors'] as $err) {
                $reasons[] = self::translateDmarcTagError($checkedHost, $err, $lang);
            }
        }

        if ($isSubdomain) {
            if (empty($orgRecords)) {
                $reasons[] = $lang === 'en'
                    ? 'Organizational domain DMARC record (' . $orgHost . ') is missing. BIMI requires enforcement on both the organizational domain and sending subdomain.'
                    : 'Üst (organizasyon) alan adı DMARC kaydı (' . $orgHost . ') bulunamadı. BIMI için hem üst alan adında hem gönderen alt alan adında enforcement politikası gerekir.';
            } else {
                if (count($orgRecords) > 1) {
                    $reasons[] = $lang === 'en'
                        ? 'Multiple v=DMARC1 TXT records exist at organizational domain ' . $orgHost . '.'
                        : 'Üst alan adı ' . $orgHost . ' üzerinde birden fazla v=DMARC1 kaydı bulunuyor.';
                }
                $parsedOrg = self::parseDmarcTags($orgRecords[0]);
                foreach ($parsedOrg['errors'] as $err) {
                    $reasons[] = self::translateDmarcTagError($orgHost, $err, $lang);
                }
                if ($parsedOrg['p'] !== '' && !in_array($parsedOrg['p'], ['quarantine', 'reject'], true)) {
                    $reasons[] = $lang === 'en'
                        ? 'Organizational domain (' . $orgHost . ') policy is p=' . $parsedOrg['p'] . '; BIMI requires p=quarantine or p=reject at the organizational domain.'
                        : 'Üst alan adı (' . $orgHost . ') politikası p=' . $parsedOrg['p'] . '; BIMI için üst alan adında da p=quarantine veya p=reject zorunludur.';
                }
                if ($parsedOrg['pct'] !== null && $parsedOrg['pct'] !== 100) {
                    $reasons[] = $lang === 'en'
                        ? 'Organizational domain (' . $orgHost . ') has pct=' . $parsedOrg['pct'] . '; BIMI requires pct=100.'
                        : 'Üst alan adı (' . $orgHost . ') pct=' . $parsedOrg['pct'] . ' değerine sahip; BIMI için pct=100 zorunludur.';
                }
                if (empty($domainRecords)) {
                    $inherited = $parsedOrg['sp'] !== '' ? $parsedOrg['sp'] : $parsedOrg['p'];
                    if ($parsedOrg['sp'] !== '' && !in_array($parsedOrg['sp'], ['quarantine', 'reject'], true) && $parsedOrg['sp'] === 'none') {
                        $reasons[] = $lang === 'en'
                            ? 'Subdomain inherits sp=none from ' . $orgHost . '; BIMI requires quarantine or reject enforcement.'
                            : 'Alt alan adı ' . $orgHost . ' kaydından sp=none devralıyor; BIMI için quarantine veya reject gerekir.';
                    } elseif ($inherited === '') {
                        $reasons[] = $lang === 'en'
                            ? 'Subdomain cannot inherit a valid DMARC enforcement policy from ' . $orgHost . '.'
                            : 'Alt alan adı ' . $orgHost . ' kaydından geçerli bir DMARC politikası devralamıyor.';
                    }
                }
            }
        } elseif (empty($domainRecords)) {
            $reasons[] = $lang === 'en'
                ? 'No DMARC TXT record was found at ' . $checkedHost . '. BIMI requires p=quarantine or p=reject and pct=100.'
                : $checkedHost . ' adresinde DMARC TXT kaydı bulunamadı. BIMI için p=quarantine veya p=reject ve pct=100 içeren geçerli bir DMARC kaydı zorunludur.';
        }

        if ($parsedDomain !== null) {
            if ($parsedDomain['p'] !== '' && !in_array($parsedDomain['p'], ['quarantine', 'reject'], true)) {
                $reasons[] = $lang === 'en'
                    ? 'Policy at ' . $checkedHost . ' is p=' . $parsedDomain['p'] . ' (monitoring only). BIMI requires p=quarantine or p=reject.'
                    : $checkedHost . ' politikası p=' . $parsedDomain['p'] . ' (yalnızca izleme). BIMI için p=quarantine veya p=reject gerekir.';
            }
            if ($parsedDomain['pct'] !== null && $parsedDomain['pct'] !== 100) {
                $reasons[] = $lang === 'en'
                    ? 'Percentage at ' . $checkedHost . ' is pct=' . $parsedDomain['pct'] . '; BIMI requires pct=100.'
                    : $checkedHost . ' üzerinde pct=' . $parsedDomain['pct'] . '; BIMI için pct=100 (%100 uygulama) gereklidir.';
            }
        }

        $effective = $parsedDomain ?? $parsedOrg;
        $domainPolicy = $parsedDomain ? ($parsedDomain['p'] ?: 'invalid') : 'none_published';
        $orgPolicy = $parsedOrg ? ($parsedOrg['p'] ?: 'invalid') : ($isSubdomain ? 'missing' : ($parsedDomain ? ($parsedDomain['p'] ?: 'invalid') : 'missing'));
        $effectivePolicy = 'none';
        if ($parsedDomain !== null) {
            $effectivePolicy = $parsedDomain['p'] ?: 'invalid';
        } elseif ($parsedOrg !== null) {
            $effectivePolicy = ($parsedOrg['sp'] !== '') ? $parsedOrg['sp'] : ($parsedOrg['p'] ?: 'invalid');
        }

        $status = (empty($domainRecords) && empty($orgRecords)) ? 'missing' : (empty($reasons) ? 'ok' : 'warning');
        return [
            'ok' => empty($reasons),
            'status' => $status,
            'host' => $checkedHost,
            'org_domain' => $orgDomain,
            'org_host' => $orgHost,
            'org_record' => $orgRecords[0] ?? '',
            'org_policy' => $orgPolicy,
            'domain_policy' => $domainPolicy,
            'inherited_from' => (empty($domainRecords) && !empty($orgRecords)) ? $orgHost : '',
            'record' => $domainRecords[0] ?? ($orgRecords[0] ?? ''),
            'policy' => $effective ? ($effective['p'] ?: 'invalid') : 'missing',
            'effective_policy' => $effectivePolicy,
            'pct' => $effective ? $effective['pct'] : null,
            'reasons' => array_values(array_unique($reasons)),
        ];
    }

    /**
     * Strictly parses a DMARC record into validated p, sp, pct, duplicate_tags, and syntax errors.
     *
     * @return array{ok:bool,p:string,sp:string,pct:?int,duplicate_tags:array<int,string>,unknown_tags:array<int,string>,errors:array<int,string>}
     */
    public static function parseDmarcTags(string $txt): array
    {
        $rawTrimmed = trim($txt);
        if ($rawTrimmed === '') {
            return ['ok' => false, 'p' => '', 'sp' => '', 'pct' => null, 'duplicate_tags' => [], 'unknown_tags' => [], 'errors' => ['empty_record']];
        }

        $segments = explode(';', $rawTrimmed);
        $lastIdx = count($segments) - 1;
        $tags = [];
        $tagOrder = [];
        $dupTags = [];
        $unknownTags = [];
        $errors = [];

        foreach ($segments as $idx => $segment) {
            $trimmed = trim($segment);
            if ($trimmed === '') {
                if ($idx === $lastIdx) {
                    continue;
                }
                $errors[] = 'empty_segment';
                continue;
            }
            if (!preg_match('/^([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(.*)$/s', $trimmed, $m)) {
                $errors[] = 'bad_segment:' . $trimmed;
                continue;
            }
            $tagRaw = $m[1];
            $tag = strtolower($tagRaw);
            $val = trim($m[2]);

            if (isset($tags[$tag])) {
                $dupTags[] = $tag;
                $errors[] = 'duplicate_tag:' . $tag;
                continue;
            }
            if (empty($tagOrder) && ($tag !== 'v' || $val !== 'DMARC1')) {
                $errors[] = 'version_not_first';
            }
            $tagOrder[] = $tag;
            $tags[$tag] = $val;
        }

        if (!isset($tags['v']) || $tags['v'] !== 'DMARC1') {
            $errors[] = 'invalid_version';
        }

        $p = '';
        if (!array_key_exists('p', $tags) || trim($tags['p']) === '') {
            $errors[] = 'missing_p';
        } else {
            $pCand = strtolower(trim($tags['p']));
            if (in_array($pCand, ['none', 'quarantine', 'reject'], true)) {
                $p = $pCand;
            } else {
                $errors[] = 'invalid_p:' . $pCand;
            }
        }

        $sp = '';
        if (array_key_exists('sp', $tags)) {
            $spCand = strtolower(trim($tags['sp']));
            if (in_array($spCand, ['none', 'quarantine', 'reject'], true)) {
                $sp = $spCand;
            } else {
                $sp = $spCand;
                $errors[] = 'invalid_sp:' . $spCand;
            }
        }

        $pct = 100;
        if (array_key_exists('pct', $tags)) {
            $pctRaw = trim($tags['pct']);
            if (ctype_digit($pctRaw) && (int)$pctRaw >= 0 && (int)$pctRaw <= 100) {
                $pct = (int)$pctRaw;
            } else {
                $pct = null;
                $errors[] = 'invalid_pct:' . $pctRaw;
            }
        }

        if (isset($tags['adkim']) && !in_array(strtolower(trim($tags['adkim'])), ['r', 's'], true)) {
            $errors[] = 'invalid_adkim:' . trim($tags['adkim']);
        }
        if (isset($tags['aspf']) && !in_array(strtolower(trim($tags['aspf'])), ['r', 's'], true)) {
            $errors[] = 'invalid_aspf:' . trim($tags['aspf']);
        }
        if (isset($tags['ri']) && (!ctype_digit(trim($tags['ri'])) || (int)$tags['ri'] <= 0)) {
            $errors[] = 'invalid_ri:' . trim($tags['ri']);
        }

        $known = ['v', 'p', 'sp', 'pct', 'rua', 'ruf', 'fo', 'adkim', 'aspf', 'rf', 'ri'];
        foreach ($tagOrder as $t) {
            if (!in_array($t, $known, true)) {
                $unknownTags[] = $t;
            }
        }

        $errors = array_values(array_unique($errors));
        return [
            'ok' => empty($errors),
            'p' => $p,
            'sp' => $sp,
            'pct' => $pct,
            'duplicate_tags' => array_values(array_unique($dupTags)),
            'unknown_tags' => $unknownTags,
            'errors' => $errors,
        ];
    }

    private static function translateDmarcTagError(string $host, string $errCode, string $lang): string
    {
        if (bimi_starts_with($errCode, 'duplicate_tag:')) {
            $tag = substr($errCode, 14);
            return $lang === 'en'
                ? 'DMARC record at ' . $host . ' contains duplicate tag "' . $tag . '=".'
                : $host . ' DMARC kaydında yinelenen "' . $tag . '=" etiketi bulunuyor.';
        }
        if (bimi_starts_with($errCode, 'invalid_sp:')) {
            $val = substr($errCode, 11);
            return $lang === 'en'
                ? 'DMARC record at ' . $host . ' has invalid sp="' . $val . '" (must be none, quarantine, or reject).'
                : $host . ' DMARC kaydında geçersiz sp="' . $val . '" değeri var (none, quarantine veya reject olmalıdır).';
        }
        if (bimi_starts_with($errCode, 'invalid_pct:')) {
            $val = substr($errCode, 12);
            return $lang === 'en'
                ? 'DMARC record at ' . $host . ' has invalid pct="' . $val . '" (must be an integer 0–100).'
                : $host . ' DMARC kaydında geçersiz pct="' . $val . '" değeri var (0–100 arası tam sayı olmalıdır).';
        }
        if (bimi_starts_with($errCode, 'invalid_p:')) {
            $val = substr($errCode, 10);
            return $lang === 'en'
                ? 'DMARC record at ' . $host . ' has invalid p="' . $val . '" (must be none, quarantine, or reject).'
                : $host . ' DMARC kaydında geçersiz p="' . $val . '" değeri var.';
        }
        if ($errCode === 'missing_p') {
            return $lang === 'en'
                ? 'DMARC record at ' . $host . ' is missing the mandatory p= tag.'
                : $host . ' DMARC kaydında zorunlu p= etiketi eksik.';
        }
        if ($errCode === 'version_not_first' || $errCode === 'invalid_version') {
            return $lang === 'en'
                ? 'DMARC record at ' . $host . ' must begin cleanly with v=DMARC1.'
                : $host . ' DMARC kaydı ilk etiket olarak v=DMARC1 ile başlamalıdır.';
        }
        return $lang === 'en'
            ? 'DMARC record at ' . $host . ' has a syntax error (' . $errCode . ').'
            : $host . ' DMARC kaydında sözdizimi hatası bulunuyor (' . $errCode . ').';
    }

    /**
     * @param array<int, string> $records
     * @return array<int, string>
     */
    private static function filterDmarcCandidates(array $records): array
    {
        $out = [];
        foreach ($records as $txt) {
            $trim = ltrim($txt);
            if (preg_match('/^v\s*=\s*DMARC1(?:\s*;|\s*$)/', $trim)
                || preg_match('/(?:^|;)\s*v\s*=\s*DMARC1\b/i', $trim)
            ) {
                $out[] = $txt;
            }
        }
        return $out;
    }

    public function inspectSpf(string $domain, ?array $localZone = null, string $lang = 'tr', bool $includePublicDns = true): array
    {
        $records = $this->getTxtValuesForHost($domain, $localZone, $includePublicDns);
        $spf = self::filterPrefix($records, 'v=spf1');
        if (empty($spf)) {
            return [
                'ok' => false,
                'status' => 'missing',
                'record' => '',
                'note' => $lang === 'en' ? 'No SPF record found (DMARC alignment relies on SPF or DKIM).' : 'SPF kaydı bulunamadı (DMARC hizalaması SPF veya DKIM gerektirir).',
            ];
        }
        $issues = [];
        if (count($spf) > 1) {
            $issues[] = $lang === 'en' ? 'Multiple SPF records detected (RFC 7208 PermError).' : 'Birden fazla SPF kaydı mevcut (RFC 7208 hatası).';
        }
        if (preg_match('/\s\+all\b/i', $spf[0])) {
            $issues[] = $lang === 'en' ? 'SPF uses +all which allows any server to send.' : 'SPF kaydı +all içeriyor (güvensiz).';
        }
        return [
            'ok' => empty($issues),
            'status' => empty($issues) ? 'ok' : 'warning',
            'record' => $spf[0],
            'note' => implode(' ', $issues),
        ];
    }

    public function inspectDkim(string $domain, ?array $localZone = null, string $lang = 'tr', bool $includePublicDns = true): array
    {
        $foundSelectors = [];
        if (is_array($localZone) && !empty($localZone['ok']) && is_array($localZone['records'])) {
            $suffix = '._domainkey.' . $domain;
            foreach ($localZone['records'] as $rec) {
                if (($rec['record_type'] ?? '') !== 'TXT') {
                    continue;
                }
                $fqdn = (string)($rec['fqdn'] ?? '');
                if (substr($fqdn, -strlen($suffix)) === $suffix && stripos((string)($rec['value'] ?? ''), 'p=') !== false) {
                    $sel = substr($fqdn, 0, -strlen($suffix));
                    if ($sel !== '') {
                        $foundSelectors[$sel] = $fqdn;
                    }
                }
            }
        }

        if (empty($foundSelectors) && $includePublicDns) {
            foreach (['default', 'dkim', 'google', 'selector1', 'selector2', 'k1', 'mail', 's1'] as $sel) {
                $host = $sel . '._domainkey.' . $domain;
                foreach ($this->queryPublicTxt($host) as $t) {
                    if (stripos($t, 'v=DKIM1') !== false || stripos($t, 'p=') !== false) {
                        $foundSelectors[$sel] = $host;
                        break;
                    }
                }
            }
        }

        if (empty($foundSelectors)) {
            return [
                'ok' => false,
                'status' => 'warning',
                'selectors' => [],
                'note' => $lang === 'en'
                    ? 'No DKIM key detected in local zone or common selectors (custom selector may still exist).'
                    : 'Yerel DNS veya yaygın selectorlarda DKIM anahtarı görülmedi (özel selector kullanılıyor olabilir).',
            ];
        }

        return [
            'ok' => true,
            'status' => 'ok',
            'selectors' => array_keys($foundSelectors),
            'note' => implode(', ', array_values($foundSelectors)),
        ];
    }

    public function inspectBimi(string $domain, string $selector = 'default', ?array $localZone = null, bool $includePublicDns = true): array
    {
        $host = $selector . '._bimi.' . $domain;
        $localMatches = [];
        $malformedLocal = [];
        $localTtl = null;
        if (is_array($localZone) && !empty($localZone['ok']) && is_array($localZone['records'])) {
            foreach ($localZone['records'] as $rec) {
                if (($rec['record_type'] ?? '') === 'TXT' && ($rec['fqdn'] ?? '') === $host) {
                    $rawVal = (string)($rec['value'] ?? '');
                    $valRes = DnsZoneHelper::validateBimiTxt($rawVal);
                    if ($valRes['ok'] && $valRes['record'] !== null) {
                        $localMatches[] = $valRes['record'];
                        if ($localTtl === null) {
                            $localTtl = (int)($rec['ttl'] ?? 3600);
                        }
                    } elseif (stripos($rawVal, 'v=BIMI1') !== false || preg_match('/(?:^|;)\s*l\s*=/i', $rawVal)) {
                        $malformedLocal[] = ['raw' => $rawVal, 'errors' => $valRes['errors']];
                    }
                }
            }
        }

        $publicMatches = [];
        $malformedPublic = [];
        if ($includePublicDns) {
            foreach ($this->queryPublicTxt($host) as $val) {
                $valRes = DnsZoneHelper::validateBimiTxt($val);
                if ($valRes['ok'] && $valRes['record'] !== null) {
                    $publicMatches[] = $valRes['record'];
                } elseif (stripos($val, 'v=BIMI1') !== false || preg_match('/(?:^|;)\s*l\s*=/i', $val)) {
                    $malformedPublic[] = ['raw' => $val, 'errors' => $valRes['errors']];
                }
            }
        }

        $localTxt = $localMatches[0] ?? null;
        $publicTxt = $publicMatches[0] ?? null;
        $inSync = ($localTxt !== null && $publicTxt !== null && $localTxt['raw'] === $publicTxt['raw']);

        return [
            'host' => $host,
            'local' => $localTxt,
            'local_count' => count($localMatches),
            'local_ttl' => $localTtl,
            'public' => $publicTxt,
            'public_count' => count($publicMatches),
            'in_sync' => $inSync,
            'has_duplicates' => (count($localMatches) > 1 || count($publicMatches) > 1),
            'malformed_local' => $malformedLocal,
            'malformed_public' => $malformedPublic,
        ];
    }

    public function inspectNameservers(string $domain, ?array $localZone = null, bool $includePublicDns = true): array
    {
        $zone = (is_array($localZone) && !empty($localZone['zone'])) ? (string)$localZone['zone'] : self::resolveOrganizationalDomain($domain, $localZone);
        $publicNs = $includePublicDns ? $this->queryPublicNs($zone) : [];
        $localNs = [];
        if (is_array($localZone) && !empty($localZone['ok']) && is_array($localZone['records'])) {
            foreach ($localZone['records'] as $rec) {
                if (($rec['record_type'] ?? '') === 'NS' && ($rec['fqdn'] ?? '') === $zone) {
                    $val = strtolower(rtrim((string)$rec['value'], '.'));
                    if ($val !== '') {
                        $localNs[] = $val;
                    }
                }
            }
        }
        $localNs = array_values(array_unique($localNs));
        sort($localNs);

        $detectedProvider = self::detectExternalProviderFromNs($publicNs);
        $isExternal = false;
        if (!empty($publicNs) && !empty($localNs)) {
            $intersection = array_intersect($publicNs, $localNs);
            $isExternal = empty($intersection);
        } elseif ($detectedProvider !== '') {
            $isExternal = true;
        }

        return [
            'zone' => $zone,
            'public_ns' => $publicNs,
            'local_ns' => $localNs,
            'is_external' => $isExternal,
            'detected_provider' => $detectedProvider,
        ];
    }

    public static function detectExternalProviderFromNs(array $nameservers): string
    {
        foreach ($nameservers as $ns) {
            $ns = strtolower($ns);
            if (strpos($ns, 'cloudflare.com') !== false) {
                return 'cloudflare';
            }
            if (strpos($ns, 'hetzner.') !== false) {
                return 'hetzner';
            }
            if (strpos($ns, 'digitalocean.com') !== false) {
                return 'digitalocean';
            }
            if (strpos($ns, 'bunny.net') !== false || strpos($ns, 'b-cdn.net') !== false) {
                return 'bunny';
            }
            if (strpos($ns, 'awsdns-') !== false) {
                return 'route53';
            }
        }
        return '';
    }

    /**
     * @return array<int, string>
     */
    private function getTxtValuesForHost(string $host, ?array $localZone, bool $includePublicDns): array
    {
        if ($includePublicDns) {
            $public = $this->queryPublicTxt($host);
            if (!empty($public)) {
                return $public;
            }
        }
        $local = [];
        if (is_array($localZone) && !empty($localZone['ok']) && is_array($localZone['records'])) {
            foreach ($localZone['records'] as $rec) {
                if (($rec['record_type'] ?? '') === 'TXT' && ($rec['fqdn'] ?? '') === $host && !empty($rec['value'])) {
                    $local[] = (string)$rec['value'];
                }
            }
        }
        return $local;
    }

    /**
     * @param array<int, string> $records
     * @return array<int, string>
     */
    private static function filterPrefix(array $records, string $prefix): array
    {
        $out = [];
        foreach ($records as $txt) {
            if (bimi_istarts_with(ltrim($txt), $prefix)) {
                $out[] = $txt;
            }
        }
        return $out;
    }
}
