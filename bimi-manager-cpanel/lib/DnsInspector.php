<?php
declare(strict_types=1);

/**
 * Inspects DMARC (including organizational domain + sp= enforcement per BIMI Group rules),
 * SPF, DKIM (strictly read-only!), BIMI TXT records (local zone vs public DNS), and Nameservers.
 */
class DnsInspector
{
    private const MULTIPART_SECOND_LEVEL = [
        'co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'gen', 'biz', 'info',
        'av', 'dr', 'k12', 'bel', 'pol', 'web', 'nom', 'name', 'tv', 'me',
    ];

    /** @var callable */
    private $dnsQueryFn;

    public function __construct(?callable $dnsQueryFn = null)
    {
        $this->dnsQueryFn = $dnsQueryFn ?? static function (string $host, int $type): array {
            $records = @dns_get_record($host, $type);
            return is_array($records) ? $records : [];
        };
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
     * Determines the organizational domain for a host, respecting local cPanel zone boundaries
     * and common multi-part ccTLD suffixes (e.g., example.com.tr, example.co.uk).
     */
    public static function resolveOrganizationalDomain(string $domain, ?array $localZone = null): string
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $labels = explode('.', $domain);
        $count = count($labels);
        if ($count <= 2) {
            return $domain;
        }
        if ($count === 3 && strlen($labels[2]) === 2 && in_array($labels[1], self::MULTIPART_SECOND_LEVEL, true)) {
            return $domain;
        }
        if ($count > 3 && strlen($labels[$count - 1]) === 2 && in_array($labels[$count - 2], self::MULTIPART_SECOND_LEVEL, true)) {
            $heuristicOrg = implode('.', array_slice($labels, -3));
        } else {
            $heuristicOrg = implode('.', array_slice($labels, -2));
        }
        if (is_array($localZone) && !empty($localZone['zone'])) {
            $z = strtolower(rtrim((string)$localZone['zone'], '.'));
            if (strlen($z) >= strlen($heuristicOrg) && substr($domain, -strlen($z)) === $z) {
                return $z;
            }
        }
        return $heuristicOrg;
    }

    /**
     * Evaluates DMARC compliance per BIMI Group guidelines:
     * Checks both the exact domain's _dmarc record AND the organizational domain's _dmarc record.
     */
    public function inspectDmarc(string $domain, ?array $localZone = null, string $lang = 'tr', bool $includePublicDns = true): array
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $checkedHost = '_dmarc.' . $domain;
        $orgDomain = self::resolveOrganizationalDomain($domain, $localZone);
        $isSubdomain = ($orgDomain !== $domain);

        $domainRecords = self::filterPrefix($this->getTxtValuesForHost($checkedHost, $localZone, $includePublicDns), 'v=DMARC1');
        $orgHost = '_dmarc.' . $orgDomain;
        $orgRecords = $isSubdomain
            ? self::filterPrefix($this->getTxtValuesForHost($orgHost, $localZone, $includePublicDns), 'v=DMARC1')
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
                if (!in_array($parsedOrg['p'], ['quarantine', 'reject'], true)) {
                    $reasons[] = $lang === 'en'
                        ? 'Organizational domain (' . $orgHost . ') policy is p=' . ($parsedOrg['p'] ?: 'missing') . '; BIMI requires p=quarantine or p=reject at the organizational domain.'
                        : 'Üst alan adı (' . $orgHost . ') politikası p=' . ($parsedOrg['p'] ?: 'eksik') . '; BIMI için üst alan adında da p=quarantine veya p=reject zorunludur.';
                }
                if ($parsedOrg['pct'] !== 100) {
                    $reasons[] = $lang === 'en'
                        ? 'Organizational domain (' . $orgHost . ') has pct=' . $parsedOrg['pct'] . '; BIMI requires pct=100.'
                        : 'Üst alan adı (' . $orgHost . ') pct=' . $parsedOrg['pct'] . ' değerine sahip; BIMI için pct=100 zorunludur.';
                }
                if (empty($domainRecords) && $parsedOrg['sp'] === 'none') {
                    $reasons[] = $lang === 'en'
                        ? 'Subdomain inherits sp=none from ' . $orgHost . '; BIMI requires quarantine or reject enforcement.'
                        : 'Alt alan adı ' . $orgHost . ' kaydından sp=none devralıyor; BIMI için quarantine veya reject gerekir.';
                }
            }
        } elseif (empty($domainRecords)) {
            $reasons[] = $lang === 'en'
                ? 'No DMARC TXT record was found at ' . $checkedHost . '. BIMI requires p=quarantine or p=reject and pct=100.'
                : $checkedHost . ' adresinde DMARC TXT kaydı bulunamadı. BIMI için p=quarantine veya p=reject ve pct=100 içeren geçerli bir DMARC kaydı zorunludur.';
        }

        if ($parsedDomain !== null) {
            if ($parsedDomain['p'] === '') {
                $reasons[] = $lang === 'en'
                    ? 'DMARC record at ' . $checkedHost . ' is missing the mandatory p= tag.'
                    : $checkedHost . ' DMARC kaydında zorunlu p= etiketi eksik.';
            } elseif (!in_array($parsedDomain['p'], ['quarantine', 'reject'], true)) {
                $reasons[] = $lang === 'en'
                    ? 'Policy at ' . $checkedHost . ' is p=' . $parsedDomain['p'] . ' (monitoring only). BIMI requires p=quarantine or p=reject.'
                    : $checkedHost . ' politikası p=' . $parsedDomain['p'] . ' (yalnızca izleme). BIMI için p=quarantine veya p=reject gerekir.';
            }
            if ($parsedDomain['pct'] !== 100) {
                $reasons[] = $lang === 'en'
                    ? 'Percentage at ' . $checkedHost . ' is pct=' . $parsedDomain['pct'] . '; BIMI requires pct=100.'
                    : $checkedHost . ' üzerinde pct=' . $parsedDomain['pct'] . '; BIMI için pct=100 (%100 uygulama) gereklidir.';
            }
        }

        $effective = $parsedDomain ?? $parsedOrg;
        $effectivePolicy = 'none';
        if ($parsedDomain !== null) {
            $effectivePolicy = $parsedDomain['p'] ?: 'unknown';
        } elseif ($parsedOrg !== null) {
            $effectivePolicy = ($parsedOrg['sp'] !== '') ? $parsedOrg['sp'] : ($parsedOrg['p'] ?: 'unknown');
        }

        $status = (empty($domainRecords) && empty($orgRecords)) ? 'missing' : (empty($reasons) ? 'ok' : 'warning');
        return [
            'ok' => empty($reasons),
            'status' => $status,
            'host' => $checkedHost,
            'org_domain' => $orgDomain,
            'org_host' => $orgHost,
            'org_record' => $orgRecords[0] ?? '',
            'inherited_from' => (empty($domainRecords) && !empty($orgRecords)) ? $orgHost : '',
            'record' => $domainRecords[0] ?? ($orgRecords[0] ?? ''),
            'policy' => $effective ? ($effective['p'] ?: 'unknown') : 'missing',
            'effective_policy' => $effectivePolicy,
            'pct' => $effective ? $effective['pct'] : null,
            'reasons' => array_values(array_unique($reasons)),
        ];
    }

    private static function parseDmarcTags(string $txt): array
    {
        $p = '';
        $sp = '';
        $pct = 100;
        if (preg_match('/(?:^|;)\s*p\s*=\s*([a-z]+)/i', $txt, $pm)) {
            $p = strtolower($pm[1]);
        }
        if (preg_match('/(?:^|;)\s*sp\s*=\s*([a-z]+)/i', $txt, $spm)) {
            $sp = strtolower($spm[1]);
        }
        if (preg_match('/(?:^|;)\s*pct\s*=\s*(\d+)/i', $txt, $pctm)) {
            $pct = (int)$pctm[1];
        }
        return ['p' => $p, 'sp' => $sp, 'pct' => $pct];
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
        $localTtl = null;
        if (is_array($localZone) && !empty($localZone['ok']) && is_array($localZone['records'])) {
            foreach ($localZone['records'] as $rec) {
                if (($rec['record_type'] ?? '') === 'TXT' && ($rec['fqdn'] ?? '') === $host) {
                    $parsed = DnsZoneHelper::parseBimiTxt((string)$rec['value']);
                    if ($parsed !== null) {
                        $localMatches[] = $parsed;
                        if ($localTtl === null) {
                            $localTtl = (int)($rec['ttl'] ?? 3600);
                        }
                    }
                }
            }
        }

        $publicMatches = [];
        if ($includePublicDns) {
            foreach ($this->queryPublicTxt($host) as $val) {
                $parsed = DnsZoneHelper::parseBimiTxt($val);
                if ($parsed !== null) {
                    $publicMatches[] = $parsed;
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
