<?php
declare(strict_types=1);

/**
 * Inspects DMARC, SPF, DKIM (strictly read-only!), BIMI TXT records, and Nameservers
 * combining local cPanel DNS zone data with live public DNS queries.
 */
class DnsInspector
{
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
     * Queries TXT records for a host and merges multi-chunk TXT entries cleanly.
     *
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

    /**
     * Inspects full email auth readiness & BIMI state for a domain.
     *
     * @param array<string,mixed>|null $localZone Result from AdapterInterface::parseLocalZone()
     */
    public function inspectDomain(string $domain, string $selector = 'default', ?array $localZone = null, string $lang = 'tr'): array
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $selector = strtolower(trim($selector));

        $dmarc = $this->inspectDmarc($domain, $localZone, $lang);
        $spf = $this->inspectSpf($domain, $localZone, $lang);
        $dkim = $this->inspectDkim($domain, $localZone, $lang);
        $bimi = $this->inspectBimi($domain, $selector, $localZone);
        $ns = $this->inspectNameservers($domain, $localZone);

        return [
            'domain' => $domain,
            'selector' => $selector,
            'dmarc' => $dmarc,
            'spf' => $spf,
            'dkim' => $dkim,
            'bimi' => $bimi,
            'ns' => $ns,
        ];
    }

    /**
     * Detailed DMARC evaluation including organizational domain fallback, sp=, pct=, and multiple records.
     */
    public function inspectDmarc(string $domain, ?array $localZone = null, string $lang = 'tr'): array
    {
        $checkedHost = '_dmarc.' . $domain;
        $records = $this->getTxtValuesForHost($checkedHost, $localZone);
        $inheritedFrom = '';

        // If subdomain lacks its own _dmarc record, check parent / organizational domain per RFC 7489
        if (empty(self::filterPrefix($records, 'v=DMARC1'))) {
            $labels = explode('.', $domain);
            for ($i = 1; $i <= count($labels) - 2; $i++) {
                $parent = implode('.', array_slice($labels, $i));
                $parentHost = '_dmarc.' . $parent;
                $parentRecs = $this->getTxtValuesForHost($parentHost, $localZone);
                if (!empty(self::filterPrefix($parentRecs, 'v=DMARC1'))) {
                    $records = $parentRecs;
                    $inheritedFrom = $parentHost;
                    break;
                }
            }
        }

        $dmarcRecords = self::filterPrefix($records, 'v=DMARC1');
        if (empty($dmarcRecords)) {
            $reason = $lang === 'en'
                ? 'No DMARC TXT record was found at ' . $checkedHost . '. BIMI requires a valid DMARC record with p=quarantine or p=reject and pct=100.'
                : $checkedHost . ' adresinde DMARC TXT kaydı bulunamadı. BIMI için p=quarantine veya p=reject ve pct=100 içeren geçerli bir DMARC kaydı zorunludur.';
            return [
                'ok' => false,
                'status' => 'missing',
                'host' => $checkedHost,
                'inherited_from' => '',
                'record' => '',
                'policy' => '',
                'effective_policy' => '',
                'pct' => null,
                'reasons' => [$reason],
            ];
        }

        $reasons = [];
        if (count($dmarcRecords) > 1) {
            $reasons[] = $lang === 'en'
                ? 'Multiple v=DMARC1 TXT records exist (' . count($dmarcRecords) . '). Per RFC 7489, multiple DMARC records invalidate DMARC evaluation.'
                : 'Birden fazla v=DMARC1 TXT kaydı bulundu (' . count($dmarcRecords) . ' adet). RFC 7489 gereği birden fazla DMARC kaydı doğrulamayı geçersiz kılar.';
        }

        $txt = $dmarcRecords[0];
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

        $effectivePolicy = ($inheritedFrom !== '' && $sp !== '') ? $sp : $p;
        if ($p === '') {
            $reasons[] = $lang === 'en'
                ? 'DMARC record is missing the mandatory p= policy tag.'
                : 'DMARC kaydında zorunlu p= politika etiketi eksik.';
        } elseif (!in_array($effectivePolicy, ['quarantine', 'reject'], true)) {
            if ($inheritedFrom !== '' && $sp === 'none') {
                $reasons[] = $lang === 'en'
                    ? 'Inherited DMARC record uses sp=none for subdomains; BIMI requires quarantine or reject enforcement.'
                    : 'Üst domain DMARC kaydı alt alan adları için sp=none kullanıyor; BIMI için quarantine veya reject gerekir.';
            } else {
                $reasons[] = $lang === 'en'
                    ? 'Current policy is p=' . $effectivePolicy . ' (monitoring only). BIMI requires p=quarantine or p=reject.'
                    : 'Mevcut politika p=' . $effectivePolicy . ' (yalnızca izleme). BIMI logosunun gösterilmesi için p=quarantine veya p=reject gerekir.';
            }
        }

        if ($pct !== 100) {
            $reasons[] = $lang === 'en'
                ? 'Current percentage is pct=' . $pct . '. BIMI requires pct=100 (100% enforcement).'
                : 'Mevcut kapsam pct=' . $pct . '. BIMI için pct=100 (%100 uygulama) gereklidir.';
        }

        $ok = empty($reasons);
        return [
            'ok' => $ok,
            'status' => $ok ? 'ok' : 'warning',
            'host' => $checkedHost,
            'inherited_from' => $inheritedFrom,
            'record' => $txt,
            'policy' => $p !== '' ? $p : 'unknown',
            'effective_policy' => $effectivePolicy !== '' ? $effectivePolicy : 'unknown',
            'pct' => $pct,
            'reasons' => $reasons,
        ];
    }

    public function inspectSpf(string $domain, ?array $localZone = null, string $lang = 'tr'): array
    {
        $records = $this->getTxtValuesForHost($domain, $localZone);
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

    public function inspectDkim(string $domain, ?array $localZone = null, string $lang = 'tr'): array
    {
        $foundSelectors = [];

        // Check local zone records first for any *._domainkey.<domain>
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

        // Probe standard selectors on public DNS if none found locally
        if (empty($foundSelectors)) {
            foreach (['default', 'dkim', 'google', 'selector1', 'selector2', 'k1', 'mail', 's1'] as $sel) {
                $host = $sel . '._domainkey.' . $domain;
                $txts = $this->queryPublicTxt($host);
                foreach ($txts as $t) {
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

    public function inspectBimi(string $domain, string $selector = 'default', ?array $localZone = null): array
    {
        $host = $selector . '._bimi.' . $domain;
        $localTxt = null;
        $localTtl = null;
        if (is_array($localZone) && !empty($localZone['ok']) && is_array($localZone['records'])) {
            foreach ($localZone['records'] as $rec) {
                if (($rec['record_type'] ?? '') === 'TXT' && ($rec['fqdn'] ?? '') === $host) {
                    $parsed = DnsZoneHelper::parseBimiTxt((string)$rec['value']);
                    if ($parsed !== null) {
                        $localTxt = $parsed;
                        $localTtl = (int)($rec['ttl'] ?? 3600);
                        break;
                    }
                }
            }
        }

        $publicTxt = null;
        foreach ($this->queryPublicTxt($host) as $val) {
            $parsed = DnsZoneHelper::parseBimiTxt($val);
            if ($parsed !== null) {
                $publicTxt = $parsed;
                break;
            }
        }

        $inSync = ($localTxt !== null && $publicTxt !== null && $localTxt['raw'] === $publicTxt['raw']);
        return [
            'host' => $host,
            'local' => $localTxt,
            'local_ttl' => $localTtl,
            'public' => $publicTxt,
            'in_sync' => $inSync,
        ];
    }

    public function inspectNameservers(string $domain, ?array $localZone = null): array
    {
        $zone = (is_array($localZone) && !empty($localZone['zone'])) ? (string)$localZone['zone'] : $domain;
        $publicNs = $this->queryPublicNs($zone);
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
     * Prefers public DNS for live verification, falls back to local zone records.
     *
     * @return array<int, string>
     */
    private function getTxtValuesForHost(string $host, ?array $localZone): array
    {
        $public = $this->queryPublicTxt($host);
        if (!empty($public)) {
            return $public;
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
