<?php
declare(strict_types=1);

class CpanelAdapter implements AdapterInterface
{
    /** @var object */
    private $cpanel;
    private string $user = '';
    private string $locale = '';
    private string $homeDir = '';
    /** @var array<int, array{domain:string,user:string,type:string,docroot:string}>|null */
    private ?array $cachedDomains = null;

    /** @param object $cpanelInstance Instance of CPANEL LiveAPI */
    public function __construct($cpanelInstance)
    {
        $this->cpanel = $cpanelInstance;
        $this->loadUserInfo();
    }

    public function getMode(): string
    {
        return 'cpanel';
    }

    public function getOperatorName(): string
    {
        return $this->user !== '' ? $this->user : 'cpanel';
    }

    public function getLocale(): string
    {
        return $this->locale;
    }

    private function loadUserInfo(): void
    {
        $res = $this->callUapi('Variables', 'get_user_information');
        if ($res['ok'] && is_array($res['data'])) {
            $d = $res['data'];
            $this->user = (string)($d['user'] ?? '');
            $this->locale = (string)($d['locale'] ?? '');
            $this->homeDir = (string)($d['home'] ?? '');
        }
        if ($this->user === '' && !empty($_SERVER['REMOTE_USER'])) {
            $this->user = (string)$_SERVER['REMOTE_USER'];
        }
    }

    public function getHomeDir(): string
    {
        return $this->homeDir;
    }

    private function normalizeRaw($raw): array
    {
        if (is_object($raw)) {
            $encoded = json_encode($raw);
            $raw = is_string($encoded) ? json_decode($encoded, true) : [];
        }
        return is_array($raw) ? $raw : [];
    }

    /**
     * Unwraps cPanel LiveAPI UAPI response (`cpanelresult -> result`).
     *
     * @return array{ok:bool,data:mixed,errors:array<int,string>,raw:array<string,mixed>}
     */
    private function callUapi(string $module, string $func, array $args = []): array
    {
        $raw = $this->normalizeRaw($this->cpanel->uapi($module, $func, $args));
        $result = $raw['cpanelresult']['result'] ?? $raw['result'] ?? $raw;
        if (!is_array($result)) {
            return ['ok' => false, 'data' => [], 'errors' => ['Invalid LiveAPI UAPI response'], 'raw' => $raw];
        }
        $status = (int)($result['status'] ?? 0) === 1;
        $errors = [];
        if (!empty($result['errors']) && is_array($result['errors'])) {
            foreach ($result['errors'] as $err) {
                $errors[] = is_string($err) ? $err : (string)json_encode($err);
            }
        }
        return [
            'ok' => $status,
            'data' => $result['data'] ?? [],
            'errors' => $errors,
            'raw' => $raw,
        ];
    }

    /**
     * Unwraps cPanel LiveAPI API 2 response (`cpanelresult`).
     *
     * @return array{ok:bool,data:mixed,errors:array<int,string>,raw:array<string,mixed>}
     */
    private function callApi2(string $module, string $func, array $args = []): array
    {
        $raw = $this->normalizeRaw($this->cpanel->api2($module, $func, $args));
        $root = $raw['cpanelresult'] ?? $raw;
        if (!is_array($root)) {
            return ['ok' => false, 'data' => [], 'errors' => ['Invalid LiveAPI API2 response'], 'raw' => $raw];
        }
        $eventResult = (int)($root['event']['result'] ?? 0);
        $data = $root['data'] ?? [];
        $errors = [];
        if (!empty($root['error'])) {
            $errors[] = (string)$root['error'];
        }
        $ok = ($eventResult === 1) && empty($errors);
        return ['ok' => $ok, 'data' => $data, 'errors' => $errors, 'raw' => $raw];
    }

    public function listDomains(): array
    {
        if ($this->cachedDomains !== null) {
            return $this->cachedDomains;
        }
        $items = [];
        $byDomain = [];

        $res = $this->callUapi('DomainInfo', 'domains_data', ['format' => 'list']);
        if ($res['ok'] && is_array($res['data'])) {
            foreach ($res['data'] as $entry) {
                if (!is_array($entry) || empty($entry['domain'])) {
                    continue;
                }
                $dom = strtolower(trim((string)$entry['domain']));
                if (!bimi_valid_domain($dom)) {
                    continue;
                }
                $byDomain[$dom] = [
                    'domain' => $dom,
                    'user' => (string)($entry['user'] ?? $this->user),
                    'type' => (string)($entry['type'] ?? 'domain'),
                    'docroot' => (string)($entry['documentroot'] ?? $entry['docroot'] ?? ''),
                ];
            }
        }

        // Fallback if domains_data is unavailable or incomplete
        if (empty($byDomain)) {
            $listRes = $this->callUapi('DomainInfo', 'list_domains');
            $docRoots = $this->getDocrootsMap();
            if ($listRes['ok'] && is_array($listRes['data'])) {
                $d = $listRes['data'];
                foreach (['main_domain' => 'main_domain', 'addon_domains' => 'addon_domain', 'parked_domains' => 'parked_domain', 'sub_domains' => 'sub_domain'] as $key => $typeLabel) {
                    if (empty($d[$key])) {
                        continue;
                    }
                    $vals = is_string($d[$key]) ? [$d[$key]] : (is_array($d[$key]) ? $d[$key] : []);
                    foreach ($vals as $entry) {
                        $dom = is_string($entry) ? $entry : (is_array($entry) ? (string)($entry['domain'] ?? '') : '');
                        $dom = strtolower(trim($dom));
                        if ($dom !== '' && bimi_valid_domain($dom) && !isset($byDomain[$dom])) {
                            $byDomain[$dom] = [
                                'domain' => $dom,
                                'user' => $this->user,
                                'type' => $typeLabel,
                                'docroot' => $docRoots[$dom] ?? '',
                            ];
                        }
                    }
                }
            }
        }

        foreach ($byDomain as $entry) {
            $items[] = $entry;
        }
        usort($items, static function (array $a, array $b): int {
            return strcmp($a['domain'], $b['domain']);
        });
        $this->cachedDomains = $items;
        return $items;
    }

    private function getDocrootsMap(): array
    {
        $map = [];
        $res = $this->callUapi('DomainLookup', 'getdocroots');
        if ($res['ok'] && is_array($res['data'])) {
            foreach ($res['data'] as $row) {
                if (is_array($row) && !empty($row['domain'])) {
                    $map[strtolower((string)$row['domain'])] = (string)($row['docroot'] ?? '');
                }
            }
        }
        return $map;
    }

    public function getDomainInfo(string $domain): ?array
    {
        $domain = strtolower(trim($domain));
        foreach ($this->listDomains() as $item) {
            if ($item['domain'] === $domain) {
                return $item;
            }
        }
        return null;
    }

    public function parseLocalZone(string $domain): array
    {
        if ($this->getDomainInfo($domain) === null) {
            return ['ok' => false, 'zone' => '', 'subprefix' => '', 'serial' => '', 'records' => [], 'error' => 'Domain outside account scope'];
        }
        $candidates = DnsZoneHelper::candidateZones($domain);
        $lastError = 'No local DNS zone found';

        foreach ($candidates as $cand) {
            $res = $this->callUapi('DNS', 'parse_zone', ['zone' => $cand['zone']]);
            if ($res['ok'] && is_array($res['data'])) {
                $norm = DnsZoneHelper::normalizeParsedZoneRows($res['data'], $cand['zone']);
                return [
                    'ok' => true,
                    'zone' => $cand['zone'],
                    'subprefix' => $cand['subprefix'],
                    'serial' => $norm['serial'],
                    'records' => $norm['records'],
                    'error' => '',
                ];
            }
            if (!empty($res['errors'])) {
                $lastError = implode('; ', $res['errors']);
            }
            // Fallback for older cPanel versions without DNS::parse_zone
            $legacy = $this->callApi2('ZoneEdit', 'fetchzone', ['domain' => $cand['zone']]);
            if ($legacy['ok'] && is_array($legacy['data'])) {
                $rows = $legacy['data'][0]['record'] ?? $legacy['data'];
                if (is_array($rows) && !empty($rows)) {
                    $norm = DnsZoneHelper::normalizeLegacyZoneRows($rows, $cand['zone']);
                    return [
                        'ok' => true,
                        'zone' => $cand['zone'],
                        'subprefix' => $cand['subprefix'],
                        'serial' => $norm['serial'],
                        'records' => $norm['records'],
                        'error' => '',
                    ];
                }
            }
        }

        return ['ok' => false, 'zone' => '', 'subprefix' => '', 'serial' => '', 'records' => [], 'error' => $lastError];
    }

    public function upsertBimiTxtRecord(string $domain, string $selector, string $txtValue, int $ttl = 3600): array
    {
        $domain = strtolower(trim($domain));
        $selector = strtolower(trim($selector));
        if ($this->getDomainInfo($domain) === null) {
            return ['ok' => false, 'action' => 'error', 'message' => 'Domain outside account scope.'];
        }
        if (!bimi_valid_selector($selector)) {
            return ['ok' => false, 'action' => 'error', 'message' => 'Invalid selector.'];
        }

        $parsed = $this->parseLocalZone($domain);
        if (!$parsed['ok']) {
            return ['ok' => false, 'action' => 'error', 'message' => 'Local cPanel DNS zone unavailable: ' . $parsed['error']];
        }

        $zone = $parsed['zone'];
        $relDname = DnsZoneHelper::relativeBimiDname($selector, $parsed['subprefix']);
        $targetFqdn = $selector . '._bimi.' . $domain;
        DnsZoneHelper::assertBimiWriteAllowed($targetFqdn, 'TXT');

        $matchingIndices = [];
        foreach ($parsed['records'] as $rec) {
            if ($rec['record_type'] === 'TXT'
                && $rec['fqdn'] === $targetFqdn
                && $rec['line_index'] >= 0
                && DnsZoneHelper::isBimiTxtRecord((string)($rec['value'] ?? ''))
            ) {
                $matchingIndices[] = $rec['line_index'];
            }
        }

        $ttl = max(60, min(86400, $ttl));
        $payload = ['zone' => $zone];
        if ($parsed['serial'] !== '') {
            $payload['serial'] = $parsed['serial'];
        }

        if (!empty($matchingIndices)) {
            $editIdx = $matchingIndices[0];
            $payload['edit'] = json_encode([
                'line_index' => $editIdx,
                'dname' => $relDname,
                'ttl' => $ttl,
                'record_type' => 'TXT',
                'data' => [$txtValue],
            ]);
            if (count($matchingIndices) > 1) {
                $payload['remove'] = array_slice($matchingIndices, 1);
            }
            $action = 'updated';
        } else {
            $payload['add'] = json_encode([
                'dname' => $relDname,
                'ttl' => $ttl,
                'record_type' => 'TXT',
                'data' => [$txtValue],
            ]);
            $action = 'created';
        }

        $res = $this->callUapi('DNS', 'mass_edit_zone', $payload);
        if ($res['ok']) {
            return ['ok' => true, 'action' => $action, 'message' => 'Local DNS zone updated (' . $targetFqdn . ').'];
        }

        // Fallback to legacy ZoneEdit API2 ONLY when DNS::mass_edit_zone itself is unavailable/unsupported
        $errText = implode('; ', $res['errors']);
        if (self::isUnsupportedMassEditError($errText)) {
            $legacyRes = $this->legacyZoneEditUpsert($zone, $relDname, $targetFqdn, $txtValue, $ttl);
            if ($legacyRes !== null) {
                return $legacyRes;
            }
        }

        return ['ok' => false, 'action' => 'error', 'message' => 'cPanel DNS update failed: ' . ($errText !== '' ? $errText : 'Unknown error')];
    }

    public function deleteBimiTxtRecord(string $domain, string $selector): array
    {
        $domain = strtolower(trim($domain));
        $selector = strtolower(trim($selector));
        if ($this->getDomainInfo($domain) === null) {
            return ['ok' => false, 'message' => 'Domain outside account scope.'];
        }
        $parsed = $this->parseLocalZone($domain);
        if (!$parsed['ok']) {
            return ['ok' => false, 'message' => 'Local DNS zone unavailable: ' . $parsed['error']];
        }
        $targetFqdn = $selector . '._bimi.' . $domain;
        DnsZoneHelper::assertBimiWriteAllowed($targetFqdn, 'TXT');

        $removeIndices = [];
        foreach ($parsed['records'] as $rec) {
            if ($rec['record_type'] === 'TXT'
                && $rec['fqdn'] === $targetFqdn
                && $rec['line_index'] >= 0
                && DnsZoneHelper::isBimiTxtRecord((string)($rec['value'] ?? ''))
            ) {
                $removeIndices[] = $rec['line_index'];
            }
        }
        if (empty($removeIndices)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found in local DNS zone (' . $targetFqdn . ').'];
        }

        $payload = [
            'zone' => $parsed['zone'],
            'remove' => $removeIndices,
        ];
        if ($parsed['serial'] !== '') {
            $payload['serial'] = $parsed['serial'];
        }
        $res = $this->callUapi('DNS', 'mass_edit_zone', $payload);
        if ($res['ok']) {
            return ['ok' => true, 'message' => 'Deleted BIMI TXT record (' . $targetFqdn . ').'];
        }

        $errText = implode('; ', $res['errors']);
        if (self::isUnsupportedMassEditError($errText)) {
            $legacyRes = $this->legacyZoneEditDelete($parsed['zone'], $targetFqdn);
            if ($legacyRes !== null) {
                return $legacyRes;
            }
        }

        return ['ok' => false, 'message' => 'Failed to delete BIMI TXT record: ' . ($errText !== '' ? $errText : 'Unknown error')];
    }

    private static function isUnsupportedMassEditError(string $errText): bool
    {
        if ($errText === '') {
            return false;
        }
        return (bool)preg_match('/(?:unknown\s+(?:module|function|command)|failed\s+to\s+load\s+module|does\s+not\s+exist|not\s+supported)/i', $errText)
            && stripos($errText, 'serial') === false
            && stripos($errText, 'permission') === false;
    }

    /**
     * Controlled legacy ZoneEdit API2 upsert using ZoneEdit::fetchzone line numbers.
     */
    private function legacyZoneEditUpsert(string $zone, string $relDname, string $targetFqdn, string $txtValue, int $ttl): ?array
    {
        $fetch = $this->callApi2('ZoneEdit', 'fetchzone', ['domain' => $zone]);
        if (!$fetch['ok'] || !is_array($fetch['data'])) {
            return null;
        }
        $rows = $fetch['data'][0]['record'] ?? $fetch['data'];
        if (!is_array($rows)) {
            return null;
        }
        $norm = DnsZoneHelper::normalizeLegacyZoneRows($rows, $zone);
        $bimiLines = [];
        foreach ($norm['records'] as $rec) {
            if ($rec['record_type'] === 'TXT'
                && $rec['fqdn'] === $targetFqdn
                && $rec['line_index'] > 0
                && DnsZoneHelper::isBimiTxtRecord((string)($rec['value'] ?? ''))
            ) {
                $bimiLines[] = $rec['line_index'];
            }
        }

        if (!empty($bimiLines)) {
            $editLine = $bimiLines[0];
            $editRes = $this->callApi2('ZoneEdit', 'edit_zone_record', [
                'domain' => $zone,
                'line' => $editLine,
                'name' => $relDname,
                'type' => 'TXT',
                'txtdata' => $txtValue,
                'ttl' => $ttl,
                'class' => 'IN',
            ]);
            $first = $editRes['data'][0]['result'] ?? $editRes['data'][0] ?? [];
            $ok = $editRes['ok'] && (!is_array($first) || !array_key_exists('status', $first) || (int)$first['status'] === 1);
            if (!$ok) {
                return ['ok' => false, 'action' => 'error', 'message' => 'Legacy ZoneEdit update failed.'];
            }
            $dups = array_slice($bimiLines, 1);
            rsort($dups);
            foreach ($dups as $dupLine) {
                $this->callApi2('ZoneEdit', 'remove_zone_record', ['domain' => $zone, 'line' => $dupLine]);
            }
            return ['ok' => true, 'action' => 'updated', 'message' => 'Local DNS zone updated via ZoneEdit (' . $targetFqdn . ').'];
        }

        $api2Res = $this->callApi2('ZoneEdit', 'add_zone_record', [
            'domain' => $zone,
            'name' => $relDname,
            'type' => 'TXT',
            'txtdata' => $txtValue,
            'ttl' => $ttl,
            'class' => 'IN',
        ]);
        $first = $api2Res['data'][0]['result'] ?? [];
        if (is_array($first) && (string)($first['status'] ?? '0') === '1') {
            return ['ok' => true, 'action' => 'created', 'message' => 'Local DNS zone updated via ZoneEdit (' . $targetFqdn . ').'];
        }
        return null;
    }

    private function legacyZoneEditDelete(string $zone, string $targetFqdn): ?array
    {
        $fetch = $this->callApi2('ZoneEdit', 'fetchzone', ['domain' => $zone]);
        if (!$fetch['ok'] || !is_array($fetch['data'])) {
            return null;
        }
        $rows = $fetch['data'][0]['record'] ?? $fetch['data'];
        if (!is_array($rows)) {
            return null;
        }
        $norm = DnsZoneHelper::normalizeLegacyZoneRows($rows, $zone);
        $bimiLines = [];
        foreach ($norm['records'] as $rec) {
            if ($rec['record_type'] === 'TXT'
                && $rec['fqdn'] === $targetFqdn
                && $rec['line_index'] > 0
                && DnsZoneHelper::isBimiTxtRecord((string)($rec['value'] ?? ''))
            ) {
                $bimiLines[] = $rec['line_index'];
            }
        }
        if (empty($bimiLines)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found in legacy ZoneEdit (' . $targetFqdn . ').'];
        }
        rsort($bimiLines);
        foreach ($bimiLines as $line) {
            $rm = $this->callApi2('ZoneEdit', 'remove_zone_record', ['domain' => $zone, 'line' => $line]);
            if (!$rm['ok']) {
                return ['ok' => false, 'message' => 'Legacy ZoneEdit removal failed at line ' . $line . '.'];
            }
        }
        return ['ok' => true, 'message' => 'Deleted BIMI TXT record via ZoneEdit (' . $targetFqdn . ').'];
    }

    public function saveLogoFile(string $domain, string $relativeDir, string $filename, string $svgContent): array
    {
        $info = $this->getDomainInfo($domain);
        if ($info === null || $info['docroot'] === '') {
            return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Domain document root could not be resolved.'];
        }

        return bimi_save_docroot_svg(
            $info['domain'],
            $info['docroot'],
            $relativeDir,
            $filename,
            $svgContent,
            function (string $parentDir, string $segment): array {
                return $this->callApi2('Fileman', 'mkdir', [
                    'path' => $parentDir,
                    'name' => $segment,
                    'permissions' => '0755',
                ]);
            },
            function (string $dir, string $file, string $content): array {
                return $this->callUapi('Fileman', 'save_file_content', [
                    'dir' => $dir,
                    'file' => $file,
                    'content' => $content,
                    'from_charset' => 'UTF-8',
                    'to_charset' => 'UTF-8',
                    'fallback' => 1,
                ]);
            }
        );
    }
}
