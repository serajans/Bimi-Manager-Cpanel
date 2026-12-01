<?php
declare(strict_types=1);

/**
 * Automated External DNS Provider synchronization (Cloudflare, Hetzner, DigitalOcean, Bunny.net, Custom Webhook).
 * Uses SSRF-hardened HTTPS transport (no redirects, private/reserved IP blocking, IP pinning)
 * and enforces DnsZoneHelper::assertBimiWriteAllowed().
 */
class ExternalDnsManager
{
    /** @var callable */
    private $httpFn;
    /** @var callable|null */
    private $resolver;

    /**
     * @param callable|null $httpFn Optional test transport: fn(string $method, string $url, array $headers, ?string $body): array{ok:bool,status:int,body:string,error:string}
     * @param callable|null $resolver Optional DNS resolver for webhook SSRF validation tests
     */
    public function __construct(?callable $httpFn = null, ?callable $resolver = null)
    {
        $this->resolver = $resolver;
        $this->httpFn = $httpFn ?? static function (string $method, string $url, array $headers, ?string $body) use ($resolver): array {
            return self::defaultHttp($method, $url, $headers, $body, $resolver);
        };
    }

    public function upsertBimiRecord(array $cfg, string $domain, string $selector, string $txtValue, int $ttl = 3600): array
    {
        $provider = (string)($cfg['provider'] ?? 'none');
        if ($provider === 'none' || $provider === '') {
            return ['ok' => false, 'message' => 'External DNS provider is not configured.'];
        }
        $domain = strtolower(rtrim(trim($domain), '.'));
        $selector = strtolower(trim($selector));
        $fqdn = $selector . '._bimi.' . $domain;
        DnsZoneHelper::assertBimiWriteAllowed($fqdn, 'TXT');

        switch ($provider) {
            case 'cloudflare':
                return $this->cloudflareUpsert($cfg, $domain, $fqdn, $txtValue, $ttl);
            case 'hetzner':
                return $this->hetznerUpsert($cfg, $domain, $fqdn, $txtValue, $ttl);
            case 'digitalocean':
                return $this->digitaloceanUpsert($cfg, $domain, $fqdn, $txtValue, $ttl);
            case 'bunny':
                return $this->bunnyUpsert($cfg, $domain, $fqdn, $txtValue, $ttl);
            case 'webhook':
                return $this->webhookCall($cfg, 'upsert', $domain, $selector, $fqdn, $txtValue, $ttl);
            default:
                return ['ok' => false, 'message' => 'Unsupported external DNS provider: ' . $provider];
        }
    }

    public function deleteBimiRecord(array $cfg, string $domain, string $selector): array
    {
        $provider = (string)($cfg['provider'] ?? 'none');
        if ($provider === 'none' || $provider === '') {
            return ['ok' => false, 'message' => 'External DNS provider is not configured.'];
        }
        $domain = strtolower(rtrim(trim($domain), '.'));
        $selector = strtolower(trim($selector));
        $fqdn = $selector . '._bimi.' . $domain;
        DnsZoneHelper::assertBimiWriteAllowed($fqdn, 'TXT');

        switch ($provider) {
            case 'cloudflare':
                return $this->cloudflareDelete($cfg, $domain, $fqdn);
            case 'hetzner':
                return $this->hetznerDelete($cfg, $domain, $fqdn);
            case 'digitalocean':
                return $this->digitaloceanDelete($cfg, $domain, $fqdn);
            case 'bunny':
                return $this->bunnyDelete($cfg, $domain, $fqdn);
            case 'webhook':
                return $this->webhookCall($cfg, 'delete', $domain, $selector, $fqdn, '', 3600);
            default:
                return ['ok' => false, 'message' => 'Unsupported external DNS provider: ' . $provider];
        }
    }

    private function cfHeaders(array $cfg): array
    {
        $token = trim((string)($cfg['api_token'] ?? ''));
        $email = trim((string)($cfg['email'] ?? ''));
        $headers = ['Content-Type: application/json'];
        if ($email !== '') {
            $headers[] = 'X-Auth-Email: ' . $email;
            $headers[] = 'X-Auth-Key: ' . $token;
        } else {
            $headers[] = 'Authorization: Bearer ' . $token;
        }
        return $headers;
    }

    private function findCloudflareZone(array $cfg, string $domain): ?array
    {
        $explicitId = trim((string)($cfg['zone_id'] ?? ''));
        $headers = $this->cfHeaders($cfg);
        if ($explicitId !== '') {
            $res = ($this->httpFn)('GET', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($explicitId), $headers, null);
            $json = json_decode($res['body'], true);
            if (!empty($json['success']) && !empty($json['result']['id'])) {
                return ['id' => (string)$json['result']['id'], 'name' => (string)$json['result']['name']];
            }
        }
        foreach (DnsZoneHelper::candidateZones($domain) as $cand) {
            $res = ($this->httpFn)('GET', 'https://api.cloudflare.com/client/v4/zones?name=' . rawurlencode($cand['zone']), $headers, null);
            $json = json_decode($res['body'], true);
            if (!empty($json['success']) && !empty($json['result'][0]['id'])) {
                return ['id' => (string)$json['result'][0]['id'], 'name' => (string)$json['result'][0]['name']];
            }
        }
        return null;
    }

    private function extractApiError(array $res, array $cfg, string $default): string
    {
        $json = json_decode((string)($res['body'] ?? ''), true);
        if (is_array($json)) {
            if (!empty($json['errors'][0]['message'])) {
                return self::sanitizeError((string)$json['errors'][0]['message'], $cfg);
            }
            if (!empty($json['message'])) {
                return self::sanitizeError((string)$json['message'], $cfg);
            }
            if (!empty($json['error']['message'])) {
                return self::sanitizeError((string)$json['error']['message'], $cfg);
            }
            if (!empty($json['error']) && is_string($json['error'])) {
                return self::sanitizeError($json['error'], $cfg);
            }
            if (!empty($json['Message'])) {
                return self::sanitizeError((string)$json['Message'], $cfg);
            }
        }
        $err = trim((string)($res['error'] ?? ''));
        if ($err !== '') {
            return self::sanitizeError($err, $cfg);
        }
        $status = (int)($res['status'] ?? 0);
        return $status > 0 ? ($default . ' (HTTP ' . $status . ')') : $default;
    }

    /**
     * Strictly verifies that a DNS record is TXT at the exact target name AND contains valid BIMI syntax.
     * Non-BIMI TXT records (e.g., verification tokens) are never touched or deleted.
     */
    private static function isMatchingBimiRecord(array $rec, string $expectedName, string $valueKey, ?int $numericTxtType = null): bool
    {
        if ($numericTxtType !== null) {
            if ((int)($rec['Type'] ?? -1) !== $numericTxtType) {
                return false;
            }
            $name = strtolower(rtrim((string)($rec['Name'] ?? ''), '.'));
        } else {
            if (strtoupper((string)($rec['type'] ?? 'TXT')) !== 'TXT') {
                return false;
            }
            $name = strtolower(rtrim((string)($rec['name'] ?? ''), '.'));
        }
        if ($name !== strtolower(rtrim($expectedName, '.'))) {
            return false;
        }
        return DnsZoneHelper::isBimiTxtRecord((string)($rec[$valueKey] ?? ''));
    }

    /**
     * @return array{ok:bool,records:array<int,array<string,mixed>>,error:string}
     */
    private function listCloudflareTxtRecords(string $zoneId, string $fqdn, array $headers, array $cfg): array
    {
        $all = [];
        for ($page = 1; $page <= 50; $page++) {
            $url = 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zoneId)
                . '/dns_records?type=TXT&name=' . rawurlencode($fqdn) . '&per_page=100&page=' . $page;
            $res = ($this->httpFn)('GET', $url, $headers, null);
            $json = json_decode((string)$res['body'], true);
            if (!$res['ok'] || !is_array($json) || empty($json['success'])) {
                return ['ok' => false, 'records' => [], 'error' => $this->extractApiError($res, $cfg, 'Cloudflare DNS list failed')];
            }
            $batch = is_array($json['result'] ?? null) ? $json['result'] : [];
            foreach ($batch as $rec) {
                if (is_array($rec)) {
                    $all[] = $rec;
                }
            }
            $totalPages = (int)($json['result_info']['total_pages'] ?? 1);
            if ($page >= max(1, $totalPages) || empty($batch)) {
                break;
            }
        }
        return ['ok' => true, 'records' => $all, 'error' => ''];
    }

    private function cloudflareUpsert(array $cfg, string $domain, string $fqdn, string $txtValue, int $ttl): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Cloudflare API token is missing.'];
        }
        $zone = $this->findCloudflareZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'Cloudflare zone not found for ' . $domain];
        }
        $headers = $this->cfHeaders($cfg);
        $listed = $this->listCloudflareTxtRecords($zone['id'], $fqdn, $headers, $cfg);
        if (!$listed['ok']) {
            return ['ok' => false, 'message' => 'Cloudflare lookup failed: ' . $listed['error']];
        }

        $existingIds = [];
        foreach ($listed['records'] as $rec) {
            if (!empty($rec['id']) && self::isMatchingBimiRecord($rec, $fqdn, 'content')) {
                $existingIds[] = (string)$rec['id'];
            }
        }

        $body = json_encode([
            'type' => 'TXT',
            'name' => $fqdn,
            'content' => $txtValue,
            'ttl' => max(60, $ttl),
        ]);

        if (!empty($existingIds)) {
            $res = ($this->httpFn)('PUT', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records/' . rawurlencode($existingIds[0]), $headers, $body);
        } else {
            $res = ($this->httpFn)('POST', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records', $headers, $body);
        }
        $json = json_decode((string)$res['body'], true);
        if ($res['ok'] && is_array($json) && !empty($json['success'])) {
            $dupsCleaned = 0;
            $dupErrors = 0;
            foreach (array_slice($existingIds, 1) as $dupId) {
                $del = ($this->httpFn)('DELETE', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records/' . rawurlencode($dupId), $headers, null);
                $dj = json_decode((string)$del['body'], true);
                if ($del['ok'] && is_array($dj) && !empty($dj['success'])) {
                    $dupsCleaned++;
                } else {
                    $dupErrors++;
                }
            }
            if ($dupErrors > 0) {
                return ['ok' => false, 'message' => 'Cloudflare BIMI TXT updated but failed to remove ' . $dupErrors . ' duplicate BIMI record(s).'];
            }
            $msg = 'Cloudflare BIMI TXT synced (' . $fqdn . ').';
            if ($dupsCleaned > 0) {
                $msg .= ' Removed ' . $dupsCleaned . ' duplicate record(s).';
            }
            return ['ok' => true, 'message' => $msg];
        }
        return ['ok' => false, 'message' => 'Cloudflare sync failed: ' . $this->extractApiError($res, $cfg, 'Cloudflare API error')];
    }

    private function cloudflareDelete(array $cfg, string $domain, string $fqdn): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Cloudflare API token is missing.'];
        }
        $zone = $this->findCloudflareZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'Cloudflare zone not found for ' . $domain];
        }
        $headers = $this->cfHeaders($cfg);
        $listed = $this->listCloudflareTxtRecords($zone['id'], $fqdn, $headers, $cfg);
        if (!$listed['ok']) {
            return ['ok' => false, 'message' => 'Cloudflare lookup failed: ' . $listed['error']];
        }

        $targetIds = [];
        foreach ($listed['records'] as $rec) {
            if (!empty($rec['id']) && self::isMatchingBimiRecord($rec, $fqdn, 'content')) {
                $targetIds[] = (string)$rec['id'];
            }
        }
        if (empty($targetIds)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found on Cloudflare.'];
        }

        $deleted = 0;
        foreach ($targetIds as $recId) {
            $del = ($this->httpFn)('DELETE', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records/' . rawurlencode($recId), $headers, null);
            $dj = json_decode((string)$del['body'], true);
            if (!$del['ok'] || !is_array($dj) || empty($dj['success'])) {
                return ['ok' => false, 'message' => 'Cloudflare delete failed: ' . $this->extractApiError($del, $cfg, 'Delete failed')];
            }
            $deleted++;
        }
        return ['ok' => true, 'message' => 'Deleted ' . $deleted . ' BIMI TXT record(s) from Cloudflare (' . $fqdn . ').'];
    }

    private function findHetznerZone(array $cfg, string $domain): ?array
    {
        $headers = ['Auth-API-Token: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        foreach (DnsZoneHelper::candidateZones($domain) as $cand) {
            $res = ($this->httpFn)('GET', 'https://dns.hetzner.com/api/v1/zones?name=' . rawurlencode($cand['zone']), $headers, null);
            $json = json_decode((string)$res['body'], true);
            if ($res['ok'] && !empty($json['zones'][0]['id'])) {
                return ['id' => (string)$json['zones'][0]['id'], 'name' => (string)$json['zones'][0]['name']];
            }
        }
        return null;
    }

    /**
     * @return array{ok:bool,records:array<int, array<string, mixed>>,error:string}
     */
    private function listHetznerRecords(string $zoneId, array $headers, array $cfg): array
    {
        $all = [];
        for ($page = 1; $page <= 50; $page++) {
            $url = 'https://dns.hetzner.com/api/v1/records?zone_id=' . rawurlencode($zoneId) . '&page=' . $page . '&per_page=100';
            $res = ($this->httpFn)('GET', $url, $headers, null);
            $json = json_decode((string)$res['body'], true);
            if (!$res['ok'] || !is_array($json)) {
                return ['ok' => false, 'records' => [], 'error' => $this->extractApiError($res, $cfg, 'Hetzner records lookup failed')];
            }
            $batch = is_array($json['records'] ?? null) ? $json['records'] : [];
            if (empty($batch)) {
                break;
            }
            foreach ($batch as $rec) {
                if (is_array($rec)) {
                    $all[] = $rec;
                }
            }
            $pagination = $json['meta']['pagination'] ?? null;
            if (is_array($pagination)) {
                $nextPage = $pagination['next_page'] ?? null;
                $lastPage = $pagination['last_page'] ?? null;
                if (is_numeric($nextPage) && (int)$nextPage > $page) {
                    $page = (int)$nextPage - 1;
                    continue;
                }
                if (is_numeric($lastPage) && $page < (int)$lastPage && $nextPage !== null) {
                    continue;
                }
                break;
            }
            if (count($batch) < 100) {
                break;
            }
        }
        return ['ok' => true, 'records' => $all, 'error' => ''];
    }

    private function hetznerUpsert(array $cfg, string $domain, string $fqdn, string $txtValue, int $ttl): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Hetzner API token is missing.'];
        }
        $zone = $this->findHetznerZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'Hetzner DNS zone not found for ' . $domain];
        }
        $headers = ['Auth-API-Token: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        $listed = $this->listHetznerRecords($zone['id'], $headers, $cfg);
        if (!$listed['ok']) {
            return ['ok' => false, 'message' => 'Hetzner lookup failed: ' . $listed['error']];
        }

        $relName = self::relativeToZone($fqdn, $zone['name']);
        $matchedIds = [];
        foreach ($listed['records'] as $rec) {
            if (!empty($rec['id']) && self::isMatchingBimiRecord($rec, $relName, 'value')) {
                $matchedIds[] = (string)$rec['id'];
            }
        }
        $body = json_encode([
            'zone_id' => $zone['id'],
            'type' => 'TXT',
            'name' => $relName,
            'value' => $txtValue,
            'ttl' => max(60, $ttl),
        ]);
        if (!empty($matchedIds)) {
            $res = ($this->httpFn)('PUT', 'https://dns.hetzner.com/api/v1/records/' . rawurlencode($matchedIds[0]), $headers, $body);
        } else {
            $res = ($this->httpFn)('POST', 'https://dns.hetzner.com/api/v1/records', $headers, $body);
        }
        $json = json_decode((string)$res['body'], true);
        if ($res['ok'] && (is_array($json) || trim((string)$res['body']) === '') && empty($json['error'])) {
            foreach (array_slice($matchedIds, 1) as $dupId) {
                $del = ($this->httpFn)('DELETE', 'https://dns.hetzner.com/api/v1/records/' . rawurlencode($dupId), $headers, null);
                if (!$del['ok']) {
                    return ['ok' => false, 'message' => 'Hetzner BIMI TXT updated but failed to remove duplicate record: ' . $this->extractApiError($del, $cfg, 'Delete failed')];
                }
            }
            return ['ok' => true, 'message' => 'Hetzner DNS BIMI TXT synced (' . $fqdn . ').'];
        }
        return ['ok' => false, 'message' => 'Hetzner sync failed: ' . $this->extractApiError($res, $cfg, 'Hetzner API error')];
    }

    private function hetznerDelete(array $cfg, string $domain, string $fqdn): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Hetzner API token is missing.'];
        }
        $zone = $this->findHetznerZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'Hetzner DNS zone not found for ' . $domain];
        }
        $headers = ['Auth-API-Token: ' . trim((string)$cfg['api_token'])];
        $listed = $this->listHetznerRecords($zone['id'], $headers, $cfg);
        if (!$listed['ok']) {
            return ['ok' => false, 'message' => 'Hetzner lookup failed: ' . $listed['error']];
        }

        $relName = self::relativeToZone($fqdn, $zone['name']);
        $targetIds = [];
        foreach ($listed['records'] as $rec) {
            if (!empty($rec['id']) && self::isMatchingBimiRecord($rec, $relName, 'value')) {
                $targetIds[] = (string)$rec['id'];
            }
        }
        if (empty($targetIds)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found on Hetzner DNS.'];
        }

        $deleted = 0;
        foreach ($targetIds as $recId) {
            $r = ($this->httpFn)('DELETE', 'https://dns.hetzner.com/api/v1/records/' . rawurlencode($recId), $headers, null);
            if (!$r['ok']) {
                return ['ok' => false, 'message' => 'Hetzner delete failed: ' . $this->extractApiError($r, $cfg, 'Delete failed')];
            }
            $deleted++;
        }
        return ['ok' => true, 'message' => 'Deleted ' . $deleted . ' BIMI TXT record(s) from Hetzner DNS (' . $fqdn . ').'];
    }

    private function findDoZone(array $cfg, string $domain): ?string
    {
        $headers = ['Authorization: Bearer ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        foreach (DnsZoneHelper::candidateZones($domain) as $cand) {
            $res = ($this->httpFn)('GET', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($cand['zone']), $headers, null);
            if ($res['ok']) {
                return $cand['zone'];
            }
        }
        return null;
    }

    /**
     * @return array{ok:bool,records:array<int, array<string, mixed>>,error:string}
     */
    private function listDigitalOceanTxtRecords(string $zone, string $fqdn, array $headers, array $cfg): array
    {
        $all = [];
        $url = 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone)
            . '/records?type=TXT&name=' . rawurlencode(rtrim($fqdn, '.')) . '&per_page=200';
        for ($pageCount = 0; $url !== '' && $pageCount < 50; $pageCount++) {
            $res = ($this->httpFn)('GET', $url, $headers, null);
            $json = json_decode((string)$res['body'], true);
            if (!$res['ok'] || !is_array($json)) {
                return ['ok' => false, 'records' => [], 'error' => $this->extractApiError($res, $cfg, 'DigitalOcean lookup failed')];
            }
            $batch = is_array($json['domain_records'] ?? null) ? $json['domain_records'] : [];
            foreach ($batch as $rec) {
                if (is_array($rec)) {
                    $all[] = $rec;
                }
            }
            $next = (string)($json['links']['pages']['next'] ?? '');
            $url = ($next !== '' && bimi_starts_with($next, 'https://api.digitalocean.com/')) ? $next : '';
        }
        return ['ok' => true, 'records' => $all, 'error' => ''];
    }

    private function digitaloceanUpsert(array $cfg, string $domain, string $fqdn, string $txtValue, int $ttl): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'DigitalOcean API token is missing.'];
        }
        $zone = $this->findDoZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'DigitalOcean zone not found for ' . $domain];
        }
        $headers = ['Authorization: Bearer ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        $listed = $this->listDigitalOceanTxtRecords($zone, $fqdn, $headers, $cfg);
        if (!$listed['ok']) {
            return ['ok' => false, 'message' => 'DigitalOcean lookup failed: ' . $listed['error']];
        }

        $relName = self::relativeToZone($fqdn, $zone);
        $matchedIds = [];
        foreach ($listed['records'] as $rec) {
            if (!empty($rec['id']) && self::isMatchingBimiRecord($rec, $relName, 'data')) {
                $matchedIds[] = (string)$rec['id'];
            }
        }
        $body = json_encode([
            'type' => 'TXT',
            'name' => $relName,
            'data' => $txtValue,
            'ttl' => max(30, $ttl),
        ]);
        if (!empty($matchedIds)) {
            $res = ($this->httpFn)('PUT', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone) . '/records/' . rawurlencode($matchedIds[0]), $headers, $body);
        } else {
            $res = ($this->httpFn)('POST', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone) . '/records', $headers, $body);
        }
        $json = json_decode((string)$res['body'], true);
        $doBodyTrim = trim((string)$res['body']);
        $doOk = $res['ok']
            && (!is_array($json) || (empty($json['message']) && empty($json['id'])))
            && (!empty($json['domain_record']['id']) || $doBodyTrim === '' || $doBodyTrim === '{}');
        if ($doOk) {
            foreach (array_slice($matchedIds, 1) as $dupId) {
                $del = ($this->httpFn)('DELETE', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone) . '/records/' . rawurlencode($dupId), $headers, null);
                if (!$del['ok']) {
                    return ['ok' => false, 'message' => 'DigitalOcean BIMI TXT updated but failed to remove duplicate record: ' . $this->extractApiError($del, $cfg, 'Delete failed')];
                }
            }
            return ['ok' => true, 'message' => 'DigitalOcean DNS BIMI TXT synced (' . $fqdn . ').'];
        }
        return ['ok' => false, 'message' => 'DigitalOcean sync failed: ' . $this->extractApiError($res, $cfg, 'DigitalOcean API error')];
    }

    private function digitaloceanDelete(array $cfg, string $domain, string $fqdn): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'DigitalOcean API token is missing.'];
        }
        $zone = $this->findDoZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'DigitalOcean zone not found for ' . $domain];
        }
        $headers = ['Authorization: Bearer ' . trim((string)$cfg['api_token'])];
        $listed = $this->listDigitalOceanTxtRecords($zone, $fqdn, $headers, $cfg);
        if (!$listed['ok']) {
            return ['ok' => false, 'message' => 'DigitalOcean lookup failed: ' . $listed['error']];
        }

        $relName = self::relativeToZone($fqdn, $zone);
        $targetIds = [];
        foreach ($listed['records'] as $rec) {
            if (!empty($rec['id']) && self::isMatchingBimiRecord($rec, $relName, 'data')) {
                $targetIds[] = (string)$rec['id'];
            }
        }
        if (empty($targetIds)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found on DigitalOcean DNS.'];
        }

        $deleted = 0;
        foreach ($targetIds as $recId) {
            $r = ($this->httpFn)('DELETE', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone) . '/records/' . rawurlencode($recId), $headers, null);
            if (!$r['ok']) {
                return ['ok' => false, 'message' => 'DigitalOcean delete failed: ' . $this->extractApiError($r, $cfg, 'Delete failed')];
            }
            $deleted++;
        }
        return ['ok' => true, 'message' => 'Deleted ' . $deleted . ' BIMI TXT record(s) from DigitalOcean DNS (' . $fqdn . ').'];
    }

    /**
     * Resolves a Bunny DNS zone and fetches its full record collection via GET /dnszone/{id}.
     *
     * @return array{ok:bool,zone:?array<string,mixed>,error:string}
     */
    private function findBunnyZone(array $cfg, string $domain): array
    {
        $headers = ['AccessKey: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        foreach (DnsZoneHelper::candidateZones($domain) as $cand) {
            $res = ($this->httpFn)('GET', 'https://api.bunny.net/dnszone?search=' . rawurlencode($cand['zone']), $headers, null);
            if (!$res['ok']) {
                return ['ok' => false, 'zone' => null, 'error' => $this->extractApiError($res, $cfg, 'Bunny zone search failed')];
            }
            $json = json_decode((string)$res['body'], true);
            foreach (($json['Items'] ?? []) as $item) {
                if (is_array($item) && strtolower((string)($item['Domain'] ?? '')) === $cand['zone'] && !empty($item['Id'])) {
                    $zoneId = (string)$item['Id'];
                    $fullRes = ($this->httpFn)('GET', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId), $headers, null);
                    if (!$fullRes['ok']) {
                        return ['ok' => false, 'zone' => null, 'error' => $this->extractApiError($fullRes, $cfg, 'Bunny zone record fetch failed')];
                    }
                    $fullJson = json_decode((string)$fullRes['body'], true);
                    if (!is_array($fullJson) || !array_key_exists('Records', $fullJson)) {
                        return ['ok' => false, 'zone' => null, 'error' => 'Bunny zone response missing Records list'];
                    }
                    return ['ok' => true, 'zone' => $fullJson, 'error' => ''];
                }
            }
        }
        return ['ok' => false, 'zone' => null, 'error' => 'Bunny DNS zone not found for ' . $domain];
    }

    private function bunnyUpsert(array $cfg, string $domain, string $fqdn, string $txtValue, int $ttl): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Bunny.net API key is missing.'];
        }
        $zoneLookup = $this->findBunnyZone($cfg, $domain);
        if (!$zoneLookup['ok'] || !is_array($zoneLookup['zone'])) {
            return ['ok' => false, 'message' => $zoneLookup['error']];
        }
        $zone = $zoneLookup['zone'];
        $headers = ['AccessKey: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        $zoneId = (string)$zone['Id'];
        $relName = self::relativeToZone($fqdn, strtolower((string)($zone['Domain'] ?? $domain)));
        $matchedIds = [];
        foreach (($zone['Records'] ?? []) as $rec) {
            if (is_array($rec) && !empty($rec['Id']) && self::isMatchingBimiRecord($rec, $relName, 'Value', 3)) {
                $matchedIds[] = (string)$rec['Id'];
            }
        }
        $payload = json_encode([
            'Type' => 3,
            'Name' => $relName,
            'Value' => $txtValue,
            'Ttl' => max(60, $ttl),
        ]);
        if (!empty($matchedIds)) {
            // Bunny update endpoint is POST /dnszone/{zoneId}/records/{recordId} -> 204 No Content
            $res = ($this->httpFn)('POST', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records/' . rawurlencode($matchedIds[0]), $headers, $payload);
        } else {
            // Bunny create endpoint is PUT /dnszone/{zoneId}/records -> 201 Created
            $res = ($this->httpFn)('PUT', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records', $headers, $payload);
        }
        if ($res['ok']) {
            foreach (array_slice($matchedIds, 1) as $dupId) {
                $del = ($this->httpFn)('DELETE', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records/' . rawurlencode($dupId), $headers, null);
                if (!$del['ok']) {
                    return ['ok' => false, 'message' => 'Bunny BIMI TXT updated but failed to remove duplicate record: ' . $this->extractApiError($del, $cfg, 'Delete failed')];
                }
            }
            return ['ok' => true, 'message' => 'Bunny DNS BIMI TXT synced (' . $fqdn . ').'];
        }
        return ['ok' => false, 'message' => 'Bunny DNS sync failed: ' . $this->extractApiError($res, $cfg, 'Bunny DNS API error')];
    }

    private function bunnyDelete(array $cfg, string $domain, string $fqdn): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Bunny.net API key is missing.'];
        }
        $zoneLookup = $this->findBunnyZone($cfg, $domain);
        if (!$zoneLookup['ok'] || !is_array($zoneLookup['zone'])) {
            return ['ok' => false, 'message' => $zoneLookup['error']];
        }
        $zone = $zoneLookup['zone'];
        $headers = ['AccessKey: ' . trim((string)$cfg['api_token'])];
        $zoneId = (string)$zone['Id'];
        $relName = self::relativeToZone($fqdn, strtolower((string)($zone['Domain'] ?? $domain)));
        $targetIds = [];
        foreach (($zone['Records'] ?? []) as $rec) {
            if (is_array($rec) && !empty($rec['Id']) && self::isMatchingBimiRecord($rec, $relName, 'Value', 3)) {
                $targetIds[] = (string)$rec['Id'];
            }
        }
        if (empty($targetIds)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found on Bunny DNS.'];
        }
        $deleted = 0;
        foreach ($targetIds as $recId) {
            $r = ($this->httpFn)('DELETE', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records/' . rawurlencode($recId), $headers, null);
            if (!$r['ok']) {
                return ['ok' => false, 'message' => 'Bunny DNS delete failed: ' . $this->extractApiError($r, $cfg, 'Delete failed')];
            }
            $deleted++;
        }
        return ['ok' => true, 'message' => 'Deleted ' . $deleted . ' BIMI TXT record(s) from Bunny DNS (' . $fqdn . ').'];
    }

    private function webhookCall(array $cfg, string $action, string $domain, string $selector, string $fqdn, string $txtValue, int $ttl): array
    {
        $url = trim((string)($cfg['webhook_url'] ?? ''));
        if (!bimi_valid_https_url($url)) {
            return ['ok' => false, 'message' => 'Webhook URL must be a valid HTTPS URL without embedded credentials.'];
        }
        // Explicit SSRF host/IP verification even before transport runs
        $host = (string)(parse_url($url, PHP_URL_HOST) ?? '');
        $resolved = bimi_resolve_safe_host($host, $this->resolver);
        if (!$resolved['ok']) {
            return ['ok' => false, 'message' => 'Webhook SSRF protection blocked target: ' . $resolved['error']];
        }

        $headers = ['Content-Type: application/json'];
        if (!empty($cfg['api_token'])) {
            $headers[] = 'Authorization: Bearer ' . trim((string)$cfg['api_token']);
        }
        $payload = json_encode([
            'action' => $action,
            'domain' => $domain,
            'selector' => $selector,
            'fqdn' => $fqdn,
            'record_type' => 'TXT',
            'value' => $txtValue,
            'ttl' => $ttl,
        ]);
        $res = ($this->httpFn)('POST', $url, $headers, $payload);
        $json = json_decode((string)$res['body'], true);
        $explicitFailure = is_array($json) && ((array_key_exists('ok', $json) && $json['ok'] === false) || (array_key_exists('success', $json) && $json['success'] === false));
        if ($res['ok'] && !$explicitFailure) {
            return ['ok' => true, 'message' => 'External DNS webhook executed (' . $action . ' ' . $fqdn . ').'];
        }
        return ['ok' => false, 'message' => 'Webhook failed: ' . $this->extractApiError($res, $cfg, 'Webhook returned an error')];
    }

    private static function relativeToZone(string $fqdn, string $zone): string
    {
        $suffix = '.' . $zone;
        if (substr($fqdn, -strlen($suffix)) === $suffix) {
            return substr($fqdn, 0, -strlen($suffix));
        }
        return $fqdn;
    }

    private static function sanitizeError(string $error, array $cfg): string
    {
        $token = trim((string)($cfg['api_token'] ?? ''));
        if ($token !== '') {
            $error = str_replace($token, '[REDACTED]', $error);
        }
        return $error;
    }

    public static function defaultHttp(string $method, string $url, array $headers, ?string $body, ?callable $resolver = null): array
    {
        // maxRedirects = 0: never forward API tokens or webhook payloads across redirects
        $res = bimi_http_request($method, $url, $headers, $body, 131072, 15, 0, $resolver);
        return [
            'ok' => $res['ok'],
            'status' => $res['status'],
            'body' => $res['body'],
            'error' => $res['error'],
        ];
    }
}
