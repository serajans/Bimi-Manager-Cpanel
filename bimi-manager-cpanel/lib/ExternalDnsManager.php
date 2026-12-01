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
        $listUrl = 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records?type=TXT&name=' . rawurlencode($fqdn) . '&per_page=100';
        $listRes = ($this->httpFn)('GET', $listUrl, $headers, null);
        $listJson = json_decode($listRes['body'], true);

        $existingIds = [];
        if (!empty($listJson['success']) && is_array($listJson['result'] ?? null)) {
            foreach ($listJson['result'] as $rec) {
                if (!empty($rec['id'])) {
                    $existingIds[] = (string)$rec['id'];
                }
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
        $json = json_decode($res['body'], true);
        if (!empty($json['success'])) {
            $dupsCleaned = 0;
            foreach (array_slice($existingIds, 1) as $dupId) {
                $del = ($this->httpFn)('DELETE', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records/' . rawurlencode($dupId), $headers, null);
                $dj = json_decode($del['body'], true);
                if (!empty($dj['success'])) {
                    $dupsCleaned++;
                }
            }
            $msg = 'Cloudflare BIMI TXT synced (' . $fqdn . ').';
            if ($dupsCleaned > 0) {
                $msg .= ' Removed ' . $dupsCleaned . ' duplicate record(s).';
            }
            return ['ok' => true, 'message' => $msg];
        }
        $err = $json['errors'][0]['message'] ?? ($res['error'] ?: 'Cloudflare API error');
        return ['ok' => false, 'message' => 'Cloudflare sync failed: ' . self::sanitizeError((string)$err, $cfg)];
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
        $listUrl = 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records?type=TXT&name=' . rawurlencode($fqdn) . '&per_page=100';
        $listJson = json_decode(($this->httpFn)('GET', $listUrl, $headers, null)['body'], true);
        $deleted = 0;
        foreach (($listJson['result'] ?? []) as $rec) {
            if (!empty($rec['id'])) {
                $del = ($this->httpFn)('DELETE', 'https://api.cloudflare.com/client/v4/zones/' . rawurlencode($zone['id']) . '/dns_records/' . rawurlencode((string)$rec['id']), $headers, null);
                $dj = json_decode($del['body'], true);
                if (!empty($dj['success'])) {
                    $deleted++;
                }
            }
        }
        return $deleted > 0
            ? ['ok' => true, 'message' => 'Deleted BIMI TXT record from Cloudflare (' . $fqdn . ').']
            : ['ok' => false, 'message' => 'No matching BIMI TXT record found on Cloudflare.'];
    }

    private function findHetznerZone(array $cfg, string $domain): ?array
    {
        $headers = ['Auth-API-Token: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        foreach (DnsZoneHelper::candidateZones($domain) as $cand) {
            $res = ($this->httpFn)('GET', 'https://dns.hetzner.com/api/v1/zones?name=' . rawurlencode($cand['zone']), $headers, null);
            $json = json_decode($res['body'], true);
            if (!empty($json['zones'][0]['id'])) {
                return ['id' => (string)$json['zones'][0]['id'], 'name' => (string)$json['zones'][0]['name']];
            }
        }
        return null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function listHetznerRecords(string $zoneId, array $headers): array
    {
        $all = [];
        for ($page = 1; $page <= 50; $page++) {
            $url = 'https://dns.hetzner.com/api/v1/records?zone_id=' . rawurlencode($zoneId) . '&page=' . $page . '&per_page=100';
            $res = ($this->httpFn)('GET', $url, $headers, null);
            $json = json_decode($res['body'], true);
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
        return $all;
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
        $relName = self::relativeToZone($fqdn, $zone['name']);
        $matchedIds = [];
        foreach ($this->listHetznerRecords($zone['id'], $headers) as $rec) {
            if (strtoupper((string)($rec['type'] ?? '')) === 'TXT' && strtolower((string)($rec['name'] ?? '')) === $relName && !empty($rec['id'])) {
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
        if ($res['ok']) {
            foreach (array_slice($matchedIds, 1) as $dupId) {
                ($this->httpFn)('DELETE', 'https://dns.hetzner.com/api/v1/records/' . rawurlencode($dupId), $headers, null);
            }
            return ['ok' => true, 'message' => 'Hetzner DNS BIMI TXT synced (' . $fqdn . ').'];
        }
        return ['ok' => false, 'message' => 'Hetzner sync failed: ' . self::sanitizeError((string)$res['error'], $cfg)];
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
        $relName = self::relativeToZone($fqdn, $zone['name']);
        $deleted = 0;
        foreach ($this->listHetznerRecords($zone['id'], $headers) as $rec) {
            if (strtoupper((string)($rec['type'] ?? '')) === 'TXT' && strtolower((string)($rec['name'] ?? '')) === $relName && !empty($rec['id'])) {
                $r = ($this->httpFn)('DELETE', 'https://dns.hetzner.com/api/v1/records/' . rawurlencode((string)$rec['id']), $headers, null);
                if ($r['ok']) {
                    $deleted++;
                }
            }
        }
        return $deleted > 0
            ? ['ok' => true, 'message' => 'Deleted BIMI TXT from Hetzner DNS (' . $fqdn . ').']
            : ['ok' => false, 'message' => 'No matching BIMI TXT record found on Hetzner DNS.'];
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
     * @return array<int, array<string, mixed>>
     */
    private function listDigitalOceanTxtRecords(string $zone, string $fqdn, array $headers): array
    {
        $all = [];
        $url = 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone)
            . '/records?type=TXT&name=' . rawurlencode(rtrim($fqdn, '.')) . '&per_page=200';
        for ($pageCount = 0; $url !== '' && $pageCount < 50; $pageCount++) {
            $res = ($this->httpFn)('GET', $url, $headers, null);
            $json = json_decode($res['body'], true);
            $batch = is_array($json['domain_records'] ?? null) ? $json['domain_records'] : [];
            foreach ($batch as $rec) {
                if (is_array($rec)) {
                    $all[] = $rec;
                }
            }
            $next = (string)($json['links']['pages']['next'] ?? '');
            $url = ($next !== '' && bimi_starts_with($next, 'https://api.digitalocean.com/')) ? $next : '';
        }
        return $all;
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
        $relName = self::relativeToZone($fqdn, $zone);
        $matchedIds = [];
        foreach ($this->listDigitalOceanTxtRecords($zone, $fqdn, $headers) as $rec) {
            if (strtolower((string)($rec['name'] ?? '')) === $relName && !empty($rec['id'])) {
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
        if ($res['ok']) {
            foreach (array_slice($matchedIds, 1) as $dupId) {
                ($this->httpFn)('DELETE', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone) . '/records/' . rawurlencode($dupId), $headers, null);
            }
            return ['ok' => true, 'message' => 'DigitalOcean DNS BIMI TXT synced (' . $fqdn . ').'];
        }
        return ['ok' => false, 'message' => 'DigitalOcean sync failed: ' . self::sanitizeError((string)$res['error'], $cfg)];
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
        $relName = self::relativeToZone($fqdn, $zone);
        $deleted = 0;
        foreach ($this->listDigitalOceanTxtRecords($zone, $fqdn, $headers) as $rec) {
            if (strtolower((string)($rec['name'] ?? '')) === $relName && !empty($rec['id'])) {
                $r = ($this->httpFn)('DELETE', 'https://api.digitalocean.com/v2/domains/' . rawurlencode($zone) . '/records/' . rawurlencode((string)$rec['id']), $headers, null);
                if ($r['ok']) {
                    $deleted++;
                }
            }
        }
        return $deleted > 0
            ? ['ok' => true, 'message' => 'Deleted BIMI TXT from DigitalOcean DNS (' . $fqdn . ').']
            : ['ok' => false, 'message' => 'No matching BIMI TXT record found on DigitalOcean DNS.'];
    }

    private function findBunnyZone(array $cfg, string $domain): ?array
    {
        $headers = ['AccessKey: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        foreach (DnsZoneHelper::candidateZones($domain) as $cand) {
            $res = ($this->httpFn)('GET', 'https://api.bunny.net/dnszone?search=' . rawurlencode($cand['zone']), $headers, null);
            $json = json_decode($res['body'], true);
            foreach (($json['Items'] ?? []) as $item) {
                if (strtolower((string)($item['Domain'] ?? '')) === $cand['zone']) {
                    return $item;
                }
            }
        }
        return null;
    }

    private function bunnyUpsert(array $cfg, string $domain, string $fqdn, string $txtValue, int $ttl): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Bunny.net API key is missing.'];
        }
        $zone = $this->findBunnyZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'Bunny DNS zone not found for ' . $domain];
        }
        $headers = ['AccessKey: ' . trim((string)$cfg['api_token']), 'Content-Type: application/json'];
        $zoneId = (string)$zone['Id'];
        $relName = self::relativeToZone($fqdn, strtolower((string)$zone['Domain']));
        $existingId = null;
        foreach (($zone['Records'] ?? []) as $rec) {
            if ((int)($rec['Type'] ?? -1) === 3 && strtolower((string)($rec['Name'] ?? '')) === $relName) {
                $existingId = (string)$rec['Id'];
                break;
            }
        }
        $payload = json_encode([
            'Type' => 3,
            'Name' => $relName,
            'Value' => $txtValue,
            'Ttl' => max(60, $ttl),
        ]);
        if ($existingId !== null) {
            $res = ($this->httpFn)('POST', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records/' . rawurlencode($existingId), $headers, $payload);
        } else {
            $res = ($this->httpFn)('PUT', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records', $headers, $payload);
        }
        return $res['ok']
            ? ['ok' => true, 'message' => 'Bunny DNS BIMI TXT synced (' . $fqdn . ').']
            : ['ok' => false, 'message' => 'Bunny DNS sync failed: ' . self::sanitizeError((string)$res['error'], $cfg)];
    }

    private function bunnyDelete(array $cfg, string $domain, string $fqdn): array
    {
        if (empty($cfg['api_token'])) {
            return ['ok' => false, 'message' => 'Bunny.net API key is missing.'];
        }
        $zone = $this->findBunnyZone($cfg, $domain);
        if ($zone === null) {
            return ['ok' => false, 'message' => 'Bunny DNS zone not found for ' . $domain];
        }
        $headers = ['AccessKey: ' . trim((string)$cfg['api_token'])];
        $zoneId = (string)$zone['Id'];
        $relName = self::relativeToZone($fqdn, strtolower((string)$zone['Domain']));
        $deleted = 0;
        foreach (($zone['Records'] ?? []) as $rec) {
            if ((int)($rec['Type'] ?? -1) === 3 && strtolower((string)($rec['Name'] ?? '')) === $relName && !empty($rec['Id'])) {
                $r = ($this->httpFn)('DELETE', 'https://api.bunny.net/dnszone/' . rawurlencode($zoneId) . '/records/' . rawurlencode((string)$rec['Id']), $headers, null);
                if ($r['ok']) {
                    $deleted++;
                }
            }
        }
        return $deleted > 0
            ? ['ok' => true, 'message' => 'Deleted BIMI TXT from Bunny DNS (' . $fqdn . ').']
            : ['ok' => false, 'message' => 'No matching BIMI TXT record found on Bunny DNS.'];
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
        return $res['ok']
            ? ['ok' => true, 'message' => 'External DNS webhook executed (' . $action . ' ' . $fqdn . ').']
            : ['ok' => false, 'message' => 'Webhook failed: ' . self::sanitizeError((string)$res['error'], $cfg)];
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
