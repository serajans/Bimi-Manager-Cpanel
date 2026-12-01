<?php
declare(strict_types=1);

class WhmAdapter implements AdapterInterface
{
    private const WHMAPI1 = '/usr/local/cpanel/bin/whmapi1';
    private const UAPI = '/usr/local/cpanel/bin/uapi';
    private const CPAPI2 = '/usr/local/cpanel/bin/cpapi2';

    /** @var callable|null */
    private $runner;
    /** @var array<int, array{domain:string,user:string,type:string,docroot:string}>|null */
    private ?array $cachedDomains = null;
    private string $operator;

    /**
     * @param callable|null $runner Optional test runner: fn(string $cmd, ?string $stdin): array{code:int,stdout:string,stderr:string}
     */
    public function __construct(?callable $runner = null, string $operator = 'root')
    {
        $this->runner = $runner;
        $this->operator = $operator;
    }

    public function getMode(): string
    {
        return 'whm';
    }

    public function getOperatorName(): string
    {
        return $this->operator;
    }

    public function getLocale(): string
    {
        return '';
    }

    /**
     * Executes a cPanel/WHM CLI binary safely using proc_open (no shell interpolation for payloads).
     *
     * @param array<int,string> $cmdArgs
     * @return array{code:int,stdout:string,stderr:string}
     */
    private function execBin(string $bin, array $cmdArgs, ?string $stdin = null): array
    {
        if ($this->runner !== null) {
            return ($this->runner)($bin, $cmdArgs, $stdin);
        }
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $cmd = array_merge([$bin], $cmdArgs);
        $proc = @proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            return ['code' => 1, 'stdout' => '', 'stderr' => 'Failed to execute ' . $bin];
        }
        if ($stdin !== null) {
            fwrite($pipes[0], $stdin);
        }
        fclose($pipes[0]);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        return [
            'code' => (int)$code,
            'stdout' => is_string($stdout) ? $stdout : '',
            'stderr' => is_string($stderr) ? $stderr : '',
        ];
    }

    /**
     * Runs WHM API 1 command via CLI (`whmapi1 --output=json ...`).
     *
     * @return array{ok:bool,data:array<string,mixed>,reason:string}
     */
    public function callWhmApi(string $func, array $params = [], bool $useJsonStdin = false): array
    {
        if (!preg_match('/^[a-z0-9_]+$/i', $func)) {
            return ['ok' => false, 'data' => [], 'reason' => 'Invalid WHM API function name'];
        }
        $args = ['--output=json'];
        $stdin = null;
        if ($useJsonStdin) {
            $args[] = '--input=json';
            $args[] = $func;
            $stdin = (string)json_encode($params);
        } else {
            $args[] = $func;
            foreach ($params as $k => $v) {
                $keyStr = (string)$k;
                if (!preg_match('/^[a-z0-9_.-]+$/i', $keyStr)) {
                    return ['ok' => false, 'data' => [], 'reason' => 'Invalid WHM API parameter key'];
                }
                if (is_array($v)) {
                    foreach ($v as $item) {
                        $args[] = $keyStr . '=' . (string)$item;
                    }
                } else {
                    $args[] = $keyStr . '=' . (string)$v;
                }
            }
        }

        $res = $this->execBin(self::WHMAPI1, $args, $stdin);
        $decoded = json_decode($res['stdout'], true);
        if (!is_array($decoded)) {
            return ['ok' => false, 'data' => [], 'reason' => $res['stderr'] !== '' ? $res['stderr'] : 'Invalid whmapi1 JSON output'];
        }
        $meta = $decoded['metadata'] ?? [];
        $ok = (int)($meta['result'] ?? 0) === 1;
        $reason = (string)($meta['reason'] ?? '');
        $data = isset($decoded['data']) && is_array($decoded['data']) ? $decoded['data'] : [];
        return ['ok' => $ok, 'data' => $data, 'reason' => $reason];
    }

    private static function isValidCpanelUser(string $user): bool
    {
        return (bool)preg_match('/^[a-z0-9][a-z0-9_-]{0,31}$/', $user);
    }

    /**
     * Runs a cPanel UAPI call for a specific account via CLI (`uapi --user=<user> --input=json --output=json`).
     *
     * @return array{ok:bool,data:mixed,errors:array<int,string>}
     */
    private function callUserUapi(string $user, string $module, string $func, array $params = []): array
    {
        if (!self::isValidCpanelUser($user)) {
            return ['ok' => false, 'data' => [], 'errors' => ['Invalid cPanel username']];
        }
        $args = ['--input=json', '--output=json', '--user=' . $user, $module, $func];
        $stdin = (string)json_encode($params);
        $res = $this->execBin(self::UAPI, $args, $stdin);
        $decoded = json_decode($res['stdout'], true);
        $result = $decoded['result'] ?? $decoded ?? [];
        if (!is_array($result)) {
            return ['ok' => false, 'data' => [], 'errors' => [$res['stderr'] !== '' ? $res['stderr'] : 'Invalid UAPI JSON output']];
        }
        $ok = (int)($result['status'] ?? 0) === 1;
        $errors = [];
        if (!empty($result['errors']) && is_array($result['errors'])) {
            foreach ($result['errors'] as $e) {
                $errors[] = is_string($e) ? $e : (string)json_encode($e);
            }
        }
        return ['ok' => $ok, 'data' => $result['data'] ?? [], 'errors' => $errors];
    }

    /**
     * Runs a cPanel API 2 call for a specific account via CLI (`cpapi2 --user=<user> --output=json`).
     *
     * @return array{ok:bool,data:mixed,errors:array<int,string>}
     */
    private function callUserApi2(string $user, string $module, string $func, array $params = []): array
    {
        if (!self::isValidCpanelUser($user)) {
            return ['ok' => false, 'data' => [], 'errors' => ['Invalid cPanel username']];
        }
        $args = ['--output=json', '--user=' . $user, $module, $func];
        foreach ($params as $k => $v) {
            $args[] = $k . '=' . (string)$v;
        }
        $res = $this->execBin(self::CPAPI2, $args, null);
        $decoded = json_decode($res['stdout'], true);
        $root = $decoded['cpanelresult'] ?? $decoded ?? [];
        if (!is_array($root)) {
            return ['ok' => false, 'data' => [], 'errors' => [$res['stderr'] !== '' ? $res['stderr'] : 'Invalid cpapi2 output']];
        }
        $ok = (int)($root['event']['result'] ?? 0) === 1 && empty($root['error']);
        $errors = !empty($root['error']) ? [(string)$root['error']] : [];
        return ['ok' => $ok, 'data' => $root['data'] ?? [], 'errors' => $errors];
    }

    public function listDomains(): array
    {
        if ($this->cachedDomains !== null) {
            return $this->cachedDomains;
        }
        $byDomain = [];
        $res = $this->callWhmApi('get_domain_info');
        if ($res['ok'] && isset($res['data']['domains']) && is_array($res['data']['domains'])) {
            foreach ($res['data']['domains'] as $entry) {
                if (!is_array($entry) || empty($entry['domain'])) {
                    continue;
                }
                $dom = strtolower(trim((string)$entry['domain']));
                if (!bimi_valid_domain($dom)) {
                    continue;
                }
                $byDomain[$dom] = [
                    'domain' => $dom,
                    'user' => (string)($entry['user'] ?? ''),
                    'type' => (string)($entry['domain_type'] ?? 'domain'),
                    'docroot' => (string)($entry['docroot'] ?? ''),
                ];
            }
        }

        // Fallback if get_domain_info returned empty
        if (empty($byDomain)) {
            $accts = $this->callWhmApi('listaccts');
            if ($accts['ok'] && isset($accts['data']['acct']) && is_array($accts['data']['acct'])) {
                foreach ($accts['data']['acct'] as $acct) {
                    $dom = strtolower(trim((string)($acct['domain'] ?? '')));
                    $user = (string)($acct['user'] ?? '');
                    if ($dom !== '' && bimi_valid_domain($dom)) {
                        $homedir = rtrim((string)($acct['homedir'] ?? ''), '/');
                        $byDomain[$dom] = [
                            'domain' => $dom,
                            'user' => $user,
                            'type' => 'main',
                            'docroot' => $homedir !== '' ? ($homedir . '/public_html') : '',
                        ];
                    }
                }
            }
        }

        $items = array_values($byDomain);
        usort($items, static function (array $a, array $b): int {
            return strcmp($a['domain'], $b['domain']);
        });
        $this->cachedDomains = $items;
        return $items;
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
            return ['ok' => false, 'zone' => '', 'subprefix' => '', 'serial' => '', 'records' => [], 'error' => 'Domain not managed on server'];
        }
        $candidates = DnsZoneHelper::candidateZones($domain);
        $lastError = 'No local DNS zone found';

        foreach ($candidates as $cand) {
            $res = $this->callWhmApi('parse_dns_zone', ['zone' => $cand['zone']]);
            if ($res['ok'] && isset($res['data']['payload']) && is_array($res['data']['payload'])) {
                $norm = DnsZoneHelper::normalizeParsedZoneRows($res['data']['payload'], $cand['zone']);
                return [
                    'ok' => true,
                    'zone' => $cand['zone'],
                    'subprefix' => $cand['subprefix'],
                    'serial' => $norm['serial'],
                    'records' => $norm['records'],
                    'error' => '',
                ];
            }
            if ($res['reason'] !== '') {
                $lastError = $res['reason'];
            }
        }

        return ['ok' => false, 'zone' => '', 'subprefix' => '', 'serial' => '', 'records' => [], 'error' => $lastError];
    }

    public function upsertBimiTxtRecord(string $domain, string $selector, string $txtValue, int $ttl = 3600): array
    {
        $domain = strtolower(trim($domain));
        $selector = strtolower(trim($selector));
        if ($this->getDomainInfo($domain) === null) {
            return ['ok' => false, 'action' => 'error', 'message' => 'Domain not found on server.'];
        }
        if (!bimi_valid_selector($selector)) {
            return ['ok' => false, 'action' => 'error', 'message' => 'Invalid selector.'];
        }

        $parsed = $this->parseLocalZone($domain);
        if (!$parsed['ok']) {
            return ['ok' => false, 'action' => 'error', 'message' => 'Local WHM DNS zone unavailable: ' . $parsed['error']];
        }

        $zone = $parsed['zone'];
        $relDname = DnsZoneHelper::relativeBimiDname($selector, $parsed['subprefix']);
        $targetFqdn = $selector . '._bimi.' . $domain;
        DnsZoneHelper::assertBimiWriteAllowed($targetFqdn, 'TXT');

        $matchingIndices = [];
        foreach ($parsed['records'] as $rec) {
            if ($rec['record_type'] === 'TXT' && $rec['fqdn'] === $targetFqdn && $rec['line_index'] >= 0) {
                $matchingIndices[] = $rec['line_index'];
            }
        }

        $ttl = max(60, min(86400, $ttl));
        $payload = ['zone' => $zone];
        if ($parsed['serial'] !== '') {
            $payload['serial'] = $parsed['serial'];
        }

        if (!empty($matchingIndices)) {
            $payload['edit'] = [
                json_encode([
                    'line_index' => $matchingIndices[0],
                    'dname' => $relDname,
                    'ttl' => $ttl,
                    'record_type' => 'TXT',
                    'data' => [$txtValue],
                ]),
            ];
            if (count($matchingIndices) > 1) {
                $payload['remove'] = array_slice($matchingIndices, 1);
            }
            $action = 'updated';
        } else {
            $payload['add'] = [
                json_encode([
                    'dname' => $relDname,
                    'ttl' => $ttl,
                    'record_type' => 'TXT',
                    'data' => [$txtValue],
                ]),
            ];
            $action = 'created';
        }

        // Primary: official whmapi1 CLI key=value args passed safely via proc_open array (no shell)
        $res = $this->callWhmApi('mass_edit_dns_zone', $payload, false);
        if ($res['ok']) {
            return ['ok' => true, 'action' => $action, 'message' => 'WHM DNS zone updated (' . $targetFqdn . ').'];
        }

        // Fallback via --input=json stdin
        $jsonRes = $this->callWhmApi('mass_edit_dns_zone', $payload, true);
        if ($jsonRes['ok']) {
            return ['ok' => true, 'action' => $action, 'message' => 'WHM DNS zone updated (' . $targetFqdn . ').'];
        }

        return ['ok' => false, 'action' => 'error', 'message' => 'WHM DNS update failed: ' . ($res['reason'] ?: $jsonRes['reason'])];
    }

    public function deleteBimiTxtRecord(string $domain, string $selector): array
    {
        $domain = strtolower(trim($domain));
        $selector = strtolower(trim($selector));
        if ($this->getDomainInfo($domain) === null) {
            return ['ok' => false, 'message' => 'Domain not found on server.'];
        }
        $parsed = $this->parseLocalZone($domain);
        if (!$parsed['ok']) {
            return ['ok' => false, 'message' => 'Local WHM DNS zone unavailable: ' . $parsed['error']];
        }
        $targetFqdn = $selector . '._bimi.' . $domain;
        DnsZoneHelper::assertBimiWriteAllowed($targetFqdn, 'TXT');

        $removeIndices = [];
        foreach ($parsed['records'] as $rec) {
            if ($rec['record_type'] === 'TXT' && $rec['fqdn'] === $targetFqdn && $rec['line_index'] >= 0) {
                $removeIndices[] = $rec['line_index'];
            }
        }
        if (empty($removeIndices)) {
            return ['ok' => false, 'message' => 'No matching BIMI TXT record found (' . $targetFqdn . ').'];
        }

        $payload = [
            'zone' => $parsed['zone'],
            'remove' => $removeIndices,
        ];
        if ($parsed['serial'] !== '') {
            $payload['serial'] = $parsed['serial'];
        }
        $res = $this->callWhmApi('mass_edit_dns_zone', $payload, false);
        if (!$res['ok']) {
            $res = $this->callWhmApi('mass_edit_dns_zone', $payload, true);
        }
        if ($res['ok']) {
            return ['ok' => true, 'message' => 'Deleted BIMI TXT record (' . $targetFqdn . ').'];
        }
        return ['ok' => false, 'message' => 'Failed to delete BIMI TXT record: ' . $res['reason']];
    }

    public function saveLogoFile(string $domain, string $relativeDir, string $filename, string $svgContent): array
    {
        $info = $this->getDomainInfo($domain);
        if ($info === null || $info['docroot'] === '' || $info['user'] === '') {
            return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Domain owner or document root could not be resolved.'];
        }

        $user = $info['user'];
        if (!self::isValidCpanelUser($user)) {
            return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Invalid cPanel account owner.'];
        }

        $res = bimi_save_docroot_svg(
            $info['domain'],
            $info['docroot'],
            $relativeDir,
            $filename,
            $svgContent,
            function (string $parentDir, string $segment) use ($user): array {
                return $this->callUserApi2($user, 'Fileman', 'mkdir', [
                    'path' => $parentDir,
                    'name' => $segment,
                    'permissions' => '0755',
                ]);
            },
            function (string $dir, string $file, string $content) use ($user): array {
                return $this->callUserUapi($user, 'Fileman', 'save_file_content', [
                    'dir' => $dir,
                    'file' => $file,
                    'content' => $content,
                    'from_charset' => 'UTF-8',
                    'to_charset' => 'UTF-8',
                    'fallback' => 1,
                ]);
            }
        );

        if ($res['ok']) {
            $res['message'] = 'SVG logo saved inside account ' . $user . '.';
        }
        return $res;
    }

    /**
     * Reads per-account external DNS settings safely via user Fileman.
     */
    public function getAccountSettingsStore(string $user): ?SettingsStore
    {
        if (!self::isValidCpanelUser($user)) {
            return null;
        }
        $res = $this->callWhmApi('accountsummary', ['user' => $user]);
        $home = '';
        if ($res['ok'] && isset($res['data']['acct'][0]['homedir'])) {
            $home = (string)$res['data']['acct'][0]['homedir'];
        }
        if ($home === '') {
            $home = '/home/' . $user;
        }
        if (is_dir($home) && !is_link($home)) {
            return SettingsStore::forCpanelUser($home);
        }
        return null;
    }
}
