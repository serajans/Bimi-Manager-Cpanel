<?php
declare(strict_types=1);

define('BIMI_MANAGER_VERSION', '1.2.1');

require_once __DIR__ . '/i18n.php';
require_once __DIR__ . '/PublicSuffixList.php';
require_once __DIR__ . '/X509Asn1Helper.php';
require_once __DIR__ . '/SettingsStore.php';
require_once __DIR__ . '/AdapterInterface.php';
require_once __DIR__ . '/DnsZoneHelper.php';
require_once __DIR__ . '/CpanelAdapter.php';
require_once __DIR__ . '/WhmAdapter.php';
require_once __DIR__ . '/DnsInspector.php';
require_once __DIR__ . '/SvgTinyPsValidator.php';
require_once __DIR__ . '/VmcValidator.php';
require_once __DIR__ . '/ExternalDnsManager.php';
require_once __DIR__ . '/UiRenderer.php';

function bimi_h($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function bimi_starts_with(string $haystack, string $needle): bool
{
    if ($needle === '') {
        return true;
    }
    return strncmp($haystack, $needle, strlen($needle)) === 0;
}

function bimi_istarts_with(string $haystack, string $needle): bool
{
    if ($needle === '') {
        return true;
    }
    return strncasecmp($haystack, $needle, strlen($needle)) === 0;
}

function bimi_is_list(array $arr): bool
{
    if (function_exists('array_is_list')) {
        return array_is_list($arr);
    }
    $i = 0;
    foreach ($arr as $k => $_) {
        if ($k !== $i++) {
            return false;
        }
    }
    return true;
}

function bimi_valid_domain(string $domain): bool
{
    $domain = strtolower(rtrim(trim($domain), '.'));
    if ($domain === '' || strlen($domain) > 253) {
        return false;
    }
    if (strpos($domain, '..') !== false) {
        return false;
    }
    return (bool)preg_match(
        '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$/i',
        $domain
    );
}

function bimi_valid_selector(string $selector): bool
{
    $selector = strtolower(trim($selector));
    if ($selector === '' || strlen($selector) > 63) {
        return false;
    }
    return (bool)preg_match('/^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$/', $selector);
}

function bimi_valid_https_url(string $url): bool
{
    $url = trim($url);
    if ($url === '' || strlen($url) > 2048 || preg_match('/[\r\n\s]/', $url)) {
        return false;
    }
    $parts = parse_url($url);
    if (!is_array($parts)) {
        return false;
    }
    $scheme = strtolower((string)($parts['scheme'] ?? ''));
    $host = (string)($parts['host'] ?? '');
    if ($scheme !== 'https' || $host === '') {
        return false;
    }
    if (!empty($parts['user']) || !empty($parts['pass'])) {
        return false;
    }
    if (isset($parts['port'])) {
        $port = (int)$parts['port'];
        $blockedPorts = [2077, 2078, 2079, 2080, 2082, 2083, 2086, 2087, 2095, 2096, 2375, 2376, 3306, 5432, 6379, 9200, 11211, 27017];
        if (($port < 1024 && $port !== 443) || in_array($port, $blockedPorts, true)) {
            return false;
        }
    }
    return filter_var($url, FILTER_VALIDATE_URL) !== false;
}

function bimi_sanitize_rel_dir(string $dir): ?string
{
    $dir = trim(str_replace('\\', '/', $dir));
    if ($dir === '') {
        return '';
    }
    $dir = trim($dir, '/');
    if ($dir === '') {
        return '';
    }
    $clean = [];
    foreach (explode('/', $dir) as $seg) {
        if ($seg === '' || $seg === '.' || $seg === '..') {
            return null;
        }
        if (!preg_match('/^[A-Za-z0-9._-]+$/', $seg)) {
            return null;
        }
        $clean[] = $seg;
    }
    return implode('/', $clean);
}

function bimi_sanitize_filename(string $name, string $default = 'logo.svg'): string
{
    $name = basename(str_replace('\\', '/', trim($name)));
    $name = preg_replace('/[^A-Za-z0-9._-]/', '_', $name);
    if (!is_string($name) || $name === '' || $name === '.' || $name === '..') {
        $name = $default;
    }
    if (strtolower(substr($name, -4)) !== '.svg') {
        $name .= '.svg';
    }
    return $name;
}

/**
 * Blocks loopback, RFC1918 private, CGNAT, link-local, metadata, multicast, ULA, and IPv4-mapped IPv6 addresses.
 */
function bimi_is_blocked_ip(string $ip): bool
{
    $ip = trim($ip, '[]');
    $packed = @inet_pton($ip);
    if ($packed === false) {
        return true;
    }

    // Extract embedded IPv4 if IPv4-mapped IPv6 (::ffff:0:0/96) or IPv4-compatible IPv6 (::0:0/96)
    if (strlen($packed) === 16) {
        $prefix = substr($packed, 0, 12);
        if ($prefix === str_repeat("\x00", 10) . "\xff\xff" || $prefix === str_repeat("\x00", 12)) {
            $v4 = @inet_ntop(substr($packed, 12, 4));
            if ($v4 === false) {
                return true;
            }
            $ip = $v4;
            $packed = @inet_pton($ip);
            if ($packed === false) {
                return true;
            }
        }
    }

    if (strlen($packed) === 4) {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return true;
        }
        $long = ip2long($ip);
        if ($long === false) {
            return true;
        }
        $extraBlocked = [
            ['0.0.0.0', '0.255.255.255'],       // "This" network
            ['100.64.0.0', '100.127.255.255'],  // CGNAT (RFC 6598)
            ['169.254.0.0', '169.254.255.255'], // Link-local & cloud metadata
            ['192.0.0.0', '192.0.0.255'],       // IETF protocol assignments
            ['192.0.2.0', '192.0.2.255'],       // TEST-NET-1
            ['198.18.0.0', '198.19.255.255'],   // Benchmarking
            ['198.51.100.0', '198.51.100.255'], // TEST-NET-2
            ['203.0.113.0', '203.0.113.255'],   // TEST-NET-3
            ['224.0.0.0', '255.255.255.255'],   // Multicast & reserved
        ];
        foreach ($extraBlocked as $range) {
            $start = sprintf('%u', ip2long($range[0]));
            $end = sprintf('%u', ip2long($range[1]));
            $cur = sprintf('%u', $long);
            if ((float)$cur >= (float)$start && (float)$cur <= (float)$end) {
                return true;
            }
        }
        return false;
    }

    // IPv6 checks (binary byte-level inspection handles all compressed notations)
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return true;
    }
    $firstByte = ord($packed[0]);
    $secondByte = ord($packed[1]);
    // ULA fc00::/7, multicast ff00::/8, link-local fe80::/10, site-local fec0::/10
    if (($firstByte & 0xFE) === 0xFC || $firstByte === 0xFF) {
        return true;
    }
    if ($firstByte === 0xFE && (($secondByte & 0xC0) === 0x80 || ($secondByte & 0xC0) === 0xC0)) {
        return true;
    }
    // Teredo (2001::/32), 6to4 (2002::/16), Documentation (2001:db8::/32), Discard (0100::/64)
    $prefix4 = substr($packed, 0, 4);
    if (substr($packed, 0, 2) === "\x20\x02"
        || $prefix4 === "\x20\x01\x00\x00"
        || $prefix4 === "\x20\x01\x0d\xb8"
        || substr($packed, 0, 8) === "\x01\x00\x00\x00\x00\x00\x00\x00"
    ) {
        return true;
    }
    // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
    if (substr($packed, 0, 12) === "\x00\x64\xff\x9b" . str_repeat("\x00", 8)) {
        $embeddedV4 = @inet_ntop(substr($packed, 12, 4));
        return $embeddedV4 === false || bimi_is_blocked_ip($embeddedV4);
    }
    return false;
}

/**
 * Resolves a hostname (or validates literal IP) and rejects if any resolved address is blocked.
 *
 * @return array{ok:bool,ips:array<int,string>,error:string}
 */
function bimi_resolve_safe_host(string $host, ?callable $resolver = null): array
{
    $cleanHost = strtolower(trim($host, '[]'));
    if ($cleanHost === '' || $cleanHost === 'localhost' || substr($cleanHost, -6) === '.local' || substr($cleanHost, -10) === '.localhost') {
        return ['ok' => false, 'ips' => [], 'error' => 'Target host is blocked'];
    }

    if (filter_var($cleanHost, FILTER_VALIDATE_IP)) {
        if (bimi_is_blocked_ip($cleanHost)) {
            return ['ok' => false, 'ips' => [], 'error' => 'Target IP is blocked'];
        }
        return ['ok' => true, 'ips' => [$cleanHost], 'error' => ''];
    }

    $ips = [];
    if ($resolver !== null) {
        $ips = (array)$resolver($cleanHost);
    } else {
        $recs = @dns_get_record($cleanHost, DNS_A | DNS_AAAA);
        if (is_array($recs)) {
            foreach ($recs as $r) {
                if (!empty($r['ip'])) {
                    $ips[] = (string)$r['ip'];
                } elseif (!empty($r['ipv6'])) {
                    $ips[] = (string)$r['ipv6'];
                }
            }
        }
        if (empty($ips)) {
            $v4 = @gethostbynamel($cleanHost);
            if (is_array($v4)) {
                $ips = $v4;
            }
        }
    }

    $ips = array_values(array_unique(array_filter($ips, static function ($ip): bool {
        return is_string($ip) && filter_var($ip, FILTER_VALIDATE_IP) !== false;
    })));

    if (empty($ips)) {
        return ['ok' => false, 'ips' => [], 'error' => 'Host could not be resolved: ' . $cleanHost];
    }

    foreach ($ips as $ip) {
        if (bimi_is_blocked_ip($ip)) {
            return ['ok' => false, 'ips' => [], 'error' => 'Resolved IP (' . $ip . ') is in a restricted/private range'];
        }
    }

    return ['ok' => true, 'ips' => $ips, 'error' => ''];
}

function bimi_resolve_redirect_url(string $baseUrl, string $location): string
{
    $location = trim($location);
    if ($location === '') {
        return '';
    }
    if (preg_match('#^https?://#i', $location)) {
        return $location;
    }
    $p = parse_url($baseUrl);
    if (!is_array($p) || empty($p['scheme']) || empty($p['host'])) {
        return '';
    }
    $origin = $p['scheme'] . '://' . $p['host'] . (isset($p['port']) ? ':' . $p['port'] : '');
    if (bimi_starts_with($location, '//')) {
        return $p['scheme'] . ':' . $location;
    }
    if ($location[0] === '/') {
        return $origin . $location;
    }
    $basePath = (string)($p['path'] ?? '/');
    $dir = rtrim(substr($basePath, 0, (int)strrpos($basePath, '/') + 1), '/');
    return $origin . $dir . '/' . $location;
}

/**
 * SSRF-hardened HTTPS client:
 * - Allows only HTTPS (no userinfo, no HTTP downgrade).
 * - Resolves DNS up front, blocks private/loopback/link-local/CGNAT/ULA IPs, and pins via CURLOPT_RESOLVE.
 * - Disables CURLOPT_FOLLOWLOCATION and validates every redirect hop manually before connecting.
 *
 * @return array{ok:bool,status:int,content_type:string,body:string,effective_url:string,error:string}
 */
function bimi_http_request(
    string $method,
    string $url,
    array $headers = [],
    ?string $body = null,
    int $maxBytes = 262144,
    int $timeout = 10,
    int $maxRedirects = 0,
    ?callable $resolver = null,
    ?callable $transport = null
): array {
    if (!function_exists('curl_init') && $transport === null) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'PHP cURL extension is required'];
    }

    $currentUrl = trim($url);
    $method = strtoupper(trim($method));

    for ($hop = 0; $hop <= $maxRedirects; $hop++) {
        if (!bimi_valid_https_url($currentUrl)) {
            return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $currentUrl, 'error' => 'Invalid or non-HTTPS URL'];
        }
        $parts = parse_url($currentUrl);
        $host = (string)($parts['host'] ?? '');
        $port = (int)($parts['port'] ?? 443);

        $resolved = bimi_resolve_safe_host($host, $resolver);
        if (!$resolved['ok']) {
            return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $currentUrl, 'error' => $resolved['error']];
        }

        if ($transport !== null) {
            $resp = $transport($method, $currentUrl, $headers, $body, $resolved['ips']);
        } else {
            $resp = bimi_curl_single_hop($method, $currentUrl, $host, $port, $resolved['ips'], $headers, $body, $maxBytes, $timeout);
        }

        if (!empty($resp['error']) && $resp['status'] === 0) {
            return $resp;
        }

        $status = (int)$resp['status'];
        if ($status >= 300 && $status < 400 && !empty($resp['location'])) {
            if ($hop >= $maxRedirects) {
                return ['ok' => false, 'status' => $status, 'content_type' => '', 'body' => '', 'effective_url' => $currentUrl, 'error' => 'Too many redirects or redirects disallowed'];
            }
            $nextUrl = bimi_resolve_redirect_url($currentUrl, (string)$resp['location']);
            if ($nextUrl === '') {
                return ['ok' => false, 'status' => $status, 'content_type' => '', 'body' => '', 'effective_url' => $currentUrl, 'error' => 'Invalid redirect Location header'];
            }
            $currentUrl = $nextUrl;
            continue;
        }

        $ok = ($status >= 200 && $status < 300);
        return [
            'ok' => $ok,
            'status' => $status,
            'content_type' => (string)($resp['content_type'] ?? ''),
            'body' => (string)($resp['body'] ?? ''),
            'effective_url' => $currentUrl,
            'error' => $ok ? '' : ($resp['error'] !== '' ? $resp['error'] : ('HTTP ' . $status)),
        ];
    }

    return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $currentUrl, 'error' => 'Too many redirects'];
}

function bimi_curl_single_hop(
    string $method,
    string $url,
    string $host,
    int $port,
    array $pinnedIps,
    array $headers,
    ?string $body,
    int $maxBytes,
    int $timeout,
    bool $allowHttpForCrl = false
): array {
    $ch = curl_init($url);
    $respBody = '';
    $overflow = false;
    $location = '';

    $formattedIps = array_map(static function (string $ip): string {
        return strpos($ip, ':') !== false ? ('[' . $ip . ']') : $ip;
    }, $pinnedIps);

    $cleanHost = trim($host, '[]');
    $isLiteralIp = filter_var($cleanHost, FILTER_VALIDATE_IP) !== false;

    $opts = [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => $timeout,
        CURLOPT_TIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_HTTPHEADER => $headers,
        CURLOPT_USERAGENT => 'BIMI-Manager-cPanel/' . BIMI_MANAGER_VERSION,
        CURLOPT_HEADERFUNCTION => static function ($chHandle, string $headerLine) use (&$location): int {
            if (stripos($headerLine, 'Location:') === 0) {
                $location = trim(substr($headerLine, 9));
            }
            return strlen($headerLine);
        },
        CURLOPT_WRITEFUNCTION => static function ($chHandle, string $chunk) use (&$respBody, &$overflow, $maxBytes): int {
            $len = strlen($chunk);
            if (strlen($respBody) + $len > $maxBytes) {
                $overflow = true;
                return 0;
            }
            $respBody .= $chunk;
            return $len;
        },
    ];
    if (!$isLiteralIp) {
        $opts[CURLOPT_RESOLVE] = [$cleanHost . ':' . $port . ':' . implode(',', $formattedIps)];
    }
    if ($body !== null) {
        $opts[CURLOPT_POSTFIELDS] = $body;
    }
    if (defined('CURLPROTO_HTTPS')) {
        $opts[CURLOPT_PROTOCOLS] = ($allowHttpForCrl && defined('CURLPROTO_HTTP'))
            ? (CURLPROTO_HTTPS | CURLPROTO_HTTP)
            : CURLPROTO_HTTPS;
        if (defined('CURLOPT_REDIR_PROTOCOLS')) {
            $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
        }
    }
    curl_setopt_array($ch, $opts);

    $execOk = curl_exec($ch);
    $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $ctype = (string)(curl_getinfo($ch, CURLINFO_CONTENT_TYPE) ?: '');
    $err = curl_error($ch);
    curl_close($ch);

    if ($overflow) {
        return ['ok' => false, 'status' => 0, 'content_type' => $ctype, 'body' => '', 'location' => '', 'effective_url' => $url, 'error' => 'Response exceeded maximum allowed size (' . $maxBytes . ' bytes)'];
    }
    if ($execOk === false) {
        return ['ok' => false, 'status' => 0, 'content_type' => $ctype, 'body' => '', 'location' => '', 'effective_url' => $url, 'error' => $err !== '' ? $err : 'HTTP request failed'];
    }

    return [
        'ok' => ($status >= 200 && $status < 300),
        'status' => $status,
        'content_type' => $ctype,
        'body' => $respBody,
        'location' => $location,
        'effective_url' => $url,
        'error' => '',
    ];
}

function bimi_http_get(string $url, int $maxBytes = 262144, int $timeout = 10, ?callable $resolver = null, ?callable $transport = null): array
{
    return bimi_http_request('GET', $url, [], null, $maxBytes, $timeout, 4, $resolver, $transport);
}

/**
 * SSRF-hardened fetcher reserved strictly for X.509 CRL/OCSP endpoints (http:// or https:// on port 80/443).
 * Never allows redirects, private/loopback/link-local/CGNAT/ULA IPs, or non-standard ports.
 *
 * @return array{ok:bool,status:int,content_type:string,body:string,effective_url:string,error:string}
 */
function bimi_crl_http_fetch(
    string $method,
    string $url,
    array $headers = [],
    ?string $body = null,
    int $maxBytes = 524288,
    int $timeout = 5,
    ?callable $resolver = null,
    ?callable $transport = null
): array {
    $url = trim($url);
    $parts = parse_url($url);
    if (!is_array($parts) || empty($parts['scheme']) || empty($parts['host']) || !empty($parts['user']) || !empty($parts['pass'])) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'Invalid CRL/OCSP URL'];
    }
    $scheme = strtolower((string)$parts['scheme']);
    if (!in_array($scheme, ['http', 'https'], true) || preg_match('/[\r\n\s]/', $url)) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'Disallowed CRL/OCSP URL scheme'];
    }
    $defaultPort = $scheme === 'https' ? 443 : 80;
    $port = (int)($parts['port'] ?? $defaultPort);
    if (!in_array($port, [80, 443], true)) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'Disallowed port for CRL/OCSP endpoint'];
    }
    $host = (string)$parts['host'];
    $resolved = bimi_resolve_safe_host($host, $resolver);
    if (!$resolved['ok']) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => $resolved['error']];
    }
    if ($transport !== null) {
        $resp = $transport(strtoupper($method), $url, $headers, $body, $resolved['ips']);
        $status = (int)($resp['status'] ?? 0);
        return [
            'ok' => $status >= 200 && $status < 300,
            'status' => $status,
            'content_type' => (string)($resp['content_type'] ?? ''),
            'body' => (string)($resp['body'] ?? ''),
            'effective_url' => $url,
            'error' => (string)($resp['error'] ?? ''),
        ];
    }
    if (!function_exists('curl_init')) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'PHP cURL extension is required'];
    }
    $resp = bimi_curl_single_hop(strtoupper($method), $url, $host, $port, $resolved['ips'], $headers, $body, $maxBytes, $timeout, true);
    $status = (int)($resp['status'] ?? 0);
    $ok = ($status >= 200 && $status < 300) && empty($resp['error']);
    return [
        'ok' => $ok,
        'status' => $status,
        'content_type' => (string)($resp['content_type'] ?? ''),
        'body' => (string)($resp['body'] ?? ''),
        'effective_url' => $url,
        'error' => $ok ? '' : ($resp['error'] !== '' ? $resp['error'] : ('HTTP ' . $status)),
    ];
}

/**
 * Generates and verifies stateless HMAC CSRF tokens bound to operator + context.
 * Fails closed (throws RuntimeException on token generation / returns false on verification)
 * if a cryptographically random secret cannot be stored or read.
 */
function bimi_csrf_secret(SettingsStore $store): string
{
    $secret = $store->getOrCreateCsrfSecret();
    if (strlen($secret) < 32) {
        throw new RuntimeException('Cannot initialize secure CSRF storage.');
    }
    return $secret;
}

function bimi_csrf_token(SettingsStore $store, string $context): string
{
    $secret = bimi_csrf_secret($store);
    $bucket = (string)floor(time() / 21600);
    $payload = $context . '|' . $bucket;
    return $bucket . '.' . hash_hmac('sha256', $payload, $secret);
}

function bimi_verify_csrf(SettingsStore $store, string $context, string $submitted): bool
{
    if ($submitted === '' || strpos($submitted, '.') === false) {
        return false;
    }
    [$bucket, $sig] = explode('.', $submitted, 2);
    if (!ctype_digit($bucket) || strlen($sig) !== 64) {
        return false;
    }
    $nowBucket = (int)floor(time() / 21600);
    $subBucket = (int)$bucket;
    if ($subBucket < $nowBucket - 1 || $subBucket > $nowBucket) {
        return false;
    }
    try {
        $secret = bimi_csrf_secret($store);
    } catch (Throwable $e) {
        return false;
    }
    $expected = hash_hmac('sha256', $context . '|' . $bucket, $secret);
    return hash_equals($expected, $sig);
}

/**
 * Shared symlink-safe docroot SVG writer used by both CpanelAdapter and WhmAdapter.
 * Prevents symlink traversal in directory segments or target SVG file.
 *
 * @return array{ok:bool,path:string,url:string,message:string}
 */
function bimi_save_docroot_svg(
    string $domain,
    string $docroot,
    string $relativeDir,
    string $filename,
    string $svgContent,
    callable $mkdirFn,
    callable $saveFn
): array {
    $docroot = rtrim(str_replace('\\', '/', $docroot), '/');
    if ($docroot === '') {
        return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Domain document root could not be resolved.'];
    }
    clearstatcache(true, $docroot);
    if (is_link($docroot)) {
        return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Security check rejected symlinked document root.'];
    }
    $localDocrootExists = is_dir($docroot);
    $realDocroot = $localDocrootExists ? realpath($docroot) : false;
    if ($localDocrootExists && $realDocroot === false) {
        return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Document root path could not be resolved safely.'];
    }

    $cleanDir = bimi_sanitize_rel_dir($relativeDir);
    if ($cleanDir === null) {
        return [
            'ok' => false,
            'path' => '',
            'url' => '',
            'message' => 'Invalid target directory path (traversal segments and unsafe characters are not allowed).',
        ];
    }
    $cleanFile = bimi_sanitize_filename($filename);

    $currentPath = $docroot;
    if ($cleanDir !== '') {
        foreach (explode('/', $cleanDir) as $segment) {
            $nextPath = $currentPath . '/' . $segment;
            clearstatcache(true, $nextPath);
            if (is_link($nextPath)) {
                return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Security check rejected symlinked directory: ' . $nextPath];
            }
            if (!is_dir($nextPath)) {
                $mk = $mkdirFn($currentPath, $segment);
                clearstatcache(true, $nextPath);
                if (is_link($nextPath)) {
                    return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Security check rejected symlinked directory after mkdir: ' . $nextPath];
                }
                if (empty($mk['ok']) && !is_dir($nextPath)) {
                    $errs = is_array($mk['errors'] ?? null) ? implode('; ', $mk['errors']) : (string)($mk['message'] ?? 'mkdir failed');
                    return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Could not create directory ' . $nextPath . ': ' . $errs];
                }
            }
            if ($localDocrootExists && is_dir($nextPath)) {
                $realNext = realpath($nextPath);
                $prefix = rtrim((string)$realDocroot, '/\\') . DIRECTORY_SEPARATOR;
                if ($realNext === false || ($realNext !== $realDocroot && strpos($realNext, $prefix) !== 0)) {
                    return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Security check blocked path escaping document root.'];
                }
            }
            $currentPath = $nextPath;
        }
    }

    $fullPath = $currentPath . '/' . $cleanFile;
    clearstatcache(true, $fullPath);
    if (is_link($fullPath)) {
        return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Security check rejected symlinked target file: ' . $fullPath];
    }

    $saveRes = $saveFn($currentPath, $cleanFile, $svgContent);
    if (empty($saveRes['ok'])) {
        $errs = is_array($saveRes['errors'] ?? null) ? implode('; ', $saveRes['errors']) : (string)($saveRes['message'] ?? 'save failed');
        return ['ok' => false, 'path' => '', 'url' => '', 'message' => 'Failed to save SVG via Fileman: ' . $errs];
    }

    $relUrlPath = ($cleanDir !== '' ? '/' . $cleanDir : '') . '/' . $cleanFile;
    return [
        'ok' => true,
        'path' => $fullPath,
        'url' => 'https://' . $domain . $relUrlPath,
        'message' => 'SVG logo saved inside account space.',
    ];
}
