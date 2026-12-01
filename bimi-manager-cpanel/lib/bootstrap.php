<?php
declare(strict_types=1);

define('BIMI_MANAGER_VERSION', '1.0.0');

require_once __DIR__ . '/i18n.php';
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
    // Supports standard labels and Punycode/IDN labels (e.g., xn--...)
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
    return filter_var($url, FILTER_VALIDATE_URL) !== false;
}

function bimi_sanitize_rel_dir(string $dir): string
{
    $dir = str_replace('\\', '/', trim($dir));
    $parts = array_filter(explode('/', $dir), static function ($seg) {
        return $seg !== '' && $seg !== '.' && $seg !== '..';
    });
    $clean = [];
    foreach ($parts as $seg) {
        if (!preg_match('/^[A-Za-z0-9._-]+$/', $seg)) {
            return '';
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

function bimi_is_blocked_ip(string $ip): bool
{
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return true;
    }
    // Block loopback, link-local (including cloud metadata 169.254.169.254), and unspecified.
    // Note: Private RFC1918 is allowed only if the server itself sits behind 1:1 NAT,
    // except 169.254.0.0/16 and 127.0.0.0/8 which are explicitly blocked.
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $long = ip2long($ip);
        if ($long === false) {
            return true;
        }
        $blockedRanges = [
            ['0.0.0.0', '0.255.255.255'],
            ['127.0.0.0', '127.255.255.255'],
            ['169.254.0.0', '169.254.255.255'],
        ];
        foreach ($blockedRanges as $range) {
            if ($long >= ip2long($range[0]) && $long <= ip2long($range[1])) {
                return true;
            }
        }
        return false;
    }
    $lower = strtolower($ip);
    return $lower === '::1' || $lower === '::' || bimi_starts_with($lower, 'fe80:');
}

/**
 * Performs an HTTPS GET request with strict safety limits (size, timeout, protocol).
 *
 * @return array{ok:bool,status:int,content_type:string,body:string,effective_url:string,error:string}
 */
function bimi_http_get(string $url, int $maxBytes = 262144, int $timeout = 10): array
{
    if (!bimi_valid_https_url($url)) {
        return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'Invalid HTTPS URL'];
    }
    $host = (string)(parse_url($url, PHP_URL_HOST) ?? '');
    if ($host !== '') {
        $ip = @gethostbyname($host);
        if ($ip !== $host && bimi_is_blocked_ip($ip)) {
            return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'Target IP is blocked'];
        }
    }

    if (function_exists('curl_init')) {
        $ch = curl_init($url);
        $body = '';
        $overflow = false;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 4,
            CURLOPT_CONNECTTIMEOUT => $timeout,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'BIMI-Manager-cPanel/' . BIMI_MANAGER_VERSION,
            CURLOPT_WRITEFUNCTION => static function ($chHandle, string $chunk) use (&$body, &$overflow, $maxBytes): int {
                $len = strlen($chunk);
                if (strlen($body) + $len > $maxBytes) {
                    $overflow = true;
                    return 0;
                }
                $body .= $chunk;
                return $len;
            },
        ]);
        if (defined('CURLPROTO_HTTPS')) {
            curl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
            curl_setopt($ch, CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTPS);
        }
        $execOk = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $ctype = (string)(curl_getinfo($ch, CURLINFO_CONTENT_TYPE) ?: '');
        $effectiveUrl = (string)(curl_getinfo($ch, CURLINFO_EFFECTIVE_URL) ?: $url);
        $err = curl_error($ch);
        curl_close($ch);

        if ($overflow) {
            return ['ok' => false, 'status' => $status, 'content_type' => $ctype, 'body' => '', 'effective_url' => $effectiveUrl, 'error' => 'Response exceeded maximum allowed size (' . $maxBytes . ' bytes)'];
        }
        if ($execOk === false) {
            return ['ok' => false, 'status' => $status, 'content_type' => $ctype, 'body' => '', 'effective_url' => $effectiveUrl, 'error' => $err !== '' ? $err : 'HTTP request failed'];
        }
        return [
            'ok' => ($status >= 200 && $status < 300),
            'status' => $status,
            'content_type' => $ctype,
            'body' => $body,
            'effective_url' => $effectiveUrl,
            'error' => ($status >= 200 && $status < 300) ? '' : ('HTTP ' . $status),
        ];
    }

    return ['ok' => false, 'status' => 0, 'content_type' => '', 'body' => '', 'effective_url' => $url, 'error' => 'PHP cURL extension is not available'];
}

/**
 * Generates and verifies stateless HMAC CSRF tokens bound to operator + context.
 * Avoids PHP session cookie conflicts inside cPanel LiveAPI / WHM cpsrvd.
 */
function bimi_csrf_secret(SettingsStore $store): string
{
    $secret = $store->getOrCreateCsrfSecret();
    if ($secret !== '') {
        return $secret;
    }
    // Fallback deterministic server/process secret if storage directory is read-only
    return hash('sha256', __FILE__ . '|' . php_uname('n') . '|' . (string)@fileinode(__FILE__));
}

function bimi_csrf_token(SettingsStore $store, string $context): string
{
    $secret = bimi_csrf_secret($store);
    $bucket = (string)floor(time() / 21600); // 6-hour rolling window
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
    $secret = bimi_csrf_secret($store);
    $expected = hash_hmac('sha256', $context . '|' . $bucket, $secret);
    return hash_equals($expected, $sig);
}
