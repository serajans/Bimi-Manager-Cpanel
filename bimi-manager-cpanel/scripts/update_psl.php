<?php
/**
 * Updates /var/cpanel/bimi_manager/public_suffix_list.dat from official publicsuffix.org list
 * using SSRF-hardened HTTPS transport and atomic file replacement.
 * The plugin always keeps a bundled offline fallback inside lib/data/public_suffix_list.dat.
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

require_once dirname(__DIR__) . '/lib/bootstrap.php';

$target = PublicSuffixList::SYSTEM_PSL_PATH;
$dir = dirname($target);
if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
    fwrite(STDERR, "ERROR: Cannot create directory {$dir}\n");
    exit(1);
}

$res = bimi_http_get('https://publicsuffix.org/list/public_suffix_list.dat', 1048576, 15);
if (!$res['ok'] || trim($res['body']) === '' || strpos($res['body'], '// ===BEGIN ICANN DOMAINS===') === false) {
    fwrite(STDERR, 'ERROR: Failed to fetch valid Public Suffix List: ' . ($res['error'] ?: 'invalid content') . "\n");
    exit(1);
}

$tmp = $target . '.tmp.' . bin2hex(random_bytes(6));
if (@file_put_contents($tmp, $res['body'], LOCK_EX) === false) {
    @unlink($tmp);
    fwrite(STDERR, "ERROR: Failed to write temporary PSL file.\n");
    exit(1);
}
@chmod($tmp, 0644);
if (!@rename($tmp, $target)) {
    @unlink($tmp);
    fwrite(STDERR, "ERROR: Atomic rename to {$target} failed.\n");
    exit(1);
}

echo "Updated {$target} (" . strlen($res['body']) . " bytes)\n";
