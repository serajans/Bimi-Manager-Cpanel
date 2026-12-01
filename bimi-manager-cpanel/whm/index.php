<?php
/**
 * BIMI Manager - WHM Root Administrator Entrypoint
 * Server-wide domain, logo, VMC/CMC, and DNS management via WHM API 1.
 */
declare(strict_types=1);

if (function_exists('posix_geteuid') && posix_geteuid() !== 0) {
    http_response_code(403);
    exit('Forbidden: WHM root privileges are required.');
}

if (!is_readable('/usr/local/cpanel/php/WHM.php')) {
    http_response_code(500);
    exit('WHM PHP library (/usr/local/cpanel/php/WHM.php) was not found or is unreadable.');
}
require_once '/usr/local/cpanel/php/WHM.php';
require_once __DIR__ . '/lib/bootstrap.php';

$headerPrinted = false;

try {
    WHM::header('BIMI Manager', 0, 0);
    $headerPrinted = true;

    $operator = (string)($_SERVER['REMOTE_USER'] ?? 'root');
    $adapter = new WhmAdapter(null, $operator);
    $store = SettingsStore::forWhm();
    UiRenderer::handleRequest($adapter, $store);
} catch (Throwable $e) {
    error_log('BIMI Manager WHM error: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    echo '<div style="padding:16px;margin:16px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:8px">';
    echo 'BIMI Manager WHM encountered an unexpected error. Please check /usr/local/cpanel/logs/error_log.';
    echo '</div>';
} finally {
    if ($headerPrinted) {
        WHM::footer();
    }
}
