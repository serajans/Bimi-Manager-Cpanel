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

if (!file_exists('/usr/local/cpanel/php/WHM.php')) {
    http_response_code(500);
    exit('WHM PHP library (/usr/local/cpanel/php/WHM.php) was not found.');
}
require_once '/usr/local/cpanel/php/WHM.php';
require_once __DIR__ . '/lib/bootstrap.php';

WHM::header('BIMI Manager', 0, 0);

try {
    $operator = (string)($_SERVER['REMOTE_USER'] ?? 'root');
    $adapter = new WhmAdapter(null, $operator);
    $store = SettingsStore::forWhm();
    UiRenderer::handleRequest($adapter, $store);
} catch (Throwable $e) {
    echo '<div style="padding:16px;margin:16px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:8px">';
    echo 'BIMI Manager WHM Error: ' . bimi_h($e->getMessage());
    echo '</div>';
}

WHM::footer();
