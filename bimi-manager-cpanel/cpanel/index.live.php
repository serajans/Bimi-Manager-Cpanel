<?php
/**
 * BIMI Manager - cPanel Jupiter User Entrypoint
 * Account-scoped via cPanel LiveAPI.
 */
declare(strict_types=1);

if (!is_readable('/usr/local/cpanel/php/cpanel.php')) {
    http_response_code(500);
    exit('cPanel LiveAPI library (/usr/local/cpanel/php/cpanel.php) was not found or is unreadable.');
}
require_once '/usr/local/cpanel/php/cpanel.php';
require_once __DIR__ . '/lib/bootstrap.php';

$cpanel = new CPANEL();
$headerPrinted = false;

try {
    print $cpanel->header('BIMI Manager', 'bimi_manager');
    $headerPrinted = true;

    $adapter = new CpanelAdapter($cpanel);
    $homeDir = $adapter->getHomeDir();
    if ($homeDir === '' || !is_dir($homeDir)) {
        throw new RuntimeException('Cannot determine cPanel account home directory.');
    }
    $store = SettingsStore::forCpanelUser($homeDir);
    UiRenderer::handleRequest($adapter, $store);
} catch (Throwable $e) {
    error_log('BIMI Manager cPanel error: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine());
    echo '<div style="padding:16px;margin:16px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:8px">';
    echo 'BIMI Manager encountered an unexpected error. Please check the cPanel error log or contact support.';
    echo '</div>';
} finally {
    if ($headerPrinted) {
        print $cpanel->footer();
    }
    try {
        $cpanel->end();
    } catch (Throwable $ignored) {
    }
}
