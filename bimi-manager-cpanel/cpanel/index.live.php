<?php
/**
 * BIMI Manager - cPanel Jupiter User Entrypoint
 * Account-scoped via cPanel LiveAPI.
 */
declare(strict_types=1);

if (!file_exists('/usr/local/cpanel/php/cpanel.php')) {
    http_response_code(500);
    exit('cPanel LiveAPI library (/usr/local/cpanel/php/cpanel.php) was not found.');
}
require_once '/usr/local/cpanel/php/cpanel.php';
require_once __DIR__ . '/lib/bootstrap.php';

$cpanel = new CPANEL();
print $cpanel->header('BIMI Manager', 'bimi_manager');

try {
    $adapter = new CpanelAdapter($cpanel);
    $homeDir = $adapter->getHomeDir();
    $store = SettingsStore::forCpanelUser($homeDir !== '' ? $homeDir : null);
    UiRenderer::handleRequest($adapter, $store);
} catch (Throwable $e) {
    echo '<div style="padding:16px;margin:16px;background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:8px">';
    echo 'BIMI Manager Error: ' . bimi_h($e->getMessage());
    echo '</div>';
}

print $cpanel->footer();
$cpanel->end();
