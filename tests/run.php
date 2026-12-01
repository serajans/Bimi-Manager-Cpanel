<?php
declare(strict_types=1);

$GLOBALS['bimi_in_master_runner'] = true;
require_once __DIR__ . '/lib/TestHarness.php';

$suites = [
    __DIR__ . '/suites/01_dns_tests.php',
    __DIR__ . '/suites/02_dmarc_tests.php',
    __DIR__ . '/suites/03_certificate_tests.php',
    __DIR__ . '/suites/04_svg_tests.php',
    __DIR__ . '/suites/05_security_ui_tests.php',
];

foreach ($suites as $suiteFile) {
    require $suiteFile;
    echo "\n";
}

$stats = $GLOBALS['bimi_test_stats'];
echo "Summary: {$stats['passed']} passed, {$stats['failed']} failed, {$stats['skipped']} skipped.\n";
exit($stats['failed'] > 0 ? 1 : 0);
