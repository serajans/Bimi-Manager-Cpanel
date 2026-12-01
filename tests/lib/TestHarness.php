<?php
declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/bimi-manager-cpanel/lib/bootstrap.php';

if (!isset($GLOBALS['bimi_test_stats'])) {
    $GLOBALS['bimi_test_stats'] = ['passed' => 0, 'failed' => 0, 'skipped' => 0];
}

if (!function_exists('t_assert')) {
    function t_assert(bool $cond, string $label): void
    {
        if ($cond) {
            $GLOBALS['bimi_test_stats']['passed']++;
            echo "[PASS] {$label}\n";
        } else {
            $GLOBALS['bimi_test_stats']['failed']++;
            echo "[FAIL] {$label}\n";
        }
    }

    function t_skip(string $label): void
    {
        $GLOBALS['bimi_test_stats']['skipped']++;
        echo "[SKIP] {$label}\n";
    }

    function t_rm_dir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $p = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_dir($p) && !is_link($p)) {
                t_rm_dir($p);
            } else {
                @unlink($p);
            }
        }
        @rmdir($dir);
    }

    function t_finish_if_standalone(string $suiteFile): void
    {
        if (!empty($GLOBALS['bimi_in_master_runner'])) {
            return;
        }
        $s = $GLOBALS['bimi_test_stats'];
        echo "\nSummary (" . basename($suiteFile) . "): {$s['passed']} passed, {$s['failed']} failed, {$s['skipped']} skipped.\n";
        exit($s['failed'] > 0 ? 1 : 0);
    }
}
