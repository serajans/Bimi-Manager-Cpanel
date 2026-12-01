<?php
/**
 * Safely enables or removes `bimi_manager` across all active WHM Feature Lists
 * while preserving every existing feature toggle and skipping the special `disabled` list.
 *
 * Usage:
 *   php sync_features.php          # Enable bimi_manager=1
 *   php sync_features.php --remove # Remove bimi_manager from feature lists
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$removeMode = in_array('--remove', $argv ?? [], true);
$whmapi = '/usr/local/cpanel/bin/whmapi1';
if (!is_executable($whmapi)) {
    fwrite(STDERR, "ERROR: whmapi1 binary not found at {$whmapi}\n");
    exit(1);
}

function runWhmJson(string $whmapi, string $func, array $params = [], bool $stdinJson = false): ?array
{
    $cmd = [$whmapi, '--output=json'];
    $stdin = null;
    if ($stdinJson) {
        $cmd[] = '--input=json';
        $cmd[] = $func;
        $stdin = json_encode($params);
    } else {
        $cmd[] = $func;
        foreach ($params as $k => $v) {
            $cmd[] = $k . '=' . (string)$v;
        }
    }
    $desc = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = @proc_open($cmd, $desc, $pipes);
    if (!is_resource($proc)) {
        return null;
    }
    if ($stdin !== null) {
        fwrite($pipes[0], (string)$stdin);
    }
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($proc);
    $decoded = json_decode((string)$out, true);
    return is_array($decoded) ? $decoded : null;
}

$listsResp = runWhmJson($whmapi, 'get_featurelists');
if (!is_array($listsResp) || (int)($listsResp['metadata']['result'] ?? 0) !== 1) {
    fwrite(STDERR, "ERROR: Failed to retrieve WHM feature lists.\n");
    exit(1);
}

$lists = $listsResp['data']['featurelists'] ?? [];
if (!is_array($lists) || empty($lists)) {
    $lists = ['default'];
}

$hadError = false;
foreach ($lists as $listEntry) {
    $listName = is_array($listEntry) ? (string)($listEntry['name'] ?? $listEntry['id'] ?? '') : (string)$listEntry;
    $listName = trim($listName);
    if ($listName === '' || strtolower($listName) === 'disabled') {
        continue;
    }

    $dataResp = runWhmJson($whmapi, 'get_featurelist_data', ['featurelist' => $listName]);
    $features = $dataResp['data']['features'] ?? null;
    if (!is_array($features)) {
        fwrite(STDERR, "ERROR: Failed to read feature list '{$listName}'.\n");
        $hadError = true;
        continue;
    }

    $payload = ['featurelist' => $listName];
    $hasBimi = false;
    $alreadyEnabled = false;

    foreach ($features as $f) {
        if (!is_array($f) || empty($f['id'])) {
            continue;
        }
        $fid = (string)$f['id'];
        $val = (int)($f['value'] ?? 0);
        if ($fid === 'bimi_manager') {
            $hasBimi = true;
            $alreadyEnabled = ($val === 1);
            if ($removeMode) {
                continue; // omit bimi_manager on removal
            }
            $val = 1;
        }
        $payload[$fid] = $val;
    }

    if ($removeMode) {
        if (!$hasBimi) {
            continue;
        }
    } else {
        if ($alreadyEnabled) {
            continue;
        }
        $payload['bimi_manager'] = 1;
    }

    $upd = runWhmJson($whmapi, 'update_featurelist', $payload, true);
    $ok = is_array($upd) && (int)($upd['metadata']['result'] ?? 0) === 1;
    if (!$ok) {
        $reason = is_array($upd) ? (string)($upd['metadata']['reason'] ?? 'unknown error') : 'invalid response';
        fwrite(STDERR, "ERROR: Failed to update feature list '{$listName}': {$reason}\n");
        $hadError = true;
    } else {
        echo 'Feature list "' . $listName . '": ' . ($removeMode ? 'bimi_manager removed' : 'bimi_manager=1 enabled') . "\n";
    }
}

exit($hadError ? 1 : 0);
