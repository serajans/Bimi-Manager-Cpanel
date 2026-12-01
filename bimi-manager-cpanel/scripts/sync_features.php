<?php
/**
 * Safely enables the `bimi_manager` feature in all active WHM Feature Lists
 * (preserving every existing feature toggle and strictly skipping the `disabled` list).
 */
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    exit(1);
}

$whmapi = '/usr/local/cpanel/bin/whmapi1';
if (!is_executable($whmapi)) {
    fwrite(STDERR, "whmapi1 not found.\n");
    exit(0);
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
$lists = $listsResp['data']['featurelists'] ?? [];
if (!is_array($lists) || empty($lists)) {
    $lists = ['default'];
}

foreach ($lists as $listEntry) {
    $listName = is_array($listEntry) ? (string)($listEntry['name'] ?? $listEntry['id'] ?? '') : (string)$listEntry;
    $listName = trim($listName);
    if ($listName === '' || strtolower($listName) === 'disabled') {
        continue;
    }

    $dataResp = runWhmJson($whmapi, 'get_featurelist_data', ['featurelist' => $listName]);
    $features = $dataResp['data']['features'] ?? null;
    if (!is_array($features)) {
        continue;
    }

    $payload = ['featurelist' => $listName];
    $alreadyEnabled = false;
    foreach ($features as $f) {
        if (!is_array($f) || empty($f['id'])) {
            continue;
        }
        $fid = (string)$f['id'];
        $val = (int)($f['value'] ?? 0);
        if ($fid === 'bimi_manager') {
            $alreadyEnabled = ($val === 1);
            $val = 1;
        }
        $payload[$fid] = $val;
    }
    if ($alreadyEnabled) {
        continue;
    }
    $payload['bimi_manager'] = 1;
    $upd = runWhmJson($whmapi, 'update_featurelist', $payload, true);
    $ok = (int)($upd['metadata']['result'] ?? 0) === 1;
    echo 'Feature list "' . $listName . '": ' . ($ok ? 'bimi_manager=1 enabled' : 'skipped/failed') . "\n";
}
