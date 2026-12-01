<?php
/**
 * BIMI Manager - preview build
 * cPanel Jupiter plugin. Uses LiveAPI for account-scoped domain and DNS operations.
 */
declare(strict_types=1);

if (!file_exists('/usr/local/cpanel/php/cpanel.php')) {
    http_response_code(500);
    exit('cPanel LiveAPI library was not found.');
}
require_once '/usr/local/cpanel/php/cpanel.php';

$cpanel = new CPANEL();

function h($value): string {
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
function apiData($response): array {
    if (is_object($response)) $response = json_decode(json_encode($response), true);
    if (!is_array($response)) return [];
    // LiveAPI response shape may wrap the payload under result.
    if (isset($response['result']) && is_array($response['result'])) {
        $r = $response['result'];
        if (isset($r['data']) && is_array($r['data'])) return $r['data'];
    }
    if (isset($response['data']) && is_array($response['data'])) return $response['data'];
    return $response;
}
function getDomains($cpanel): array {
    $response = $cpanel->uapi('DomainInfo', 'list_domains');
    $data = apiData($response);
    $domains = [];
    foreach (['main_domain', 'addon_domains', 'parked_domains', 'sub_domains'] as $key) {
        if (!isset($data[$key])) continue;
        if (is_string($data[$key])) $domains[] = $data[$key];
        elseif (is_array($data[$key])) {
            foreach ($data[$key] as $entry) {
                if (is_string($entry)) $domains[] = $entry;
                elseif (is_array($entry) && !empty($entry['domain'])) $domains[] = $entry['domain'];
            }
        }
    }
    // Some versions return a flat list.
    if (!$domains && array_is_list($data)) {
        foreach ($data as $entry) {
            if (is_string($entry)) $domains[] = $entry;
            elseif (is_array($entry) && !empty($entry['domain'])) $domains[] = $entry['domain'];
        }
    }
    $domains = array_values(array_unique(array_filter($domains, function($d) {
        return is_string($d) && preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}$/i', $d);
    })));
    sort($domains);
    return $domains;
}
function txtRecords(string $host): array {
    $records = @dns_get_record($host, DNS_TXT);
    return is_array($records) ? $records : [];
}
function findTxtValue(array $records, string $prefix): ?string {
    foreach ($records as $record) {
        $txt = (string)($record['txt'] ?? '');
        if (stripos($txt, $prefix) === 0) return $txt;
    }
    return null;
}
function dmarcStatus(string $domain): array {
    $records = txtRecords('_dmarc.' . $domain);
    $txt = findTxtValue($records, 'v=DMARC1');
    if (!$txt) return ['status' => 'missing', 'policy' => 'Kayıt bulunamadı', 'ok' => false, 'record' => ''];
    preg_match('/(?:^|;)\\s*p\\s*=\\s*([a-z]+)/i', $txt, $pm);
    preg_match('/(?:^|;)\\s*pct\\s*=\\s*(\\d+)/i', $txt, $pctm);
    $policy = strtolower($pm[1] ?? 'none');
    $pct = isset($pctm[1]) ? (int)$pctm[1] : 100;
    $ok = in_array($policy, ['quarantine', 'reject'], true) && $pct === 100;
    return ['status' => $ok ? 'ok' : 'warning', 'policy' => 'p=' . $policy . '; pct=' . $pct, 'ok' => $ok, 'record' => $txt];
}
function validLogoUrl(string $url): bool {
    if (strlen($url) > 2048 || preg_match('/[\\r\\n]/', $url)) return false;
    $parts = parse_url($url);
    return is_array($parts) && strtolower($parts['scheme'] ?? '') === 'https'
        && !empty($parts['host']) && filter_var($url, FILTER_VALIDATE_URL);
}

$domains = getDomains($cpanel);
$selected = (string)($_POST['domain'] ?? $_GET['domain'] ?? ($domains[0] ?? ''));
if (!in_array($selected, $domains, true)) $selected = $domains[0] ?? '';
$message = '';
$messageType = 'info';
$logoUrl = trim((string)($_POST['logo_url'] ?? ''));

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['create_record'])) {
    $postedDomain = (string)($_POST['domain'] ?? '');
    $postedLogo = trim((string)($_POST['logo_url'] ?? ''));
    if (!in_array($postedDomain, $domains, true)) {
        $message = 'Seçilen alan adı bu cPanel hesabına ait değil.';
        $messageType = 'error';
    } elseif (!validLogoUrl($postedLogo)) {
        $message = 'Logo adresi geçerli bir HTTPS URL olmalıdır.';
        $messageType = 'error';
    } else {
        $existing = findTxtValue(txtRecords('default._bimi.' . $postedDomain), 'v=BIMI1');
        if ($existing !== null) {
            $message = 'Bu alan adı için yayınlanmış bir BIMI kaydı zaten bulundu. Mevcut kayıt: ' . $existing;
            $messageType = 'warning';
        } else {
            $recordValue = 'v=BIMI1; l=' . $postedLogo . '; a=';
            // cPanel currently exposes ZoneEdit::add_zone_record through deprecated API 2;
            // cPanel documents that there is no equivalent UAPI function.
            $result = $cpanel->api2('ZoneEdit', 'add_zone_record', [
                'domain' => $postedDomain,
                'name' => 'default._bimi',
                'type' => 'TXT',
                'txtdata' => $recordValue,
                'ttl' => 3600,
                'class' => 'IN'
            ]);
            $data = apiData($result);
            $first = $data[0]['result'] ?? $data['result'] ?? [];
            if (is_array($first) && (string)($first['status'] ?? '0') === '1') {
                $message = 'BIMI TXT kaydı cPanel DNS bölgesine eklendi. DNS yayılımını ve dışarıdan görünürlüğünü ayrıca doğrulayın.';
                $messageType = 'success';
                $selected = $postedDomain;
                $logoUrl = $postedLogo;
            } else {
                $reason = is_array($first) ? ($first['reason'] ?? $first['statusmsg'] ?? '') : '';
                $message = 'DNS kaydı eklenemedi. DNS Zone Editor yetkisini ve alan adının bu sunucuda yönetilip yönetilmediğini kontrol edin. ' . $reason;
                $messageType = 'error';
            }
        }
    }
    $selected = $postedDomain;
}

$dmarc = $selected ? dmarcStatus($selected) : ['status'=>'missing','policy'=>'—','ok'=>false,'record'=>''];
$bimi = $selected ? findTxtValue(txtRecords('default._bimi.' . $selected), 'v=BIMI1') : null;

?><!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BIMI Manager</title>
<style>
:root{color-scheme:light dark;--bg:var(--cpanel-card-bg,#fff);--line:var(--cpanel-border-color,#d9dee7);--muted:var(--cpanel-text-muted,#657084);--text:var(--cpanel-text-color,#202938);--accent:var(--cpanel-primary,#1769aa)}
*{box-sizing:border-box}body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;padding:24px;background:var(--cpanel-body-bg,#f5f7fa);color:var(--text)}
.wrap{max-width:1050px;margin:auto}.head{display:flex;align-items:center;gap:14px;margin-bottom:22px}.mark{width:48px;height:48px;border-radius:12px;background:#e8f1fb;color:#1769aa;display:grid;place-items:center;font-size:25px}.head h1{font-size:24px;margin:0}.sub{color:var(--muted);margin-top:3px}
.card{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:16px}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}.stat{border:1px solid var(--line);border-radius:9px;padding:14px}.stat small{display:block;color:var(--muted);margin-bottom:6px}.status{font-weight:650}.ok{color:#16834a}.warn{color:#b7791f}.bad{color:#c0392b}
label{display:block;font-weight:600;margin:12px 0 6px}select,input{width:100%;padding:11px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text);font:inherit}button{margin-top:14px;padding:11px 16px;border:0;border-radius:8px;background:var(--accent);color:white;font-weight:650;cursor:pointer}.notice{padding:12px 14px;border-radius:8px;margin-bottom:16px;background:#eaf2fb;border:1px solid #c8ddf2}.notice.success{background:#eaf7ef;border-color:#c5e8d0;color:#145c32}.notice.warning{background:#fff7e6;border-color:#f1d99c;color:#805b10}.notice.error{background:#fff0f0;border-color:#efc1c1;color:#8a2020}.muted{color:var(--muted)}code{overflow-wrap:anywhere}.hint{font-size:12px;color:var(--muted);margin-top:6px}.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
@media(max-width:700px){body{padding:14px}.grid{grid-template-columns:1fr}.head h1{font-size:20px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="head">
    <div class="mark">✉</div>
    <div><h1>BIMI Manager</h1><div class="sub">Marka logonuzu e-posta gönderimlerinizde göstermek için BIMI DNS yönetimi</div></div>
  </div>

  <?php if ($message): ?><div class="notice <?=h($messageType)?>"><?=h($message)?></div><?php endif; ?>

  <div class="card">
    <form method="get">
      <label for="domain">Alan adı</label>
      <div class="actions">
        <select id="domain" name="domain" onchange="this.form.submit()">
          <?php foreach ($domains as $domain): ?><option value="<?=h($domain)?>" <?=$selected===$domain?'selected':''?>><?=h($domain)?></option><?php endforeach; ?>
        </select>
      </div>
      <?php if (!$domains): ?><p class="bad">Bu cPanel hesabında alan adı listelenemedi. LiveAPI DomainInfo yanıtını kontrol edin.</p><?php endif; ?>
    </form>
  </div>

  <?php if ($selected): ?>
  <div class="card">
    <h2 style="font-size:18px;margin:0 0 14px">Doğrulama durumu</h2>
    <div class="grid">
      <div class="stat"><small>DMARC politikası</small><div class="status <?=$dmarc['ok']?'ok':'warn'?>"><?=h($dmarc['policy'])?></div><div class="hint">BIMI için p=quarantine veya p=reject ve pct=100 gerekir.</div></div>
      <div class="stat"><small>BIMI DNS kaydı</small><div class="status <?=$bimi?'ok':'warn'?>"><?=$bimi?'Bulundu':'Bulunamadı'?></div><div class="hint"><?= $bimi ? h($bimi) : 'default._bimi.' . h($selected) ?></div></div>
    </div>
    <div class="hint" style="margin-top:14px">Bu ekrandaki DNS kontrolleri genel DNS sorgusuna dayanır. DNS sağlayıcınız bu sunucu değilse, buradan eklenen yerel kayıt internete yansımayabilir.</div>
  </div>

  <div class="card">
    <h2 style="font-size:18px;margin:0">BIMI kaydı oluştur</h2>
    <p class="muted">Logonuzun herkese açık HTTPS adresini girin. Bu önizleme sürümü SVG dosyasını yüklemez; dosyayı önce sitenize yükleyip adresini buraya girmeniz gerekir.</p>
    <form method="post">
      <input type="hidden" name="domain" value="<?=h($selected)?>">
      <label for="logo_url">SVG logo HTTPS adresi</label>
      <input id="logo_url" name="logo_url" type="url" required placeholder="https://<?=h($selected)?>/bimi/logo.svg" value="<?=h($logoUrl)?>">
      <div class="hint">Örnek kayıt: v=BIMI1; l=https://<?=h($selected)?>/bimi/logo.svg; a=</div>
      <button type="submit" name="create_record" value="1" onclick="return confirm('Bu alan adının cPanel DNS bölgesine BIMI TXT kaydı eklensin mi?');">BIMI TXT kaydını ekle</button>
    </form>
  </div>
  <?php endif; ?>

  <div class="card">
    <strong>Önemli notlar</strong>
    <ul>
      <li>Bu eklenti SPF, DKIM veya DMARC kayıtlarını değiştirmez.</li>
      <li>DMARC politikasını otomatik olarak quarantine/reject seviyesine yükseltmez.</li>
      <li>Gmail gibi bazı sağlayıcılarda logo gösterimi için VMC/CMC sertifikası gerekebilir.</li>
      <li>DNS kaydı yalnızca cPanel'in yönettiği DNS bölgesine eklenir; harici DNS sağlayıcılarında kayıt ayrıca yayınlanmalıdır.</li>
      <li>Bu önizleme sürümünde SVG formatı ve SVG Tiny-PS uygunluğu otomatik doğrulanmaz.</li>
    </ul>
  </div>
</div>
</body>
</html>
<?php $cpanel->end(); ?>
