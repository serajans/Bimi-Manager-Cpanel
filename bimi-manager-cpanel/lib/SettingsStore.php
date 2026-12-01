<?php
declare(strict_types=1);

/**
 * Persists plugin settings (encrypted API tokens, language preference, CSRF secret, and audit logs)
 * inside symlink-checked, mode-0700 isolated storage (~/.bimi_manager or /var/cpanel/bimi_manager).
 */
class SettingsStore
{
    private string $baseDir;
    private string $configFile;
    private string $secretFile;
    private string $encKeyFile;
    private string $auditFile;

    public function __construct(?string $baseDir = null)
    {
        if ($baseDir !== null && $baseDir !== '') {
            $this->baseDir = rtrim($baseDir, '/\\');
        } else {
            $home = self::detectHomeDir();
            if ($home === '') {
                throw new RuntimeException('Cannot resolve account home directory for SettingsStore.');
            }
            $this->baseDir = rtrim($home, '/\\') . DIRECTORY_SEPARATOR . '.bimi_manager';
        }
        $this->configFile = $this->baseDir . DIRECTORY_SEPARATOR . 'config.json';
        $this->secretFile = $this->baseDir . DIRECTORY_SEPARATOR . '.csrf_secret';
        $this->encKeyFile = $this->baseDir . DIRECTORY_SEPARATOR . '.enc_key';
        $this->auditFile = $this->baseDir . DIRECTORY_SEPARATOR . 'audit.log';
    }

    public static function forWhm(): self
    {
        return new self('/var/cpanel/bimi_manager');
    }

    public static function forCpanelUser(?string $homeDir = null): self
    {
        $home = ($homeDir !== null && trim($homeDir) !== '') ? trim($homeDir) : self::detectHomeDir();
        if ($home === '' || !is_dir($home) || is_link($home)) {
            throw new RuntimeException('Cannot resolve valid cPanel user home directory.');
        }
        return new self(rtrim($home, '/\\') . DIRECTORY_SEPARATOR . '.bimi_manager');
    }

    private static function detectHomeDir(): string
    {
        if (!empty($_SERVER['HOME']) && is_dir((string)$_SERVER['HOME'])) {
            return (string)$_SERVER['HOME'];
        }
        $envHome = getenv('HOME');
        if (is_string($envHome) && $envHome !== '' && is_dir($envHome)) {
            return $envHome;
        }
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $info = @posix_getpwuid(posix_geteuid());
            if (is_array($info) && !empty($info['dir']) && is_dir((string)$info['dir'])) {
                return (string)$info['dir'];
            }
        }
        return '';
    }

    private function ensureDir(): bool
    {
        if (is_link($this->baseDir)) {
            return false;
        }
        if (is_dir($this->baseDir)) {
            return true;
        }
        return @mkdir($this->baseDir, 0700, true);
    }

    private function isSafeRegularPath(string $path): bool
    {
        return !is_link($this->baseDir) && !is_link($path);
    }

    private function writeAtomic(string $path, string $content): bool
    {
        if (!$this->ensureDir() || !$this->isSafeRegularPath($path)) {
            return false;
        }
        try {
            $rand = bin2hex(random_bytes(8));
        } catch (Throwable $e) {
            return false;
        }
        $tmp = $path . '.tmp.' . $rand;
        if (@file_put_contents($tmp, $content, LOCK_EX) === false) {
            @unlink($tmp);
            return false;
        }
        if (DIRECTORY_SEPARATOR === '/') {
            @chmod($tmp, 0600);
        }
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }

    public function getOrCreateCsrfSecret(): string
    {
        if (!$this->isSafeRegularPath($this->secretFile)) {
            return '';
        }
        if (is_file($this->secretFile)) {
            $val = trim((string)@file_get_contents($this->secretFile));
            if (strlen($val) >= 32) {
                return $val;
            }
        }
        try {
            $secret = bin2hex(random_bytes(32));
        } catch (Throwable $e) {
            return '';
        }
        return $this->writeAtomic($this->secretFile, $secret) ? $secret : '';
    }

    private function getOrCreateEncKey(): string
    {
        if (!$this->isSafeRegularPath($this->encKeyFile)) {
            return '';
        }
        if (is_file($this->encKeyFile)) {
            $hex = trim((string)@file_get_contents($this->encKeyFile));
            if (strlen($hex) === 64 && ctype_xdigit($hex)) {
                $bin = hex2bin($hex);
                if (is_string($bin) && strlen($bin) === 32) {
                    return $bin;
                }
            }
        }
        try {
            $raw = random_bytes(32);
        } catch (Throwable $e) {
            return '';
        }
        return $this->writeAtomic($this->encKeyFile, bin2hex($raw)) ? $raw : '';
    }

    private function encryptToken(string $plain): string
    {
        if ($plain === '') {
            return '';
        }
        $key = $this->getOrCreateEncKey();
        if (strlen($key) !== 32) {
            return $plain;
        }
        if (function_exists('sodium_crypto_secretbox')) {
            try {
                $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
                $cipher = sodium_crypto_secretbox($plain, $nonce, $key);
                return 'enc:sodium:' . base64_encode($nonce . $cipher);
            } catch (Throwable $e) {
                // fallback below
            }
        }
        if (function_exists('openssl_encrypt') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true)) {
            try {
                $iv = random_bytes(12);
                $tag = '';
                $cipher = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
                if (is_string($cipher) && strlen($tag) === 16) {
                    return 'enc:aes256gcm:' . base64_encode($iv . $tag . $cipher);
                }
            } catch (Throwable $e) {
                // fallback to plain 0600 file
            }
        }
        return $plain;
    }

    private function decryptToken(string $stored): string
    {
        if ($stored === '') {
            return '';
        }
        if (bimi_starts_with($stored, 'enc:sodium:')) {
            $key = $this->getOrCreateEncKey();
            $raw = base64_decode(substr($stored, 11), true);
            if (strlen($key) === 32 && is_string($raw) && function_exists('sodium_crypto_secretbox_open') && strlen($raw) > SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
                $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
                $cipher = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
                $plain = @sodium_crypto_secretbox_open($cipher, $nonce, $key);
                return is_string($plain) ? $plain : '';
            }
            return '';
        }
        if (bimi_starts_with($stored, 'enc:aes256gcm:')) {
            $key = $this->getOrCreateEncKey();
            $raw = base64_decode(substr($stored, 14), true);
            if (strlen($key) === 32 && is_string($raw) && function_exists('openssl_decrypt') && strlen($raw) > 28) {
                $iv = substr($raw, 0, 12);
                $tag = substr($raw, 12, 16);
                $cipher = substr($raw, 28);
                $plain = @openssl_decrypt($cipher, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
                return is_string($plain) ? $plain : '';
            }
            return '';
        }
        return $stored;
    }

    public function load(): array
    {
        if (!is_file($this->configFile) || !$this->isSafeRegularPath($this->configFile)) {
            return $this->defaultConfig();
        }
        $raw = @file_get_contents($this->configFile);
        if (!is_string($raw) || $raw === '') {
            return $this->defaultConfig();
        }
        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return $this->defaultConfig();
        }
        return array_replace_recursive($this->defaultConfig(), $decoded);
    }

    public function save(array $config): bool
    {
        $merged = array_replace_recursive($this->defaultConfig(), $config);
        $json = json_encode($merged, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            return false;
        }
        return $this->writeAtomic($this->configFile, $json);
    }

    public function getExternalDnsConfig(string $domain): array
    {
        $all = $this->load();
        $domainKey = strtolower(rtrim($domain, '.'));
        $cfg = $all['external_dns'];
        if (isset($all['domain_dns'][$domainKey]) && is_array($all['domain_dns'][$domainKey])) {
            $cfg = array_merge($cfg, $all['domain_dns'][$domainKey]);
        }
        $cfg['api_token'] = $this->decryptToken((string)($cfg['api_token'] ?? ''));
        return $cfg;
    }

    public function saveExternalDnsConfig(array $input, string $scopeDomain = ''): bool
    {
        $all = $this->load();
        $domainKey = strtolower(rtrim($scopeDomain, '.'));
        $target = ($domainKey !== '') ? ($all['domain_dns'][$domainKey] ?? $all['external_dns']) : $all['external_dns'];

        $provider = (string)($input['provider'] ?? 'none');
        $allowedProviders = ['none', 'cloudflare', 'hetzner', 'digitalocean', 'bunny', 'webhook'];
        if (!in_array($provider, $allowedProviders, true)) {
            $provider = 'none';
        }
        $target['provider'] = $provider;
        $target['email'] = trim((string)($input['email'] ?? ''));
        $target['webhook_url'] = trim((string)($input['webhook_url'] ?? ''));
        $target['zone_id'] = trim((string)($input['zone_id'] ?? ''));

        if (!empty($input['clear_token'])) {
            $target['api_token'] = '';
        } elseif (isset($input['api_token']) && trim((string)$input['api_token']) !== '') {
            $target['api_token'] = $this->encryptToken(trim((string)$input['api_token']));
        }

        if ($domainKey !== '') {
            $all['domain_dns'][$domainKey] = $target;
        } else {
            $all['external_dns'] = $target;
        }
        return $this->save($all);
    }

    public function appendAudit(string $operator, string $domain, string $action, bool $ok, string $detail = ''): void
    {
        if (!$this->ensureDir() || !$this->isSafeRegularPath($this->auditFile)) {
            return;
        }
        $line = json_encode([
            'ts' => gmdate('c'),
            'operator' => $operator,
            'domain' => $domain,
            'action' => $action,
            'ok' => $ok,
            'detail' => substr(preg_replace('/[\r\n]+/', ' ', $detail) ?: '', 0, 300),
        ], JSON_UNESCAPED_SLASHES) . "\n";

        if (is_file($this->auditFile) && @filesize($this->auditFile) > 1048576) {
            @rename($this->auditFile, $this->auditFile . '.1');
        }
        @file_put_contents($this->auditFile, $line, FILE_APPEND | LOCK_EX);
        if (DIRECTORY_SEPARATOR === '/') {
            @chmod($this->auditFile, 0600);
        }
    }

    /**
     * @return array<int, array<string,mixed>>
     */
    public function readRecentAudit(int $limit = 20): array
    {
        if (!is_file($this->auditFile) || !$this->isSafeRegularPath($this->auditFile)) {
            return [];
        }
        $lines = @file($this->auditFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }
        $slice = array_slice($lines, -$limit);
        $out = [];
        foreach (array_reverse($slice) as $line) {
            $dec = json_decode($line, true);
            if (is_array($dec)) {
                $out[] = $dec;
            }
        }
        return $out;
    }

    public static function maskSecret(string $secret): string
    {
        $len = strlen($secret);
        if ($len === 0) {
            return '';
        }
        if ($len <= 6) {
            return str_repeat('*', $len);
        }
        return substr($secret, 0, 3) . str_repeat('*', min(12, $len - 6)) . substr($secret, -3);
    }

    private function defaultConfig(): array
    {
        return [
            'lang' => '',
            'external_dns' => [
                'provider' => 'none',
                'api_token' => '',
                'email' => '',
                'webhook_url' => '',
                'zone_id' => '',
            ],
            'domain_dns' => [],
        ];
    }
}
