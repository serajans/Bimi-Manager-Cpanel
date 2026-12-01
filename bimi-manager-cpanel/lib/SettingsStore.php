<?php
declare(strict_types=1);

/**
 * Persists plugin settings (external DNS tokens, language preference, CSRF secret)
 * cleanly inside account-isolated storage (~/.bimi_manager) or WHM root storage (/var/cpanel/bimi_manager).
 */
class SettingsStore
{
    private string $baseDir;
    private string $configFile;
    private string $secretFile;

    public function __construct(?string $baseDir = null)
    {
        if ($baseDir !== null && $baseDir !== '') {
            $this->baseDir = rtrim($baseDir, '/\\');
        } else {
            $home = self::detectHomeDir();
            $this->baseDir = $home . DIRECTORY_SEPARATOR . '.bimi_manager';
        }
        $this->configFile = $this->baseDir . DIRECTORY_SEPARATOR . 'config.json';
        $this->secretFile = $this->baseDir . DIRECTORY_SEPARATOR . '.csrf_secret';
    }

    public static function forWhm(): self
    {
        return new self('/var/cpanel/bimi_manager');
    }

    public static function forCpanelUser(?string $homeDir = null): self
    {
        $home = $homeDir ?: self::detectHomeDir();
        return new self(rtrim($home, '/\\') . DIRECTORY_SEPARATOR . '.bimi_manager');
    }

    private static function detectHomeDir(): string
    {
        if (!empty($_SERVER['HOME'])) {
            return (string)$_SERVER['HOME'];
        }
        $envHome = getenv('HOME');
        if (is_string($envHome) && $envHome !== '') {
            return $envHome;
        }
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $info = @posix_getpwuid(posix_geteuid());
            if (is_array($info) && !empty($info['dir'])) {
                return (string)$info['dir'];
            }
        }
        return sys_get_temp_dir();
    }

    private function ensureDir(): bool
    {
        if (is_dir($this->baseDir)) {
            return true;
        }
        return @mkdir($this->baseDir, 0700, true);
    }

    public function getOrCreateCsrfSecret(): string
    {
        if (is_file($this->secretFile)) {
            $val = trim((string)@file_get_contents($this->secretFile));
            if (strlen($val) >= 32) {
                return $val;
            }
        }
        if (!$this->ensureDir()) {
            return '';
        }
        try {
            $secret = bin2hex(random_bytes(32));
        } catch (Throwable $e) {
            $secret = hash('sha256', uniqid((string)mt_rand(), true));
        }
        if (@file_put_contents($this->secretFile, $secret, LOCK_EX) !== false) {
            if (DIRECTORY_SEPARATOR === '/') {
                @chmod($this->secretFile, 0600);
            }
            return $secret;
        }
        return '';
    }

    public function load(): array
    {
        if (!is_file($this->configFile)) {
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
        if (!$this->ensureDir()) {
            return false;
        }
        $merged = array_replace_recursive($this->defaultConfig(), $config);
        $json = json_encode($merged, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        if (!is_string($json)) {
            return false;
        }
        $ok = @file_put_contents($this->configFile, $json, LOCK_EX) !== false;
        if ($ok && DIRECTORY_SEPARATOR === '/') {
            @chmod($this->configFile, 0600);
        }
        return $ok;
    }

    public function getExternalDnsConfig(string $domain): array
    {
        $all = $this->load();
        $domainKey = strtolower(rtrim($domain, '.'));
        if (isset($all['domain_dns'][$domainKey]) && is_array($all['domain_dns'][$domainKey])) {
            return array_merge($all['external_dns'], $all['domain_dns'][$domainKey]);
        }
        return $all['external_dns'];
    }

    public function saveExternalDnsConfig(array $input, string $scopeDomain = ''): bool
    {
        $all = $this->load();
        $target = ($scopeDomain !== '') ? ($all['domain_dns'][strtolower($scopeDomain)] ?? $all['external_dns']) : $all['external_dns'];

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
            $target['api_token'] = trim((string)$input['api_token']);
        }

        if ($scopeDomain !== '') {
            $all['domain_dns'][strtolower($scopeDomain)] = $target;
        } else {
            $all['external_dns'] = $target;
        }
        return $this->save($all);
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
