<?php
declare(strict_types=1);

/**
 * Offline-capable and updatable Public Suffix List (PSL) organizational domain resolver.
 * Supports Mozilla PSL syntax: exact rules, wildcard (*.suffix), and exception (!host.suffix).
 * Reads updatable override at /var/cpanel/bimi_manager/public_suffix_list.dat when present,
 * otherwise falls back to the bundled lib/data/public_suffix_list.dat.
 */
class PublicSuffixList
{
    public const SYSTEM_PSL_PATH = '/var/cpanel/bimi_manager/public_suffix_list.dat';

    /** @var array<string, bool> */
    private array $exact = [];
    /** @var array<string, bool> */
    private array $wildcards = [];
    /** @var array<string, bool> */
    private array $exceptions = [];
    private string $sourcePath;

    private static ?self $defaultInstance = null;

    public function __construct(?string $pslFilePath = null)
    {
        $bundled = __DIR__ . DIRECTORY_SEPARATOR . 'data' . DIRECTORY_SEPARATOR . 'public_suffix_list.dat';
        if ($pslFilePath !== null && $pslFilePath !== '') {
            $chosen = $pslFilePath;
        } elseif (is_file(self::SYSTEM_PSL_PATH) && is_readable(self::SYSTEM_PSL_PATH)) {
            $chosen = self::SYSTEM_PSL_PATH;
        } else {
            $chosen = $bundled;
        }
        $this->sourcePath = $chosen;
        $this->loadFromFile($chosen);
    }

    public static function getDefault(): self
    {
        if (self::$defaultInstance === null) {
            self::$defaultInstance = new self();
        }
        return self::$defaultInstance;
    }

    public function getSourcePath(): string
    {
        return $this->sourcePath;
    }

    public function getRuleCount(): int
    {
        return count($this->exact) + count($this->wildcards) + count($this->exceptions);
    }

    private function loadFromFile(string $path): void
    {
        if (!is_file($path)) {
            return;
        }
        $raw = @file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return;
        }
        foreach (preg_split('/\r?\n/', $raw) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || bimi_starts_with($line, '//')) {
                continue;
            }
            // Strip any whitespace per PSL specification (each line is one rule before first whitespace)
            $rule = preg_split('/\s+/', $line)[0] ?? '';
            $rule = strtolower(rtrim($rule, '.'));
            if ($rule === '') {
                continue;
            }
            $isException = ($rule[0] === '!');
            $cleanRule = $isException ? substr($rule, 1) : $rule;
            $asciiRule = self::toAsciiDomain($cleanRule);
            if ($asciiRule === '') {
                continue;
            }
            if ($isException) {
                $this->exceptions[$asciiRule] = true;
            } elseif (bimi_starts_with($asciiRule, '*.')) {
                $this->wildcards[substr($asciiRule, 2)] = true;
            } else {
                $this->exact[$asciiRule] = true;
            }
        }
    }

    /**
     * Resolves the registered organizational domain (eTLD+1) using RFC/Mozilla PSL rules.
     */
    public function resolveOrganizationalDomain(string $domain): string
    {
        $domain = self::toAsciiDomain(strtolower(rtrim(trim($domain), '.')));
        if ($domain === '' || strpos($domain, '.') === false) {
            return $domain;
        }
        $labels = explode('.', $domain);
        $count = count($labels);
        if ($count <= 1) {
            return $domain;
        }

        // Prevailing PSL rule defaults to implicit "*" (1 public suffix label)
        $winningSuffixLabels = 1;
        $bestMatchLen = 0;

        for ($i = 0; $i < $count; $i++) {
            $candidate = implode('.', array_slice($labels, $i));
            $candidateLen = $count - $i;

            if (isset($this->exceptions[$candidate])) {
                // Exception rule takes highest priority; its leftmost label is part of organizational domain
                $suffixLen = max(1, $candidateLen - 1);
                return $count > $suffixLen
                    ? implode('.', array_slice($labels, -($suffixLen + 1)))
                    : $domain;
            }

            if (isset($this->exact[$candidate]) && $candidateLen > $bestMatchLen) {
                $bestMatchLen = $candidateLen;
                $winningSuffixLabels = $candidateLen;
            }

            if ($i + 1 < $count) {
                $parent = implode('.', array_slice($labels, $i + 1));
                if (isset($this->wildcards[$parent]) && $candidateLen > $bestMatchLen) {
                    $bestMatchLen = $candidateLen;
                    $winningSuffixLabels = $candidateLen;
                }
            }
        }

        if ($count <= $winningSuffixLabels) {
            return $domain;
        }
        return implode('.', array_slice($labels, -($winningSuffixLabels + 1)));
    }

    private static function toAsciiDomain(string $host): string
    {
        $host = strtolower(rtrim(trim($host), '.'));
        if ($host === '') {
            return '';
        }
        if (preg_match('/[^\x20-\x7e]/', $host) && function_exists('idn_to_ascii')) {
            $flags = defined('IDNA_DEFAULT') ? IDNA_DEFAULT : 0;
            $variant = defined('INTL_IDNA_VARIANT_UTS46') ? INTL_IDNA_VARIANT_UTS46 : 0;
            $ascii = @idn_to_ascii($host, $flags, $variant);
            if (is_string($ascii) && $ascii !== '') {
                return strtolower($ascii);
            }
        }
        return $host;
    }
}
