<?php
declare(strict_types=1);

/**
 * Fetches and strictly verifies BIMI VMC/CMC PEM certificates via OpenSSL:
 * - Requires valid PEM X.509 certificate(s)
 * - Requires non-expired validity dates
 * - Requires SAN DNS match for target domain
 * - Requires BIMI EKU OID (1.3.6.1.5.5.7.3.31)
 * - Requires PKIX Logotype extension (1.3.6.1.5.5.7.1.12)
 * - Verifies cryptographic signature chain against trusted CA / MVA roots
 */
class VmcValidator
{
    public static function validateUrl(string $url, string $domain, string $lang = 'tr', ?array $caBundlePaths = null): array
    {
        $url = trim($url);
        if ($url === '') {
            return [
                'ok' => true,
                'status' => 'empty',
                'errors' => [],
                'warnings' => [
                    $lang === 'en'
                        ? 'No VMC/CMC URL configured. Mailbox providers such as Gmail and Apple Mail require a VMC or CMC to display the logo.'
                        : 'VMC/CMC sertifika URL girilmedi. Gmail ve Apple Mail gibi sağlayıcılar logo gösterimi için VMC veya CMC gerektirir.',
                ],
                'cert' => null,
            ];
        }
        if (!bimi_valid_https_url($url)) {
            return [
                'ok' => false,
                'status' => 'error',
                'errors' => [$lang === 'en' ? 'VMC/CMC URL must be a valid HTTPS URL.' : 'VMC/CMC adresi geçerli bir HTTPS URL olmalıdır.'],
                'warnings' => [],
                'cert' => null,
            ];
        }

        $resp = bimi_http_get($url, 262144, 10);
        if (!$resp['ok']) {
            return [
                'ok' => false,
                'status' => 'error',
                'errors' => [($lang === 'en' ? 'Could not fetch VMC/CMC PEM file: ' : 'VMC/CMC PEM dosyası alınamadı: ') . $resp['error']],
                'warnings' => [],
                'cert' => null,
            ];
        }

        return self::validatePemContent($resp['body'], $domain, $lang, $caBundlePaths);
    }

    /**
     * @param array<int, string>|null $caBundlePaths Optional explicit CA bundle file paths for trust verification
     */
    public static function validatePemContent(string $pem, string $domain, string $lang = 'tr', ?array $caBundlePaths = null): array
    {
        $errors = [];
        $warnings = [];
        $domain = strtolower(rtrim(trim($domain), '.'));

        if (!function_exists('openssl_x509_parse') || !function_exists('openssl_x509_read')) {
            return [
                'ok' => false,
                'status' => 'error',
                'errors' => [$lang === 'en' ? 'PHP OpenSSL extension is required.' : 'PHP OpenSSL eklentisi gereklidir.'],
                'warnings' => [],
                'cert' => null,
            ];
        }

        preg_match_all('/-----BEGIN CERTIFICATE-----\s+.+?\s+-----END CERTIFICATE-----/s', $pem, $matches);
        if (empty($matches[0])) {
            $errors[] = $lang === 'en'
                ? 'Response does not contain a valid PEM X.509 certificate block.'
                : 'Dosya geçerli bir PEM X.509 sertifika bloğu içermiyor.';
            return ['ok' => false, 'status' => 'error', 'errors' => $errors, 'warnings' => $warnings, 'cert' => null];
        }

        $chainPems = $matches[0];
        $leafPem = $chainPems[0];
        $parsed = @openssl_x509_parse($leafPem, false);
        if (!is_array($parsed)) {
            $errors[] = $lang === 'en' ? 'Failed to parse X.509 certificate.' : 'X.509 sertifikası ayrıştırılamadı.';
            return ['ok' => false, 'status' => 'error', 'errors' => $errors, 'warnings' => $warnings, 'cert' => null];
        }

        $now = time();
        $validFrom = (int)($parsed['validFrom_time_t'] ?? 0);
        $validTo = (int)($parsed['validTo_time_t'] ?? 0);
        $daysRemaining = $validTo > 0 ? (int)floor(($validTo - $now) / 86400) : 0;

        if ($validFrom > $now) {
            $errors[] = $lang === 'en' ? 'Certificate is not valid yet.' : 'Sertifika henüz geçerlilik tarihine ulaşmamış.';
        }
        if ($validTo > 0 && $validTo < $now) {
            $errors[] = $lang === 'en' ? 'Certificate has expired.' : 'Sertifikanın geçerlilik süresi dolmuş.';
        } elseif ($daysRemaining >= 0 && $daysRemaining <= 30) {
            $warnings[] = $lang === 'en'
                ? 'Certificate expires in ' . $daysRemaining . ' days.'
                : 'Sertifikanın bitmesine ' . $daysRemaining . ' gün kaldı.';
        }

        // SAN domain match (mandatory)
        $extensions = is_array($parsed['extensions'] ?? null) ? $parsed['extensions'] : [];
        $sanRaw = (string)($extensions['subjectAltName'] ?? '');
        $sanDomains = [];
        if ($sanRaw !== '') {
            foreach (explode(',', $sanRaw) as $part) {
                $part = trim($part);
                if (stripos($part, 'DNS:') === 0) {
                    $sanDomains[] = strtolower(trim(substr($part, 4)));
                }
            }
        }

        if ($domain !== '') {
            if (empty($sanDomains)) {
                $errors[] = $lang === 'en'
                    ? 'Certificate is missing DNS Subject Alternative Name (SAN).'
                    : 'Sertifikada DNS SAN (Subject Alternative Name) alanı bulunamadı.';
            } elseif (!self::domainMatchesSan($domain, $sanDomains)) {
                $errors[] = $lang === 'en'
                    ? 'Certificate SAN (' . implode(', ', $sanDomains) . ') does not match domain ' . $domain . '.'
                    : 'Sertifika SAN alanları (' . implode(', ', $sanDomains) . ') ' . $domain . ' alan adı ile eşleşmiyor.';
            }
        }

        // BIMI EKU OID (1.3.6.1.5.5.7.3.31) - mandatory per BIMI VMC/CMC spec
        $eku = (string)($extensions['extendedKeyUsage'] ?? '');
        $hasBimiEku = stripos($eku, '1.3.6.1.5.5.7.3.31') !== false
            || stripos($eku, 'Brand Indicator for Message Identification') !== false;
        if (!$hasBimiEku) {
            $errors[] = $lang === 'en'
                ? 'Missing required BIMI Extended Key Usage OID (1.3.6.1.5.5.7.3.31). This is not a valid VMC/CMC.'
                : 'Zorunlu BIMI Extended Key Usage OID (1.3.6.1.5.5.7.3.31) bulunamadı. Geçerli bir VMC/CMC sertifikası değil.';
        }

        // PKIX Logotype extension (1.3.6.1.5.5.7.1.12) - mandatory per BIMI VMC/CMC spec
        $hasLogotype = false;
        foreach ($extensions as $extKey => $_extVal) {
            if (strpos((string)$extKey, '1.3.6.1.5.5.7.1.12') !== false || stripos((string)$extKey, 'logotype') !== false) {
                $hasLogotype = true;
                break;
            }
        }
        if (!$hasLogotype) {
            $errors[] = $lang === 'en'
                ? 'Missing required PKIX Logotype extension (1.3.6.1.5.5.7.1.12).'
                : 'Zorunlu PKIX Logotype uzantısı (1.3.6.1.5.5.7.1.12) bulunamadı.';
        }

        // Cryptographic signature & trusted CA chain verification
        $chainVerified = self::verifyTrustChain($chainPems, $caBundlePaths, $errors, $warnings, $lang);

        // Detect Mark Type (VMC vs CMC)
        $markType = 'VMC/CMC';
        $flatJson = json_encode($parsed) ?: '';
        if (stripos($flatJson, 'Prior Use') !== false || stripos($flatJson, 'Common Mark') !== false) {
            $markType = 'CMC';
        } elseif (stripos($flatJson, 'Registered Mark') !== false || stripos($flatJson, 'Government Mark') !== false) {
            $markType = 'VMC';
        }

        $subject = is_array($parsed['subject'] ?? null) ? $parsed['subject'] : [];
        $issuer = is_array($parsed['issuer'] ?? null) ? $parsed['issuer'] : [];

        return [
            'ok' => empty($errors),
            'status' => empty($errors) ? 'ok' : 'error',
            'errors' => array_values(array_unique($errors)),
            'warnings' => array_values(array_unique($warnings)),
            'cert' => [
                'chain_count' => count($chainPems),
                'chain_verified' => $chainVerified,
                'subject_cn' => (string)($subject['commonName'] ?? $subject['CN'] ?? ''),
                'subject_o' => (string)($subject['organizationName'] ?? $subject['O'] ?? ''),
                'issuer_o' => (string)($issuer['organizationName'] ?? $issuer['O'] ?? $issuer['commonName'] ?? $issuer['CN'] ?? ''),
                'valid_from' => $validFrom > 0 ? gmdate('Y-m-d', $validFrom) : '',
                'valid_to' => $validTo > 0 ? gmdate('Y-m-d', $validTo) : '',
                'days_remaining' => $daysRemaining,
                'san_domains' => $sanDomains,
                'has_bimi_eku' => $hasBimiEku,
                'has_logotype' => $hasLogotype,
                'mark_type' => $markType,
            ],
        ];
    }

    private static function verifyTrustChain(array $chainPems, ?array $caBundlePaths, array &$errors, array &$warnings, string $lang): bool
    {
        $leaf = @openssl_x509_read($chainPems[0]);
        if ($leaf === false) {
            $errors[] = $lang === 'en' ? 'Could not load leaf certificate resource.' : 'Yaprak sertifika yüklenemedi.';
            return false;
        }

        // Reject self-signed leaf certificates outright
        if (function_exists('openssl_x509_verify')) {
            $leafPub = @openssl_pkey_get_public($leaf);
            if ($leafPub !== false && @openssl_x509_verify($leaf, $leafPub) === 1) {
                $errors[] = $lang === 'en'
                    ? 'Self-signed certificate rejected; BIMI requires a CA-issued VMC/CMC.'
                    : 'Kendinden imzalı (self-signed) sertifika reddedildi; BIMI için yetkili CA tarafından imzalanmış VMC/CMC gerekir.';
                return false;
            }
        }

        // Verify consecutive intermediate links inside PEM bundle if present
        if (count($chainPems) > 1 && function_exists('openssl_x509_verify')) {
            for ($i = 0; $i < count($chainPems) - 1; $i++) {
                $child = @openssl_x509_read($chainPems[$i]);
                $parent = @openssl_x509_read($chainPems[$i + 1]);
                $parentPub = $parent !== false ? @openssl_pkey_get_public($parent) : false;
                if ($child === false || $parent === false || $parentPub === false || @openssl_x509_verify($child, $parentPub) !== 1) {
                    $errors[] = $lang === 'en'
                        ? 'Certificate intermediate chain signature check failed at link #' . ($i + 1) . '.'
                        : 'Sertifika ara zincir imza doğrulaması #' . ($i + 1) . ' adımında başarısız oldu.';
                    return false;
                }
            }
        }

        $caFiles = self::discoverCaBundles($caBundlePaths);
        if (empty($caFiles)) {
            $errors[] = $lang === 'en'
                ? 'No trusted CA root bundle found on system; certificate trust chain could not be verified.'
                : 'Sistemde güvenilir CA kök sertifika paketi bulunamadı; sertifika güven zinciri doğrulanamadı.';
            return false;
        }

        $vmcRootsPath = '/var/cpanel/bimi_manager/vmc-roots.pem';
        $usingPinnedMvaBundle = (count($caFiles) === 1 && $caFiles[0] === $vmcRootsPath);
        $untrustedTemp = null;
        $purposeOk = false;
        try {
            if (count($chainPems) > 1) {
                $intermediates = implode("\n", array_slice($chainPems, 1)) . "\n";
                $tmp = @tempnam(sys_get_temp_dir(), 'bimi_chain_');
                if (is_string($tmp) && @file_put_contents($tmp, $intermediates) !== false) {
                    $untrustedTemp = $tmp;
                }
            }

            if ($untrustedTemp !== null) {
                $res = @openssl_x509_checkpurpose($leaf, X509_PURPOSE_ANY, $caFiles, $untrustedTemp);
            } else {
                $res = @openssl_x509_checkpurpose($leaf, X509_PURPOSE_ANY, $caFiles);
            }
            $purposeOk = ($res === true || $res === 1);
        } finally {
            if ($untrustedTemp !== null && is_file($untrustedTemp)) {
                @unlink($untrustedTemp);
            }
        }

        if (!$purposeOk) {
            $errors[] = $lang === 'en'
                ? 'Certificate trust chain verification against trusted CA roots failed (untrusted or incomplete chain).'
                : 'Sertifika güven zinciri güvenilir CA köklerine karşı doğrulanamadı (güvensiz veya eksik ara zincir).';
            if ($caBundlePaths === null && !$usingPinnedMvaBundle) {
                $warnings[] = $lang === 'en'
                    ? 'Tip: Place authorized BIMI MVA root certificates in ' . $vmcRootsPath . ' for dedicated VMC/CMC root validation.'
                    : 'İpucu: Özel VMC/CMC kök doğrulaması için yetkili BIMI MVA kök sertifikalarını ' . $vmcRootsPath . ' dosyasına ekleyebilirsiniz.';
            }
            return false;
        }

        if ($usingPinnedMvaBundle) {
            $warnings[] = $lang === 'en'
                ? 'Note: Chain verified against pinned BIMI MVA root bundle (' . $vmcRootsPath . ').'
                : 'Not: Zincir sabitlenmiş BIMI MVA kök paketiyle (' . $vmcRootsPath . ') doğrulandı.';
        } else {
            $warnings[] = $lang === 'en'
                ? 'Note: Chain verified against system CA roots; install ' . $vmcRootsPath . ' to pin authorized BIMI MVA roots.'
                : 'Not: Zincir sistemdeki CA kökleriyle doğrulandı; yalnızca yetkili BIMI MVA köklerini sabitlemek için ' . $vmcRootsPath . ' oluşturabilirsiniz.';
        }
        return true;
    }

    /**
     * @return array<int, string>
     */
    private static function discoverCaBundles(?array $override = null): array
    {
        if ($override !== null) {
            return array_values(array_filter($override, [self::class, 'isReadableBundle']));
        }
        $vmcRoots = '/var/cpanel/bimi_manager/vmc-roots.pem';
        if (self::isReadableBundle($vmcRoots)) {
            return [$vmcRoots];
        }
        $candidates = [
            '/etc/pki/tls/certs/ca-bundle.crt',
            '/etc/ssl/certs/ca-bundle.crt',
            '/etc/ssl/certs/ca-certificates.crt',
            '/etc/ssl/cert.pem',
        ];
        $found = [];
        foreach ($candidates as $path) {
            if (self::isReadableBundle($path)) {
                $found[] = $path;
            }
        }
        return $found;
    }

    private static function isReadableBundle(string $path): bool
    {
        if (!is_file($path)) {
            return false;
        }
        if (is_readable($path)) {
            return true;
        }
        $fh = @fopen($path, 'rb');
        if (is_resource($fh)) {
            fclose($fh);
            return true;
        }
        return false;
    }

    private static function domainMatchesSan(string $domain, array $sanDomains): bool
    {
        $domain = strtolower(rtrim($domain, '.'));
        foreach ($sanDomains as $san) {
            $san = strtolower(rtrim((string)$san, '.'));
            if ($san === $domain) {
                return true;
            }
            if (bimi_starts_with($san, '*.')) {
                $base = substr($san, 2);
                $suffix = '.' . $base;
                $suffixLen = strlen($suffix);
                if ($base !== '' && strlen($domain) > $suffixLen && substr($domain, -$suffixLen) === $suffix) {
                    $prefix = substr($domain, 0, -$suffixLen);
                    if ($prefix !== '' && strpos($prefix, '.') === false) {
                        return true;
                    }
                }
            }
        }
        return false;
    }
}
