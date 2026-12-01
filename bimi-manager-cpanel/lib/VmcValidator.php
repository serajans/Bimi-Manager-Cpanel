<?php
declare(strict_types=1);

/**
 * Fetches and inspects BIMI VMC/CMC PEM certificates using OpenSSL.
 */
class VmcValidator
{
    public static function validateUrl(string $url, string $domain, string $lang = 'tr'): array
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

        return self::validatePemContent($resp['body'], $domain, $lang);
    }

    public static function validatePemContent(string $pem, string $domain, string $lang = 'tr'): array
    {
        $errors = [];
        $warnings = [];
        $domain = strtolower(rtrim(trim($domain), '.'));

        if (!function_exists('openssl_x509_parse')) {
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

        $leafPem = $matches[0][0];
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
                $warnings[] = $lang === 'en'
                    ? 'No DNS Subject Alternative Name (SAN) found on certificate.'
                    : 'Sertifikada DNS SAN (Subject Alternative Name) alanı görülmedi.';
            } elseif (!self::domainMatchesSan($domain, $sanDomains)) {
                $errors[] = $lang === 'en'
                    ? 'Certificate SAN (' . implode(', ', $sanDomains) . ') does not match domain ' . $domain . '.'
                    : 'Sertifika SAN alanları (' . implode(', ', $sanDomains) . ') ' . $domain . ' alan adı ile eşleşmiyor.';
            }
        }

        // Check BIMI EKU (1.3.6.1.5.5.7.3.31) & Logotype extension (1.3.6.1.5.5.7.1.12)
        $eku = (string)($extensions['extendedKeyUsage'] ?? '');
        $hasBimiEku = stripos($eku, '1.3.6.1.5.5.7.3.31') !== false
            || stripos($eku, 'Brand Indicator for Message Identification') !== false;
        if (!$hasBimiEku) {
            $warnings[] = $lang === 'en'
                ? 'BIMI EKU OID (1.3.6.1.5.5.7.3.31) was not explicitly detected in Extended Key Usage.'
                : 'Extended Key Usage içinde BIMI EKU OID (1.3.6.1.5.5.7.3.31) açıkça görülmedi.';
        }

        $hasLogotype = false;
        foreach ($extensions as $extKey => $_extVal) {
            if (strpos((string)$extKey, '1.3.6.1.5.5.7.1.12') !== false || stripos((string)$extKey, 'logotype') !== false) {
                $hasLogotype = true;
                break;
            }
        }
        if (!$hasLogotype) {
            $warnings[] = $lang === 'en'
                ? 'PKIX Logotype extension (1.3.6.1.5.5.7.1.12) was not detected; confirm this is a valid VMC/CMC.'
                : 'PKIX Logotype uzantısı (1.3.6.1.5.5.7.1.12) görülmedi; geçerli bir VMC/CMC olduğunu doğrulayın.';
        }

        // Detect Mark Type (VMC vs CMC) from subject or extensions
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
            'errors' => $errors,
            'warnings' => $warnings,
            'cert' => [
                'chain_count' => count($matches[0]),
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

    private static function domainMatchesSan(string $domain, array $sanDomains): bool
    {
        foreach ($sanDomains as $san) {
            if ($san === $domain) {
                return true;
            }
            if (bimi_starts_with($san, '*.')) {
                $base = substr($san, 2);
                $suffix = '.' . $base;
                if (substr($domain, -strlen($suffix)) === $suffix) {
                    return true;
                }
            }
        }
        return false;
    }
}
