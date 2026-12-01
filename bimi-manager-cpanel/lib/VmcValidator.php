<?php
declare(strict_types=1);

/**
 * Fetches and strictly verifies BIMI VMC/CMC PEM certificates via OpenSSL & X.509 ASN.1 DER:
 * - Parses PEM certificate chain and validates NotBefore / NotAfter
 * - Enforces exact or single-label wildcard DNS SAN match
 * - Requires BIMI EKU OID (1.3.6.1.5.5.7.3.31)
 * - Requires PKIX Logotype extension (1.3.6.1.5.5.7.1.12), extracts embedded SVG (raw/gzip) and validates via SvgTinyPsValidator
 * - Classifies VMC vs CMC via Subject markType OID (1.3.6.1.4.1.53087.1.13) and policy OIDs
 * - Separates authorized BIMI MVA root trust (/var/cpanel/bimi_manager/vmc-roots.pem) from generic OS CA bundles
 * - Performs SSRF-safe OCSP / CRL revocation checks and explicitly reports when revocation is unchecked
 */
class VmcValidator
{
    public const MVA_ROOTS_PATH = '/var/cpanel/bimi_manager/vmc-roots.pem';

    public static function validateUrl(
        string $url,
        string $domain,
        string $lang = 'tr',
        ?array $caBundlePaths = null,
        array $options = []
    ): array {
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

        return self::validatePemContent($resp['body'], $domain, $lang, $caBundlePaths, $options);
    }

    /**
     * @param array<int, string>|null $caBundlePaths Explicit MVA CA bundle paths (used when provided; otherwise requires /var/cpanel/bimi_manager/vmc-roots.pem)
     * @param array<string, mixed> $options Optional controls: check_revocation (bool), http_fn (callable for CRL/OCSP), crl_issuer_pem (string)
     */
    public static function validatePemContent(
        string $pem,
        string $domain,
        string $lang = 'tr',
        ?array $caBundlePaths = null,
        array $options = []
    ): array {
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

        $derDetails = X509Asn1Helper::parseX509Details($leafPem);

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

        // PKIX Logotype extension (1.3.6.1.5.5.7.1.12) & embedded SVG verification
        $hasLogotypeExt = isset($derDetails['extensions']['1.3.6.1.5.5.7.1.12']);
        if (!$hasLogotypeExt) {
            foreach ($extensions as $extKey => $_extVal) {
                if (strpos((string)$extKey, '1.3.6.1.5.5.7.1.12') !== false || stripos((string)$extKey, 'logotype') !== false) {
                    $hasLogotypeExt = true;
                    break;
                }
            }
        }

        $embeddedSvgValid = false;
        $embeddedSvgSha256 = '';
        if (!$hasLogotypeExt) {
            $errors[] = $lang === 'en'
                ? 'Missing required PKIX Logotype extension (1.3.6.1.5.5.7.1.12).'
                : 'Zorunlu PKIX Logotype uzantısı (1.3.6.1.5.5.7.1.12) bulunamadı.';
        } else {
            $logoOctets = (string)($derDetails['extensions']['1.3.6.1.5.5.7.1.12'] ?? '');
            $logoData = X509Asn1Helper::extractLogotypeSvg($logoOctets);
            if (!$logoData['found'] || $logoData['svg'] === null) {
                $errors[] = $lang === 'en'
                    ? 'PKIX Logotype extension lacks valid embedded SVG logo: ' . $logoData['error']
                    : 'PKIX Logotype uzantısında geçerli gömülü SVG logosu bulunamadı: ' . $logoData['error'];
            } else {
                $svgRes = SvgTinyPsValidator::validate($logoData['svg'], $lang);
                $embeddedSvgSha256 = (string)($svgRes['info']['sha256'] ?? '');
                if (!$svgRes['ok']) {
                    $errors[] = $lang === 'en'
                        ? 'Embedded certificate SVG logo failed Tiny-PS validation: ' . implode('; ', $svgRes['errors'])
                        : 'Sertifikaya gömülü SVG logosu Tiny-PS doğrulamasından geçemedi: ' . implode('; ', $svgRes['errors']);
                } else {
                    $embeddedSvgValid = true;
                }
            }
        }

        // Separate MVA root verification from generic OS CA trust
        $trust = self::verifyTrustChains($chainPems, $caBundlePaths, $errors, $warnings, $lang);

        // Revocation checking (OCSP + CRL) — always explicit if unchecked
        $revocation = ['status' => 'unchecked', 'crl_checked' => false, 'ocsp_checked' => false, 'detail' => ''];
        if (($options['check_revocation'] ?? true) === true) {
            $revocation = self::checkRevocationStatus($leafPem, $chainPems, $parsed, $derDetails, $trust['mva_bundles'], $options);
            if ($revocation['status'] === 'revoked') {
                $errors[] = $lang === 'en'
                    ? 'Certificate has been REVOKED (' . $revocation['detail'] . ').'
                    : 'Sertifika İPTAL EDİLMİŞTİR (' . $revocation['detail'] . ').';
            } elseif ($revocation['status'] !== 'good') {
                $warnings[] = $lang === 'en'
                    ? 'Revocation check (CRL/OCSP) could not be completed: ' . $revocation['detail'] . ' Certificate revocation status is unverified.'
                    : 'Sertifika iptal kontrolü (CRL/OCSP) gerçekleştirilemedi: ' . $revocation['detail'] . ' İptal durumu doğrulanmamış sayılmalıdır.';
            }
        } else {
            $warnings[] = $lang === 'en'
                ? 'CRL/OCSP revocation check was skipped; revocation status is unverified.'
                : 'CRL/OCSP iptal kontrolü atlandı; iptal durumu doğrulanmadı.';
        }

        // VMC vs CMC classification via Subject markType OID (1.3.6.1.4.1.53087.1.13) & CertificatePolicies
        $subject = is_array($parsed['subject'] ?? null) ? $parsed['subject'] : [];
        $issuer = is_array($parsed['issuer'] ?? null) ? $parsed['issuer'] : [];
        $classification = self::classifyMarkCertificate($subject, $derDetails, $extensions, $warnings, $lang);

        return [
            'ok' => empty($errors),
            'status' => empty($errors) ? 'ok' : 'error',
            'errors' => array_values(array_unique($errors)),
            'warnings' => array_values(array_unique($warnings)),
            'cert' => [
                'chain_count' => count($chainPems),
                'chain_verified' => $trust['mva_verified'],
                'mva_verified' => $trust['mva_verified'],
                'os_ca_verified' => $trust['os_ca_verified'],
                'has_intermediate' => count($chainPems) > 1,
                'subject_cn' => (string)($subject['commonName'] ?? $subject['CN'] ?? ''),
                'subject_o' => (string)($subject['organizationName'] ?? $subject['O'] ?? ''),
                'issuer_o' => (string)($issuer['organizationName'] ?? $issuer['O'] ?? $issuer['commonName'] ?? $issuer['CN'] ?? ''),
                'valid_from' => $validFrom > 0 ? gmdate('Y-m-d', $validFrom) : '',
                'valid_to' => $validTo > 0 ? gmdate('Y-m-d', $validTo) : '',
                'days_remaining' => $daysRemaining,
                'san_domains' => $sanDomains,
                'has_bimi_eku' => $hasBimiEku,
                'has_logotype' => $hasLogotypeExt,
                'embedded_svg_valid' => $embeddedSvgValid,
                'embedded_svg_sha256' => $embeddedSvgSha256,
                'mark_type' => $classification['type'],
                'mark_type_raw' => $classification['raw'],
                'policy_oids' => $derDetails['policy_oids'],
                'revocation_status' => $revocation['status'],
                'crl_checked' => $revocation['crl_checked'],
                'ocsp_checked' => $revocation['ocsp_checked'],
            ],
        ];
    }

    /**
     * Evaluates BIMI MVA roots strictly separately from generic system OS CA bundles.
     *
     * @return array{mva_verified:bool,os_ca_verified:bool,mva_bundles:array<int,string>}
     */
    private static function verifyTrustChains(array $chainPems, ?array $caBundlePaths, array &$errors, array &$warnings, string $lang): array
    {
        $leaf = @openssl_x509_read($chainPems[0]);
        if ($leaf === false) {
            $errors[] = $lang === 'en' ? 'Could not load leaf certificate resource.' : 'Yaprak sertifika yüklenemedi.';
            return ['mva_verified' => false, 'os_ca_verified' => false, 'mva_bundles' => []];
        }

        // Reject self-signed leaf certificates outright
        if (function_exists('openssl_x509_verify')) {
            $leafPub = @openssl_pkey_get_public($leaf);
            if ($leafPub !== false && @openssl_x509_verify($leaf, $leafPub) === 1) {
                $errors[] = $lang === 'en'
                    ? 'Self-signed certificate rejected; BIMI requires a CA-issued VMC/CMC.'
                    : 'Kendinden imzalı (self-signed) sertifika reddedildi; BIMI için yetkili CA tarafından imzalanmış VMC/CMC gerekir.';
                return ['mva_verified' => false, 'os_ca_verified' => false, 'mva_bundles' => []];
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
                    return ['mva_verified' => false, 'os_ca_verified' => false, 'mva_bundles' => []];
                }
            }
        }

        $untrustedTemp = null;
        $mvaBundles = self::discoverMvaBundles($caBundlePaths);
        $systemBundles = $caBundlePaths === null ? self::discoverSystemCaBundles() : [];

        $mvaVerified = false;
        $osCaVerified = false;

        try {
            if (count($chainPems) > 1) {
                $intermediates = implode("\n", array_slice($chainPems, 1)) . "\n";
                $tmp = @tempnam(sys_get_temp_dir(), 'bimi_chain_');
                if (is_string($tmp) && @file_put_contents($tmp, $intermediates) !== false) {
                    $untrustedTemp = $tmp;
                }
            }

            if (!empty($systemBundles)) {
                $osRes = $untrustedTemp !== null
                    ? @openssl_x509_checkpurpose($leaf, X509_PURPOSE_ANY, $systemBundles, $untrustedTemp)
                    : @openssl_x509_checkpurpose($leaf, X509_PURPOSE_ANY, $systemBundles);
                $osCaVerified = ($osRes === true || $osRes === 1);
            }

            if (!empty($mvaBundles)) {
                $mvaRes = $untrustedTemp !== null
                    ? @openssl_x509_checkpurpose($leaf, X509_PURPOSE_ANY, $mvaBundles, $untrustedTemp)
                    : @openssl_x509_checkpurpose($leaf, X509_PURPOSE_ANY, $mvaBundles);
                $mvaVerified = ($mvaRes === true || $mvaRes === 1);
            }
        } finally {
            if ($untrustedTemp !== null && is_file($untrustedTemp)) {
                @unlink($untrustedTemp);
            }
        }

        if (empty($mvaBundles)) {
            $errors[] = $lang === 'en'
                ? 'Authorized BIMI MVA root bundle missing (' . self::MVA_ROOTS_PATH . '). Certificate cannot be marked valid without MVA root verification' . ($osCaVerified ? ' (generic OS CA check passed separately).' : '.')
                : 'Yetkili BIMI MVA kök sertifika paketi bulunamadı (' . self::MVA_ROOTS_PATH . '). MVA kök doğrulaması olmadan sertifika kesin geçerli kabul edilmez' . ($osCaVerified ? ' (genel sistem CA doğrulaması ayrı geçti).' : '.');
            return ['mva_verified' => false, 'os_ca_verified' => $osCaVerified, 'mva_bundles' => []];
        }

        if (!$mvaVerified) {
            $suffix = $osCaVerified
                ? ($lang === 'en' ? ' (Generic OS CA chain passed, which does NOT authorize a BIMI MVA.)' : ' (Genel sistem CA zinciri geçse bile bu yetkili BIMI MVA kanıtı değildir.)')
                : '';
            $errors[] = ($lang === 'en'
                ? 'Certificate trust chain failed verification against authorized BIMI MVA roots (missing intermediate or untrusted root).'
                : 'Sertifika güven zinciri yetkili BIMI MVA köklerine karşı doğrulanamadı (eksik ara sertifika veya güvenilmeyen kök).') . $suffix;
            return ['mva_verified' => false, 'os_ca_verified' => $osCaVerified, 'mva_bundles' => $mvaBundles];
        }

        return ['mva_verified' => true, 'os_ca_verified' => $osCaVerified, 'mva_bundles' => $mvaBundles];
    }

    /**
     * Checks OCSP first (if AIA responder URI + issuer cert available), then CRL distribution point.
     *
     * @return array{status:string,crl_checked:bool,ocsp_checked:bool,detail:string}
     */
    private static function checkRevocationStatus(
        string $leafPem,
        array $chainPems,
        array $parsed,
        array $derDetails,
        array $mvaBundles,
        array $options
    ): array {
        $extensions = is_array($parsed['extensions'] ?? null) ? $parsed['extensions'] : [];
        $ocspUrl = '';
        $crlUrl = '';

        if (!empty($extensions['authorityInfoAccess']) && preg_match('/OCSP\s*-\s*URI:\s*(https?:\/\/[^\s\r\n]+)/i', (string)$extensions['authorityInfoAccess'], $om)) {
            $ocspUrl = trim($om[1]);
        }
        if (!empty($extensions['crlDistributionPoints']) && preg_match('/URI:\s*(https?:\/\/[^\s\r\n]+)/i', (string)$extensions['crlDistributionPoints'], $cm)) {
            $crlUrl = trim($cm[1]);
        }

        if ($ocspUrl === '' && $crlUrl === '') {
            return ['status' => 'unchecked', 'crl_checked' => false, 'ocsp_checked' => false, 'detail' => 'No OCSP or CRL distribution point present in certificate.'];
        }

        $issuerPem = (string)($options['crl_issuer_pem'] ?? '');
        if ($issuerPem === '') {
            $issuerPem = self::resolveDirectIssuerPem($leafPem, $chainPems, $mvaBundles) ?? '';
        }
        if ($issuerPem === '') {
            return ['status' => 'unchecked', 'crl_checked' => false, 'ocsp_checked' => false, 'detail' => 'Direct issuer certificate unavailable to verify OCSP/CRL signatures.'];
        }

        $httpFn = $options['http_fn'] ?? static function (string $method, string $url, array $headers, ?string $body): array {
            return bimi_crl_http_fetch($method, $url, $headers, $body, 524288, 5);
        };
        $leafSerialBytes = (string)($derDetails['serial_bytes'] ?? '');
        $lastDetail = '';

        if ($ocspUrl !== '' && $leafSerialBytes !== '') {
            $issuerMeta = X509Asn1Helper::parseX509Details($issuerPem);
            $ocspReq = X509Asn1Helper::buildOcspRequest($leafSerialBytes, $issuerMeta);
            if ($ocspReq !== null) {
                $resp = $httpFn('POST', $ocspUrl, ['Content-Type: application/ocsp-request', 'Accept: application/ocsp-response'], $ocspReq);
                if (!empty($resp['ok']) && !empty($resp['body'])) {
                    $ocspCheck = X509Asn1Helper::parseAndVerifyOcspResponse((string)$resp['body'], $leafSerialBytes, $issuerPem);
                    if ($ocspCheck['status'] === 'revoked') {
                        return ['status' => 'revoked', 'crl_checked' => false, 'ocsp_checked' => true, 'detail' => $ocspCheck['detail']];
                    }
                    if ($ocspCheck['status'] === 'good') {
                        return ['status' => 'good', 'crl_checked' => false, 'ocsp_checked' => true, 'detail' => $ocspCheck['detail']];
                    }
                    $lastDetail = $ocspCheck['detail'];
                } else {
                    $lastDetail = 'OCSP request failed: ' . ($resp['error'] ?: 'HTTP error');
                }
            }
        }

        if ($crlUrl !== '' && $leafSerialBytes !== '') {
            $crlRes = $httpFn('GET', $crlUrl, [], null);
            if (!empty($crlRes['ok']) && !empty($crlRes['body'])) {
                $crlCheck = X509Asn1Helper::verifyAndCheckCrl((string)$crlRes['body'], $leafSerialBytes, $issuerPem);
                if ($crlCheck['status'] === 'revoked') {
                    return ['status' => 'revoked', 'crl_checked' => true, 'ocsp_checked' => false, 'detail' => $crlCheck['detail']];
                }
                if ($crlCheck['status'] === 'good') {
                    return ['status' => 'good', 'crl_checked' => true, 'ocsp_checked' => false, 'detail' => $crlCheck['detail']];
                }
                $lastDetail = $crlCheck['detail'];
            } else {
                $lastDetail = ($lastDetail !== '' ? $lastDetail . '; ' : '') . 'CRL fetch failed: ' . ($crlRes['error'] ?: 'HTTP error');
            }
        }

        return ['status' => 'unchecked', 'crl_checked' => false, 'ocsp_checked' => false, 'detail' => $lastDetail ?: 'Revocation responder unreachable.'];
    }

    private static function resolveDirectIssuerPem(string $leafPem, array $chainPems, array $mvaBundles): ?string
    {
        if (count($chainPems) > 1) {
            return $chainPems[1];
        }
        $leaf = @openssl_x509_read($leafPem);
        if ($leaf === false || !function_exists('openssl_x509_verify')) {
            return null;
        }
        foreach ($mvaBundles as $bundlePath) {
            $content = @file_get_contents($bundlePath);
            if (!is_string($content)) {
                continue;
            }
            preg_match_all('/-----BEGIN CERTIFICATE-----\s+.+?\s+-----END CERTIFICATE-----/s', $content, $certs);
            foreach (($certs[0] ?? []) as $candPem) {
                $cand = @openssl_x509_read($candPem);
                $pub = $cand !== false ? @openssl_pkey_get_public($cand) : false;
                if ($pub !== false && @openssl_x509_verify($leaf, $pub) === 1) {
                    return $candPem;
                }
            }
        }
        return null;
    }

    /**
     * Classifies VMC vs CMC strictly via BIMI Subject OID 1.3.6.1.4.1.53087.1.13 (markType)
     * and policy OIDs rather than free-text search across the entire certificate dump.
     *
     * @return array{type:string,raw:string}
     */
    private static function classifyMarkCertificate(array $subject, array $derDetails, array $extensions, array &$warnings, string $lang): array
    {
        $markRaw = trim((string)(
            $derDetails['subject_oids']['1.3.6.1.4.1.53087.1.13']
            ?? $subject['1.3.6.1.4.1.53087.1.13']
            ?? $subject['markType']
            ?? ''
        ));

        $markNorm = strtolower($markRaw);
        if ($markNorm !== '') {
            if (strpos($markNorm, 'prior use') !== false || strpos($markNorm, 'modified registered') !== false || strpos($markNorm, 'common mark') !== false) {
                return ['type' => 'CMC', 'raw' => $markRaw];
            }
            if (strpos($markNorm, 'registered mark') !== false || strpos($markNorm, 'government mark') !== false) {
                return ['type' => 'VMC', 'raw' => $markRaw];
            }
        }

        // Secondary signal: certificatePolicies BIMI OIDs if markType was formatted differently
        $polText = strtolower((string)($extensions['certificatePolicies'] ?? ''));
        $policyOids = $derDetails['policy_oids'] ?? [];
        $hasBimiPolicyArc = false;
        foreach ($policyOids as $poid) {
            if (bimi_starts_with($poid, '1.3.6.1.4.1.53087.')) {
                $hasBimiPolicyArc = true;
                break;
            }
        }
        if ($markNorm === '' && ($hasBimiPolicyArc || strpos($polText, '1.3.6.1.4.1.53087') !== false)) {
            $warnings[] = $lang === 'en'
                ? 'Subject markType OID (1.3.6.1.4.1.53087.1.13) was not found; exact VMC/CMC classification is indeterminate.'
                : 'Sertifika Subject alanında markType OID (1.3.6.1.4.1.53087.1.13) bulunamadı; VMC/CMC ayrımı kesin belirlenemedi.';
            return ['type' => 'VMC/CMC', 'raw' => ''];
        }

        if ($markNorm === '') {
            $warnings[] = $lang === 'en'
                ? 'Missing BIMI Subject markType OID (1.3.6.1.4.1.53087.1.13); confirm certificate carries valid VMC or CMC profile OIDs.'
                : 'Sertifikada BIMI markType OID (1.3.6.1.4.1.53087.1.13) eksik; geçerli bir VMC/CMC profili olduğundan emin olun.';
        }

        return ['type' => 'VMC/CMC', 'raw' => $markRaw];
    }

    /**
     * @return array<int, string>
     */
    private static function discoverMvaBundles(?array $override = null): array
    {
        if ($override !== null) {
            return array_values(array_filter($override, [self::class, 'isReadableBundle']));
        }
        return self::isReadableBundle(self::MVA_ROOTS_PATH) ? [self::MVA_ROOTS_PATH] : [];
    }

    /**
     * @return array<int, string>
     */
    private static function discoverSystemCaBundles(): array
    {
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
