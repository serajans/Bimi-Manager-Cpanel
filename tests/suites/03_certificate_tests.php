<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/TestHarness.php';

echo "=== [Group C] VMC/CMC Certificate, MVA Trust, Logotype SVG & CRL Tests ===\n";

t_assert(!VmcValidator::validatePemContent('not a cert', 'example.com', 'tr')['ok'], 'VmcValidator rejects non-PEM content');

// Wildcard SAN single-label match rules
$matchMethod = new ReflectionMethod(VmcValidator::class, 'domainMatchesSan');
$matchMethod->setAccessible(true);
t_assert(
    $matchMethod->invoke(null, 'mail.example.com', ['*.example.com']) === true
    && $matchMethod->invoke(null, 'a.b.example.com', ['*.example.com']) === false
    && $matchMethod->invoke(null, 'example.com', ['*.example.com']) === false,
    'VmcValidator enforces single-label wildcard SAN matching'
);

// Helper: mutate X.509 Validity dates inside TBS DER and re-sign with $caKey
$resignWithDates = static function (string $pem, $caKey, string $notBeforeUtc, string $notAfterUtc): ?string {
    $der = X509Asn1Helper::pemToDer($pem, 'CERTIFICATE');
    if ($der === null) {
        return null;
    }
    $cert = X509Asn1Helper::readTlv($der, 0);
    if ($cert === null) {
        return null;
    }
    $certParts = X509Asn1Helper::readSequenceChildren($cert['content']);
    if (count($certParts) < 3) {
        return null;
    }
    $tbsFields = X509Asn1Helper::readSequenceChildren($certParts[0]['content']);
    $idx = ($tbsFields[0]['class'] === 2 && $tbsFields[0]['tag'] === 0) ? 1 : 0;
    // Validity is at $idx + 3
    $newValidity = X509Asn1Helper::wrapTlv(
        0x30,
        X509Asn1Helper::wrapTlv(0x17, $notBeforeUtc) . X509Asn1Helper::wrapTlv(0x17, $notAfterUtc)
    );
    $tbsContent = '';
    foreach ($tbsFields as $pos => $node) {
        $tbsContent .= ($pos === $idx + 3) ? $newValidity : $node['raw'];
    }
    $newTbs = X509Asn1Helper::wrapTlv(0x30, $tbsContent);
    $sig = '';
    if (!@openssl_sign($newTbs, $sig, $caKey, OPENSSL_ALGO_SHA256)) {
        return null;
    }
    $full = X509Asn1Helper::wrapTlv(0x30, $newTbs . $certParts[1]['raw'] . X509Asn1Helper::wrapTlv(0x03, "\x00" . $sig));
    return "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($full), 64, "\n") . "-----END CERTIFICATE-----\n";
};

// Helper: build genuine signed DER CRL (empty or with revoked serial)
$buildSignedCrl = static function (string $issuerPem, $issuerKey, string $revokedSerialBytes = ''): ?string {
    $issuerMeta = X509Asn1Helper::parseX509Details($issuerPem);
    if (empty($issuerMeta['subject_raw'])) {
        return null;
    }
    $sha256Alg = X509Asn1Helper::wrapTlv(0x30, X509Asn1Helper::encodeOid('1.2.840.113549.1.1.11') . "\x05\x00");
    $thisUpd = X509Asn1Helper::wrapTlv(0x17, gmdate('ymdHis', time() - 60) . 'Z');
    $nextUpd = X509Asn1Helper::wrapTlv(0x17, gmdate('ymdHis', time() + 86400) . 'Z');
    $revSeq = '';
    if ($revokedSerialBytes !== '') {
        $entry = X509Asn1Helper::wrapTlv(
            0x30,
            X509Asn1Helper::wrapTlv(0x02, $revokedSerialBytes) . X509Asn1Helper::wrapTlv(0x17, gmdate('ymdHis', time() - 30) . 'Z')
        );
        $revSeq = X509Asn1Helper::wrapTlv(0x30, $entry);
    }
    $tbs = X509Asn1Helper::wrapTlv(0x30, $sha256Alg . $issuerMeta['subject_raw'] . $thisUpd . $nextUpd . $revSeq);
    $sig = '';
    if (!@openssl_sign($tbs, $sig, $issuerKey, OPENSSL_ALGO_SHA256)) {
        return null;
    }
    return X509Asn1Helper::wrapTlv(0x30, $tbs . $sha256Alg . X509Asn1Helper::wrapTlv(0x03, "\x00" . $sig));
};

$certWorkDir = dirname(__DIR__) . '/.tmp_certs_' . uniqid();
@mkdir($certWorkDir, 0700, true);

if (function_exists('openssl_pkey_new') && function_exists('openssl_csr_sign')) {
    $safeSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><rect width="100" height="100" fill="#0f4c81"/></svg>';
    $evilSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Evil</title><script>alert(1)</script><rect width="100" height="100"/></svg>';
    $safeDataUri = 'data:image/svg+xml;base64,' . base64_encode($safeSvg);
    $evilDataUri = 'data:image/svg+xml;base64,' . base64_encode($evilSvg);

    $cfgPath = $certWorkDir . '/openssl.cnf';
    $cnf = <<<CNF
oid_section = new_oids
[new_oids]
bimiMarkType = 1.3.6.1.4.1.53087.1.13
[req]
distinguished_name = dn
[dn]
[root_ext]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[inter_ext]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[vmc_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = 1.3.6.1.5.5.7.3.31
subjectAltName = DNS:example.com
crlDistributionPoints = URI:http://crl.example.com/mva.crl
1.3.6.1.5.5.7.1.12 = ASN1:SEQUENCE:logotype_seq
[logotype_seq]
uri = IA5STRING:{$safeDataUri}
[vmc_evil_svg_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = 1.3.6.1.5.5.7.3.31
subjectAltName = DNS:example.com
1.3.6.1.5.5.7.1.12 = ASN1:SEQUENCE:evil_logo_seq
[evil_logo_seq]
uri = IA5STRING:{$evilDataUri}
[vmc_nologo_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = 1.3.6.1.5.5.7.3.31
subjectAltName = DNS:example.com
[tls_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:example.com
CNF;
    file_put_contents($cfgPath, $cnf);

    $rootKey = @openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $cfgPath]);
    if ($rootKey !== false) {
        $rootCsr = openssl_csr_new(['commonName' => 'Test MVA Root CA', 'organizationName' => 'Test MVA Authority'], $rootKey, ['config' => $cfgPath]);
        $rootCert = openssl_csr_sign($rootCsr, null, $rootKey, 3650, ['config' => $cfgPath, 'x509_extensions' => 'root_ext'], 1);
        openssl_x509_export($rootCert, $rootPem);
        $mvaFile = $certWorkDir . '/mva_roots.pem';
        file_put_contents($mvaFile, $rootPem);

        // Unrelated non-MVA root for untrusted root test
        $otherKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $cfgPath]);
        $otherCsr = openssl_csr_new(['commonName' => 'Untrusted Generic CA', 'organizationName' => 'Other CA'], $otherKey, ['config' => $cfgPath]);
        $otherRoot = openssl_csr_sign($otherCsr, null, $otherKey, 365, ['config' => $cfgPath, 'x509_extensions' => 'root_ext'], 99);
        openssl_x509_export($otherRoot, $otherRootPem);
        $otherCaFile = $certWorkDir . '/other_root.pem';
        file_put_contents($otherCaFile, $otherRootPem);

        // Intermediate MVA CA signed by MVA Root
        $interKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $cfgPath]);
        $interCsr = openssl_csr_new(['commonName' => 'Test MVA Intermediate CA', 'organizationName' => 'Test MVA Authority'], $interKey, ['config' => $cfgPath]);
        $interCert = openssl_csr_sign($interCsr, $rootCert, $rootKey, 1825, ['config' => $cfgPath, 'x509_extensions' => 'inter_ext'], 2);
        openssl_x509_export($interCert, $interPem);

        $leafKey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA, 'config' => $cfgPath]);

        // Valid VMC signed by Intermediate MVA
        $vmcCsr = openssl_csr_new(['commonName' => 'example.com', 'organizationName' => 'Example Brand', 'bimiMarkType' => 'Registered Mark'], $leafKey, ['config' => $cfgPath]);
        $vmcCert = openssl_csr_sign($vmcCsr, $interCert, $interKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_ext'], 42);
        openssl_x509_export($vmcCert, $vmcPem);

        $vmcDerInfo = X509Asn1Helper::parseX509Details($vmcPem);
        $cleanCrlDer = $buildSignedCrl($interPem, $interKey, '');
        $revokedCrlDer = $buildSignedCrl($interPem, $interKey, $vmcDerInfo['serial_bytes']);

        // C1: Valid VMC with full chain + embedded SVG + clean CRL -> GOOD & VERIFIED
        $vmcGood = VmcValidator::validatePemContent($vmcPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], [
            'http_fn' => static function () use ($cleanCrlDer): array {
                return ['ok' => true, 'status' => 200, 'body' => $cleanCrlDer, 'error' => ''];
            },
        ]);
        t_assert(
            $vmcGood['ok'] && $vmcGood['cert']['mva_verified'] && $vmcGood['cert']['mark_type'] === 'VMC'
            && $vmcGood['cert']['embedded_svg_valid'] && $vmcGood['cert']['revocation_status'] === 'good' && $vmcGood['cert']['crl_checked'],
            'VmcValidator validates VMC with intermediate chain, MVA root, embedded SVG, and signed CRL'
        );

        // C2: Valid CMC (Prior Use Mark OID 1.3.6.1.4.1.53087.1.13) -> classifies accurately as CMC
        $cmcCsr = openssl_csr_new(['commonName' => 'example.com', 'organizationName' => 'Example Brand', 'bimiMarkType' => 'Prior Use Mark'], $leafKey, ['config' => $cfgPath]);
        $cmcCert = openssl_csr_sign($cmcCsr, $interCert, $interKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_ext'], 43);
        openssl_x509_export($cmcCert, $cmcPem);
        $cmcGood = VmcValidator::validatePemContent($cmcPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], [
            'http_fn' => static function (): array {
                return ['ok' => false, 'status' => 504, 'body' => '', 'error' => 'Timeout'];
            },
        ]);
        t_assert(
            $cmcGood['ok'] && $cmcGood['cert']['mark_type'] === 'CMC' && $cmcGood['cert']['revocation_status'] === 'unchecked' && !$cmcGood['cert']['crl_checked'] && !empty($cmcGood['warnings']),
            'VmcValidator classifies CMC via markType OID and explicitly reports when CRL/OCSP is unchecked'
        );

        // C3: Revoked VMC rejected via signed CRL
        $vmcRevoked = VmcValidator::validatePemContent($vmcPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], [
            'http_fn' => static function () use ($revokedCrlDer): array {
                return ['ok' => true, 'status' => 200, 'body' => $revokedCrlDer, 'error' => ''];
            },
        ]);
        t_assert(!$vmcRevoked['ok'] && $vmcRevoked['cert']['revocation_status'] === 'revoked', 'VmcValidator rejects revoked certificate listed in signed CRL');

        // C3b: Direct OCSP BasicOCSPResponse verification (good & revoked) via X509Asn1Helper
        $buildBasicOcsp = static function (string $issuerPem, $issuerKey, string $serialBytes, int $certStatusTag): ?string {
            $issuerMeta = X509Asn1Helper::parseX509Details($issuerPem);
            if (empty($issuerMeta['subject_raw']) || empty($issuerMeta['spki_key_bytes'])) {
                return null;
            }
            $sha1Alg = X509Asn1Helper::wrapTlv(0x30, X509Asn1Helper::encodeOid('1.3.14.3.2.26') . "\x05\x00");
            $certId = X509Asn1Helper::wrapTlv(
                0x30,
                $sha1Alg
                . X509Asn1Helper::wrapTlv(0x04, sha1((string)$issuerMeta['subject_raw'], true))
                . X509Asn1Helper::wrapTlv(0x04, sha1((string)$issuerMeta['spki_key_bytes'], true))
                . X509Asn1Helper::wrapTlv(0x02, $serialBytes)
            );
            // certStatus: [0] NULL = good (0x80 0x00), [1] constructed revoked (0xA1 ...)
            if ($certStatusTag === 0) {
                $statusNode = "\x80\x00";
            } else {
                $statusNode = X509Asn1Helper::wrapTlv(0xA1, X509Asn1Helper::wrapTlv(0x18, gmdate('YmdHis', time() - 60) . 'Z'));
            }
            $thisUpd = X509Asn1Helper::wrapTlv(0x18, gmdate('YmdHis', time() - 60) . 'Z');
            $nextUpd = X509Asn1Helper::wrapTlv(0xA0, X509Asn1Helper::wrapTlv(0x18, gmdate('YmdHis', time() + 3600) . 'Z'));
            $singleResp = X509Asn1Helper::wrapTlv(0x30, $certId . $statusNode . $thisUpd . $nextUpd);
            $responsesSeq = X509Asn1Helper::wrapTlv(0x30, $singleResp);
            $responderId = X509Asn1Helper::wrapTlv(0xA1, (string)$issuerMeta['subject_raw']);
            $producedAt = X509Asn1Helper::wrapTlv(0x18, gmdate('YmdHis') . 'Z');
            $tbsResp = X509Asn1Helper::wrapTlv(0x30, $responderId . $producedAt . $responsesSeq);
            $sigAlg = X509Asn1Helper::wrapTlv(0x30, X509Asn1Helper::encodeOid('1.2.840.113549.1.1.11') . "\x05\x00");
            $sig = '';
            if (!@openssl_sign($tbsResp, $sig, $issuerKey, OPENSSL_ALGO_SHA256)) {
                return null;
            }
            $basic = X509Asn1Helper::wrapTlv(0x30, $tbsResp . $sigAlg . X509Asn1Helper::wrapTlv(0x03, "\x00" . $sig));
            $respBytes = X509Asn1Helper::wrapTlv(0x30, X509Asn1Helper::encodeOid('1.3.6.1.5.5.7.48.1.1') . X509Asn1Helper::wrapTlv(0x04, $basic));
            return X509Asn1Helper::wrapTlv(0x30, "\x0a\x01\x00" . X509Asn1Helper::wrapTlv(0xA0, $respBytes));
        };
        $ocspGoodDer = $buildBasicOcsp($interPem, $interKey, $vmcDerInfo['serial_bytes'], 0);
        $ocspRevDer = $buildBasicOcsp($interPem, $interKey, $vmcDerInfo['serial_bytes'], 1);
        $ocspGoodChk = $ocspGoodDer ? X509Asn1Helper::parseAndVerifyOcspResponse($ocspGoodDer, $vmcDerInfo['serial_bytes'], $interPem) : ['status' => 'error'];
        $ocspRevChk = $ocspRevDer ? X509Asn1Helper::parseAndVerifyOcspResponse($ocspRevDer, $vmcDerInfo['serial_bytes'], $interPem) : ['status' => 'error'];
        t_assert($ocspGoodChk['status'] === 'good' && $ocspRevChk['status'] === 'revoked', 'X509Asn1Helper verifies signed BasicOCSPResponse good & revoked statuses');

        // C4: Expired certificate rejected
        $expiredPem = $resignWithDates($vmcPem, $interKey, '20200101000000Z', '20210101000000Z');
        $expRes = VmcValidator::validatePemContent($expiredPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$expRes['ok'] && stripos(implode(' ', $expRes['errors']), 'expired') !== false, 'VmcValidator rejects expired certificate');

        // C5: Not-yet-valid certificate rejected
        $futurePem = $resignWithDates($vmcPem, $interKey, '20350101000000Z', '20360101000000Z');
        $futRes = VmcValidator::validatePemContent($futurePem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$futRes['ok'] && stripos(implode(' ', $futRes['errors']), 'not valid yet') !== false, 'VmcValidator rejects not-yet-valid future certificate');

        // C6: Wrong SAN domain rejected
        $wrongSan = VmcValidator::validatePemContent($vmcPem . "\n" . $interPem, 'other.org', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$wrongSan['ok'], 'VmcValidator rejects SAN domain mismatch');

        // C7: Non-BIMI TLS certificate (missing EKU & Logotype) rejected
        $tlsCsr = openssl_csr_new(['commonName' => 'example.com'], $leafKey, ['config' => $cfgPath]);
        $tlsCert = openssl_csr_sign($tlsCsr, $interCert, $interKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'tls_ext'], 44);
        openssl_x509_export($tlsCert, $tlsPem);
        $tlsRes = VmcValidator::validatePemContent($tlsPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$tlsRes['ok'] && !$tlsRes['cert']['has_bimi_eku'] && !$tlsRes['cert']['has_logotype'], 'VmcValidator rejects regular TLS certificate missing EKU & Logotype');

        // C8: Missing Logotype extension rejected
        $noLogoCsr = openssl_csr_new(['commonName' => 'example.com', 'bimiMarkType' => 'Registered Mark'], $leafKey, ['config' => $cfgPath]);
        $noLogoCert = openssl_csr_sign($noLogoCsr, $interCert, $interKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_nologo_ext'], 45);
        openssl_x509_export($noLogoCert, $noLogoPem);
        $noLogoRes = VmcValidator::validatePemContent($noLogoPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$noLogoRes['ok'] && !$noLogoRes['cert']['has_logotype'], 'VmcValidator rejects certificate missing Logotype extension');

        // C9: Unsafe <script> embedded SVG inside Logotype rejected
        $evilSvgCsr = openssl_csr_new(['commonName' => 'example.com', 'bimiMarkType' => 'Registered Mark'], $leafKey, ['config' => $cfgPath]);
        $evilSvgCert = openssl_csr_sign($evilSvgCsr, $interCert, $interKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_evil_svg_ext'], 46);
        openssl_x509_export($evilSvgCert, $evilSvgPem);
        $evilSvgRes = VmcValidator::validatePemContent($evilSvgPem . "\n" . $interPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$evilSvgRes['ok'] && !$evilSvgRes['cert']['embedded_svg_valid'], 'VmcValidator rejects certificate whose embedded Logotype SVG contains <script>');

        // C10: Missing intermediate certificate rejected
        $missingInter = VmcValidator::validatePemContent($vmcPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$missingInter['ok'] && !$missingInter['cert']['mva_verified'], 'VmcValidator rejects leaf certificate missing required intermediate CA');

        // C11: Untrusted root rejected & Self-signed rejected & missing MVA bundle rejected
        $untrustedRoot = VmcValidator::validatePemContent($vmcPem . "\n" . $interPem, 'example.com', 'en', [$otherCaFile], ['check_revocation' => false]);
        t_assert(!$untrustedRoot['ok'] && !$untrustedRoot['cert']['mva_verified'], 'VmcValidator rejects certificate signed by untrusted root');

        $selfCsr = openssl_csr_new(['commonName' => 'example.com'], $leafKey, ['config' => $cfgPath]);
        $selfCert = openssl_csr_sign($selfCsr, null, $leafKey, 90, ['config' => $cfgPath, 'x509_extensions' => 'vmc_ext'], 47);
        openssl_x509_export($selfCert, $selfPem);
        $selfRes = VmcValidator::validatePemContent($selfPem, 'example.com', 'en', [$mvaFile], ['check_revocation' => false]);
        t_assert(!$selfRes['ok'], 'VmcValidator strictly rejects self-signed certificate');

        // When no $caBundlePaths override is passed and /var/cpanel/bimi_manager/vmc-roots.pem does not exist locally
        if (!is_file(VmcValidator::MVA_ROOTS_PATH)) {
            $noMvaRes = VmcValidator::validatePemContent($vmcPem . "\n" . $interPem, 'example.com', 'en', null, ['check_revocation' => false]);
            t_assert(!$noMvaRes['ok'] && !$noMvaRes['cert']['mva_verified'], 'VmcValidator never marks cert valid when authorized MVA root bundle is missing');
        }
    } else {
        t_skip('Local OpenSSL key generation unavailable');
    }
} else {
    t_skip('Local PHP CLI openssl extension not enabled');
}

t_rm_dir($certWorkDir);
t_finish_if_standalone(__FILE__);
