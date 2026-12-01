<?php
declare(strict_types=1);

/**
 * Pure-PHP bounds-checked ASN.1 DER parser for X.509 BIMI VMC/CMC certificates:
 * - Extracts Subject attribute OIDs (e.g., 1.3.6.1.4.1.53087.1.13 markType)
 * - Extracts CertificatePolicies OIDs and extension OCTET STRINGs
 * - Extracts and decodes RFC 3709 Logotype SVG data (1.3.6.1.5.5.7.1.12, raw or gzipped)
 * - Verifies and searches X.509 DER CRLs and builds/parses basic OCSP queries cleanly
 */
class X509Asn1Helper
{
    private const MAX_SVG_DECOMPRESS_BYTES = 65536;

    /**
     * Converts PEM certificate or CRL into binary DER.
     */
    public static function pemToDer(string $pem, string $label = 'CERTIFICATE'): ?string
    {
        $pattern = '/-----BEGIN ' . preg_quote($label, '/') . '-----\s+([A-Za-z0-9+\/=\r\n]+)\s+-----END ' . preg_quote($label, '/') . '-----/s';
        if (!preg_match($pattern, $pem, $m)) {
            return null;
        }
        $b64 = preg_replace('/\s+/', '', $m[1]);
        if (!is_string($b64) || $b64 === '') {
            return null;
        }
        $der = base64_decode($b64, true);
        return (is_string($der) && $der !== '') ? $der : null;
    }

    /**
     * Parses a single DER TLV element at $offset without recursion overflow.
     *
     * @return array{tag_byte:int,tag:int,class:int,constructed:bool,header_len:int,content:string,raw:string,next:int}|null
     */
    public static function readTlv(string $der, int $offset): ?array
    {
        $total = strlen($der);
        if ($offset < 0 || $offset + 2 > $total) {
            return null;
        }
        $first = ord($der[$offset]);
        $class = ($first >> 6) & 0x03;
        $constructed = (($first & 0x20) !== 0);
        $tagNum = $first & 0x1F;
        $pos = $offset + 1;

        if ($tagNum === 0x1F) {
            $tagNum = 0;
            $count = 0;
            while ($pos < $total && $count < 5) {
                $b = ord($der[$pos++]);
                $tagNum = ($tagNum << 7) | ($b & 0x7F);
                $count++;
                if (($b & 0x80) === 0) {
                    break;
                }
            }
            if ($pos >= $total) {
                return null;
            }
        }

        if ($pos >= $total) {
            return null;
        }
        $lenByte = ord($der[$pos++]);
        if (($lenByte & 0x80) === 0) {
            $length = $lenByte;
        } else {
            $numOctets = $lenByte & 0x7F;
            if ($numOctets === 0 || $numOctets > 4 || $pos + $numOctets > $total) {
                return null; // Reject indefinite lengths or integer overflow
            }
            $length = 0;
            for ($i = 0; $i < $numOctets; $i++) {
                $length = ($length << 8) | ord($der[$pos++]);
            }
        }

        if ($length < 0 || $pos + $length > $total) {
            return null;
        }

        $headerLen = $pos - $offset;
        return [
            'tag_byte' => $first,
            'tag' => $tagNum,
            'class' => $class,
            'constructed' => $constructed,
            'header_len' => $headerLen,
            'content' => substr($der, $pos, $length),
            'raw' => substr($der, $offset, $headerLen + $length),
            'next' => $pos + $length,
        ];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public static function readSequenceChildren(string $bytes): array
    {
        $children = [];
        $offset = 0;
        $len = strlen($bytes);
        while ($offset < $len && count($children) < 512) {
            $node = self::readTlv($bytes, $offset);
            if ($node === null) {
                break;
            }
            $children[] = $node;
            if ($node['next'] <= $offset) {
                break;
            }
            $offset = $node['next'];
        }
        return $children;
    }

    public static function decodeOid(string $bytes): string
    {
        $len = strlen($bytes);
        if ($len === 0) {
            return '';
        }
        $first = ord($bytes[0]);
        $arcs = [(int)floor($first / 40), $first % 40];
        $val = 0;
        for ($i = 1; $i < $len && count($arcs) < 32; $i++) {
            $b = ord($bytes[$i]);
            $val = ($val << 7) | ($b & 0x7F);
            if (($b & 0x80) === 0) {
                $arcs[] = $val;
                $val = 0;
            }
        }
        return implode('.', $arcs);
    }

    public static function encodeOid(string $oid): string
    {
        $parts = array_map('intval', explode('.', $oid));
        if (count($parts) < 2) {
            return '';
        }
        $out = chr($parts[0] * 40 + $parts[1]);
        for ($i = 2; $i < count($parts); $i++) {
            $n = $parts[$i];
            if ($n === 0) {
                $out .= "\x00";
                continue;
            }
            $bytes = [];
            while ($n > 0) {
                $bytes[] = $n & 0x7F;
                $n >>= 7;
            }
            $bytes = array_reverse($bytes);
            $last = count($bytes) - 1;
            for ($j = 0; $j < $last; $j++) {
                $out .= chr($bytes[$j] | 0x80);
            }
            $out .= chr($bytes[$last]);
        }
        return self::wrapTlv(0x06, $out);
    }

    public static function wrapTlv(int $tagByte, string $content): string
    {
        $len = strlen($content);
        if ($len < 128) {
            return chr($tagByte) . chr($len) . $content;
        }
        $lenBytes = '';
        $tmp = $len;
        while ($tmp > 0) {
            $lenBytes = chr($tmp & 0xFF) . $lenBytes;
            $tmp >>= 8;
        }
        return chr($tagByte) . chr(0x80 | strlen($lenBytes)) . $lenBytes . $content;
    }

    /**
     * Parses X.509 PEM certificate DER structure for Subject OIDs, Policy OIDs,
     * Logotype extension bytes, Issuer DN DER, SPKI key bytes, and serial bytes.
     *
     * @return array<string, mixed>
     */
    public static function parseX509Details(string $pem): array
    {
        $empty = [
            'ok' => false,
            'serial_bytes' => '',
            'issuer_raw' => '',
            'subject_raw' => '',
            'spki_key_bytes' => '',
            'subject_oids' => [],
            'policy_oids' => [],
            'extensions' => [],
        ];
        $der = self::pemToDer($pem, 'CERTIFICATE');
        if ($der === null) {
            return $empty;
        }
        $cert = self::readTlv($der, 0);
        if ($cert === null || $cert['tag_byte'] !== 0x30) {
            return $empty;
        }
        $certChildren = self::readSequenceChildren($cert['content']);
        if (empty($certChildren) || $certChildren[0]['tag_byte'] !== 0x30) {
            return $empty;
        }
        $tbsFields = self::readSequenceChildren($certChildren[0]['content']);
        if (count($tbsFields) < 6) {
            return $empty;
        }

        $idx = 0;
        if ($tbsFields[0]['class'] === 2 && $tbsFields[0]['tag'] === 0) {
            $idx = 1; // Optional explicit [0] version
        }
        if ($idx + 5 >= count($tbsFields)) {
            return $empty;
        }

        $serialNode = $tbsFields[$idx];
        // $idx+1 = signature alg
        $issuerNode = $tbsFields[$idx + 2];
        // $idx+3 = validity
        $subjectNode = $tbsFields[$idx + 4];
        $spkiNode = $tbsFields[$idx + 5];

        $spkiKeyBytes = '';
        foreach (self::readSequenceChildren($spkiNode['content']) as $spkiChild) {
            if ($spkiChild['tag_byte'] === 0x03 && strlen($spkiChild['content']) > 1) {
                // BIT STRING: strip leading unused-bits octet
                $spkiKeyBytes = substr($spkiChild['content'], 1);
                break;
            }
        }

        $subjectOids = self::extractNameOids($subjectNode['content']);
        $extensions = [];
        $policyOids = [];

        for ($k = $idx + 6; $k < count($tbsFields); $k++) {
            $field = $tbsFields[$k];
            if ($field['class'] === 2 && $field['tag'] === 3) { // [3] EXPLICIT extensions
                $extSeq = self::readTlv($field['content'], 0);
                if ($extSeq !== null && $extSeq['tag_byte'] === 0x30) {
                    foreach (self::readSequenceChildren($extSeq['content']) as $extNode) {
                        $ec = self::readSequenceChildren($extNode['content']);
                        if (count($ec) >= 2 && $ec[0]['tag_byte'] === 0x06) {
                            $oid = self::decodeOid($ec[0]['content']);
                            $valNode = end($ec);
                            if (is_array($valNode) && $valNode['tag_byte'] === 0x04) {
                                $extensions[$oid] = $valNode['content'];
                            }
                        }
                    }
                }
            }
        }

        if (isset($extensions['2.5.29.32'])) {
            $policyOids = self::extractPolicyOids($extensions['2.5.29.32']);
        }

        return [
            'ok' => true,
            'serial_bytes' => $serialNode['content'],
            'issuer_raw' => $issuerNode['raw'],
            'subject_raw' => $subjectNode['raw'],
            'spki_key_bytes' => $spkiKeyBytes,
            'subject_oids' => $subjectOids,
            'policy_oids' => $policyOids,
            'extensions' => $extensions,
        ];
    }

    /**
     * @return array<string, string>
     */
    private static function extractNameOids(string $rdnSeqContent): array
    {
        $oids = [];
        foreach (self::readSequenceChildren($rdnSeqContent) as $setNode) {
            foreach (self::readSequenceChildren($setNode['content']) as $attrNode) {
                $pair = self::readSequenceChildren($attrNode['content']);
                if (count($pair) >= 2 && $pair[0]['tag_byte'] === 0x06) {
                    $oid = self::decodeOid($pair[0]['content']);
                    $oids[$oid] = trim($pair[1]['content']);
                }
            }
        }
        return $oids;
    }

    /**
     * @return array<int, string>
     */
    private static function extractPolicyOids(string $extOctets): array
    {
        $seq = self::readTlv($extOctets, 0);
        if ($seq === null || $seq['tag_byte'] !== 0x30) {
            return [];
        }
        $out = [];
        foreach (self::readSequenceChildren($seq['content']) as $polInfo) {
            $children = self::readSequenceChildren($polInfo['content']);
            if (!empty($children) && $children[0]['tag_byte'] === 0x06) {
                $out[] = self::decodeOid($children[0]['content']);
            }
        }
        return $out;
    }

    /**
     * Extracts and safely decodes embedded SVG logo data from RFC 3709 Logotype extension (1.3.6.1.5.5.7.1.12).
     *
     * @return array{found:bool,svg:?string,media_type:string,compressed:bool,external_uri:string,error:string}
     */
    public static function extractLogotypeSvg(string $extOctets): array
    {
        $strings = [];
        self::collectStringsAndUris($extOctets, $strings, 0);

        $externalUri = '';
        foreach ($strings as $candidate) {
            if (preg_match('#^https?://#i', $candidate) && $externalUri === '') {
                $externalUri = $candidate;
            }
            if (preg_match('/^data:(image\/svg\+xml(?:\+gzip)?)(?:;charset=[^;,]+)?(?:;(base64))?,(.*)$/is', $candidate, $m)) {
                $mediaType = strtolower($m[1]);
                $isBase64 = strtolower((string)$m[2]) === 'base64';
                $rawPayload = $m[3];
                if ($isBase64) {
                    $decoded = base64_decode(preg_replace('/\s+/', '', $rawPayload) ?: '', true);
                    if (!is_string($decoded) || $decoded === '') {
                        return ['found' => true, 'svg' => null, 'media_type' => $mediaType, 'compressed' => false, 'external_uri' => $externalUri, 'error' => 'Invalid base64 payload inside Logotype data URI.'];
                    }
                } else {
                    $decoded = rawurldecode($rawPayload);
                }

                $compressed = false;
                if (strlen($decoded) >= 2 && $decoded[0] === "\x1f" && $decoded[1] === "\x8b") {
                    $compressed = true;
                    if (!function_exists('gzdecode')) {
                        return ['found' => true, 'svg' => null, 'media_type' => $mediaType, 'compressed' => true, 'external_uri' => $externalUri, 'error' => 'Compressed SVGZ logotype cannot be decoded without zlib extension.'];
                    }
                    if (strlen($decoded) > self::MAX_SVG_DECOMPRESS_BYTES) {
                        return ['found' => true, 'svg' => null, 'media_type' => $mediaType, 'compressed' => true, 'external_uri' => $externalUri, 'error' => 'Compressed SVGZ payload exceeds size ceiling.'];
                    }
                    $unpacked = @gzdecode($decoded, self::MAX_SVG_DECOMPRESS_BYTES);
                    if (!is_string($unpacked) || $unpacked === '') {
                        return ['found' => true, 'svg' => null, 'media_type' => $mediaType, 'compressed' => true, 'external_uri' => $externalUri, 'error' => 'Corrupt gzip SVGZ payload inside Logotype extension.'];
                    }
                    $decoded = $unpacked;
                }

                return [
                    'found' => true,
                    'svg' => $decoded,
                    'media_type' => $mediaType,
                    'compressed' => $compressed,
                    'external_uri' => $externalUri,
                    'error' => '',
                ];
            }
        }

        return [
            'found' => false,
            'svg' => null,
            'media_type' => '',
            'compressed' => false,
            'external_uri' => $externalUri,
            'error' => $externalUri !== ''
                ? 'Logotype references external URI instead of embedded data:image/svg+xml payload.'
                : 'Logotype extension does not contain an embedded data:image/svg+xml logo.',
        ];
    }

    /**
     * @param array<int, string> $collected
     */
    private static function collectStringsAndUris(string $derBytes, array &$collected, int $depth): void
    {
        if ($depth > 14 || count($collected) >= 128) {
            return;
        }
        $offset = 0;
        $len = strlen($derBytes);
        while ($offset < $len && count($collected) < 128) {
            $node = self::readTlv($derBytes, $offset);
            if ($node === null) {
                break;
            }
            if ($node['constructed'] || ($node['class'] === 2 && strlen($node['content']) >= 2)) {
                self::collectStringsAndUris($node['content'], $collected, $depth + 1);
            }
            // IA5String (0x16), UTF8String (0x0C), VisibleString (0x1A), PrintableString (0x13), OctetString (0x04)
            if (in_array($node['tag_byte'], [0x16, 0x0C, 0x1A, 0x13, 0x04], true)) {
                $val = $node['content'];
                if ($node['tag_byte'] === 0x04 && (stripos($val, 'data:image/svg+xml') === 0 || preg_match('#^https?://#i', $val))) {
                    $collected[] = $val;
                } elseif ($node['tag_byte'] !== 0x04) {
                    $collected[] = $val;
                } elseif (strlen($val) >= 2 && ord($val[0]) === 0x30) {
                    // DER OctetString wrapping nested ASN.1
                    self::collectStringsAndUris($val, $collected, $depth + 1);
                }
            }
            if ($node['next'] <= $offset) {
                break;
            }
            $offset = $node['next'];
        }
    }

    /**
     * Parses ASN.1 UTCTime or GeneralizedTime to Unix timestamp.
     */
    public static function parseAsn1Time(string $timeStr, int $tagByte): ?int
    {
        $s = trim($timeStr);
        if ($tagByte === 0x17 && preg_match('/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/', $s, $m)) {
            $yy = (int)$m[1];
            $year = $yy >= 50 ? (1900 + $yy) : (2000 + $yy);
            $sec = $m[6] !== '' ? (int)$m[6] : 0;
            $ts = gmmktime((int)$m[4], (int)$m[5], $sec, (int)$m[2], (int)$m[3], $year);
            return is_int($ts) ? $ts : null;
        }
        if ($tagByte === 0x18 && preg_match('/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/', $s, $m)) {
            $sec = $m[6] !== '' ? (int)$m[6] : 0;
            $ts = gmmktime((int)$m[4], (int)$m[5], $sec, (int)$m[2], (int)$m[3], (int)$m[1]);
            return is_int($ts) ? $ts : null;
        }
        return null;
    }

    /**
     * Verifies X.509 CRL signature & freshness and searches for leaf certificate serial.
     *
     * @return array{status:string,revoked:bool,detail:string}
     */
    public static function verifyAndCheckCrl(string $crlBytes, string $leafSerialBytes, string $issuerPem): array
    {
        $der = self::pemToDer($crlBytes, 'X509 CRL') ?? $crlBytes;
        $crlSeq = self::readTlv($der, 0);
        if ($crlSeq === null || $crlSeq['tag_byte'] !== 0x30) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Invalid DER CRL structure.'];
        }
        $parts = self::readSequenceChildren($crlSeq['content']);
        if (count($parts) < 3 || $parts[0]['tag_byte'] !== 0x30 || $parts[1]['tag_byte'] !== 0x30 || $parts[2]['tag_byte'] !== 0x03) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Incomplete X.509 CRL sequence.'];
        }

        $tbsNode = $parts[0];
        $algSeq = self::readSequenceChildren($parts[1]['content']);
        $sigAlgOid = (!empty($algSeq) && $algSeq[0]['tag_byte'] === 0x06) ? self::decodeOid($algSeq[0]['content']) : '';
        $sigBits = substr($parts[2]['content'], 1);

        $opensslAlg = self::mapSignatureAlg($sigAlgOid);
        if ($opensslAlg === null) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Unsupported CRL signature algorithm OID: ' . $sigAlgOid];
        }

        $issuerPub = @openssl_pkey_get_public($issuerPem);
        if ($issuerPub === false || @openssl_verify($tbsNode['raw'], $sigBits, $issuerPub, $opensslAlg) !== 1) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'CRL cryptographic signature verification failed against issuer certificate.'];
        }

        $tbsChildren = self::readSequenceChildren($tbsNode['content']);
        $idx = 0;
        if (!empty($tbsChildren) && $tbsChildren[0]['tag_byte'] === 0x02) {
            $idx = 1; // Optional version v2
        }
        // $idx = signature, $idx+1 = issuer, $idx+2 = thisUpdate
        if ($idx + 2 >= count($tbsChildren)) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Malformed TBS CRL fields.'];
        }
        $thisUpdateNode = $tbsChildren[$idx + 2];
        $thisTs = self::parseAsn1Time($thisUpdateNode['content'], $thisUpdateNode['tag_byte']);
        if ($thisTs === null || $thisTs > time() + 300) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'CRL thisUpdate is invalid or in the future.'];
        }

        $cursor = $idx + 3;
        if ($cursor < count($tbsChildren) && in_array($tbsChildren[$cursor]['tag_byte'], [0x17, 0x18], true)) {
            $nextTs = self::parseAsn1Time($tbsChildren[$cursor]['content'], $tbsChildren[$cursor]['tag_byte']);
            if ($nextTs !== null && $nextTs < time()) {
                return ['status' => 'error', 'revoked' => false, 'detail' => 'CRL has expired (nextUpdate passed).'];
            }
            $cursor++;
        }

        $targetSerialHex = self::normalizeSerialHex($leafSerialBytes);
        if ($cursor < count($tbsChildren) && $tbsChildren[$cursor]['tag_byte'] === 0x30) {
            foreach (self::readSequenceChildren($tbsChildren[$cursor]['content']) as $entry) {
                $fields = self::readSequenceChildren($entry['content']);
                if (!empty($fields) && $fields[0]['tag_byte'] === 0x02) {
                    if (self::normalizeSerialHex($fields[0]['content']) === $targetSerialHex) {
                        return ['status' => 'revoked', 'revoked' => true, 'detail' => 'Certificate serial is listed as REVOKED in issuer CRL.'];
                    }
                }
            }
        }

        return ['status' => 'good', 'revoked' => false, 'detail' => 'Verified CRL signature & freshness; serial is not revoked.'];
    }

    /**
     * Builds a minimal RFC 6960 DER OCSPRequest (SHA-1 CertID) for a leaf certificate + issuer certificate.
     */
    public static function buildOcspRequest(string $leafSerialBytes, array $issuerMeta): ?string
    {
        if (empty($issuerMeta['subject_raw']) || empty($issuerMeta['spki_key_bytes']) || $leafSerialBytes === '') {
            return null;
        }
        $sha1AlgId = self::wrapTlv(0x30, self::encodeOid('1.3.14.3.2.26') . "\x05\x00");
        $issuerNameHash = self::wrapTlv(0x04, sha1((string)$issuerMeta['subject_raw'], true));
        $issuerKeyHash = self::wrapTlv(0x04, sha1((string)$issuerMeta['spki_key_bytes'], true));
        $serialInt = self::wrapTlv(0x02, $leafSerialBytes);
        $certId = self::wrapTlv(0x30, $sha1AlgId . $issuerNameHash . $issuerKeyHash . $serialInt);
        $request = self::wrapTlv(0x30, $certId);
        $requestList = self::wrapTlv(0x30, $request);
        $tbsRequest = self::wrapTlv(0x30, $requestList);
        return self::wrapTlv(0x30, $tbsRequest);
    }

    /**
     * Parses RFC 6960 OCSPResponse, verifies signature against issuer (or OCSP responder cert issued by issuer),
     * and returns good / revoked / error.
     *
     * @return array{status:string,revoked:bool,detail:string}
     */
    public static function parseAndVerifyOcspResponse(string $respDer, string $leafSerialBytes, string $issuerPem): array
    {
        $top = self::readTlv($respDer, 0);
        if ($top === null || $top['tag_byte'] !== 0x30) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Invalid DER OCSPResponse.'];
        }
        $children = self::readSequenceChildren($top['content']);
        if (empty($children) || $children[0]['tag_byte'] !== 0x0A) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Missing OCSPResponseStatus.'];
        }
        $respStatus = ord($children[0]['content'][0] ?? "\xff");
        if ($respStatus !== 0) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'OCSP responder returned status code ' . $respStatus . '.'];
        }
        if (count($children) < 2 || $children[1]['class'] !== 2 || $children[1]['tag'] !== 0) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Missing responseBytes inside OCSPResponse.'];
        }
        $respBytesSeq = self::readTlv($children[1]['content'], 0);
        $rbChildren = $respBytesSeq ? self::readSequenceChildren($respBytesSeq['content']) : [];
        if (count($rbChildren) < 2 || $rbChildren[1]['tag_byte'] !== 0x04) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Malformed OCSP ResponseBytes.'];
        }
        $basicSeq = self::readTlv($rbChildren[1]['content'], 0);
        $basicChildren = $basicSeq ? self::readSequenceChildren($basicSeq['content']) : [];
        if (count($basicChildren) < 3 || $basicChildren[0]['tag_byte'] !== 0x30 || $basicChildren[1]['tag_byte'] !== 0x30 || $basicChildren[2]['tag_byte'] !== 0x03) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Invalid BasicOCSPResponse structure.'];
        }

        $tbsResp = $basicChildren[0];
        $algSeq = self::readSequenceChildren($basicChildren[1]['content']);
        $sigAlgOid = (!empty($algSeq) && $algSeq[0]['tag_byte'] === 0x06) ? self::decodeOid($algSeq[0]['content']) : '';
        $sigBits = substr($basicChildren[2]['content'], 1);
        $opensslAlg = self::mapSignatureAlg($sigAlgOid);
        if ($opensslAlg === null) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'Unsupported OCSP signature algorithm: ' . $sigAlgOid];
        }

        // Collect issuer + any attached OCSP responder certs (explicit [0])
        $verifiedSig = false;
        $issuerPub = @openssl_pkey_get_public($issuerPem);
        if ($issuerPub !== false && @openssl_verify($tbsResp['raw'], $sigBits, $issuerPub, $opensslAlg) === 1) {
            $verifiedSig = true;
        } elseif (isset($basicChildren[3]) && $basicChildren[3]['class'] === 2 && $basicChildren[3]['tag'] === 0) {
            $certsSeq = self::readTlv($basicChildren[3]['content'], 0);
            if ($certsSeq !== null && $certsSeq['tag_byte'] === 0x30) {
                foreach (self::readSequenceChildren($certsSeq['content']) as $certDerNode) {
                    $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split(base64_encode($certDerNode['raw']), 64, "\n") . "-----END CERTIFICATE-----\n";
                    $cRes = @openssl_x509_read($pem);
                    if ($cRes !== false && $issuerPub !== false && function_exists('openssl_x509_verify') && @openssl_x509_verify($cRes, $issuerPub) === 1) {
                        $cPub = @openssl_pkey_get_public($cRes);
                        if ($cPub !== false && @openssl_verify($tbsResp['raw'], $sigBits, $cPub, $opensslAlg) === 1) {
                            $verifiedSig = true;
                            break;
                        }
                    }
                }
            }
        }
        if (!$verifiedSig) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'BasicOCSPResponse signature could not be verified against issuer.'];
        }

        $rdChildren = self::readSequenceChildren($tbsResp['content']);
        $responsesSeq = null;
        foreach ($rdChildren as $node) {
            if ($node['tag_byte'] === 0x30) {
                $responsesSeq = $node;
                break;
            }
        }
        if ($responsesSeq === null) {
            return ['status' => 'error', 'revoked' => false, 'detail' => 'No SingleResponse entries inside OCSPResponse.'];
        }

        $targetSerial = self::normalizeSerialHex($leafSerialBytes);
        foreach (self::readSequenceChildren($responsesSeq['content']) as $sr) {
            $srParts = self::readSequenceChildren($sr['content']);
            if (count($srParts) < 2) {
                continue;
            }
            $certIdParts = self::readSequenceChildren($srParts[0]['content']);
            if (count($certIdParts) < 4 || $certIdParts[3]['tag_byte'] !== 0x02) {
                continue;
            }
            if (self::normalizeSerialHex($certIdParts[3]['content']) !== $targetSerial) {
                continue;
            }
            $certStatusNode = $srParts[1];
            if ($certStatusNode['class'] === 2 && $certStatusNode['tag'] === 1) {
                return ['status' => 'revoked', 'revoked' => true, 'detail' => 'OCSP responder reported certificate as REVOKED.'];
            }
            if ($certStatusNode['class'] === 2 && $certStatusNode['tag'] === 0) {
                if (isset($srParts[3]) && $srParts[3]['class'] === 2 && $srParts[3]['tag'] === 0) {
                    $nextNode = self::readTlv($srParts[3]['content'], 0);
                    if ($nextNode !== null) {
                        $nextTs = self::parseAsn1Time($nextNode['content'], $nextNode['tag_byte']);
                        if ($nextTs !== null && $nextTs < time()) {
                            return ['status' => 'error', 'revoked' => false, 'detail' => 'OCSP response nextUpdate has expired.'];
                        }
                    }
                }
                return ['status' => 'good', 'revoked' => false, 'detail' => 'Verified OCSP response: certificate status is good.'];
            }
            return ['status' => 'error', 'revoked' => false, 'detail' => 'OCSP responder reported unknown certificate status.'];
        }

        return ['status' => 'error', 'revoked' => false, 'detail' => 'Matching certificate serial not found inside OCSP response.'];
    }

    private static function normalizeSerialHex(string $bytes): string
    {
        $hex = ltrim(strtolower(bin2hex($bytes)), '0');
        return $hex === '' ? '0' : $hex;
    }

    /**
     * @return int|string|null
     */
    private static function mapSignatureAlg(string $oid)
    {
        $map = [
            '1.2.840.113549.1.1.5' => OPENSSL_ALGO_SHA1,
            '1.2.840.113549.1.1.11' => OPENSSL_ALGO_SHA256,
            '1.2.840.113549.1.1.12' => OPENSSL_ALGO_SHA384,
            '1.2.840.113549.1.1.13' => OPENSSL_ALGO_SHA512,
            '1.2.840.10045.4.1' => OPENSSL_ALGO_SHA1,
            '1.2.840.10045.4.3.2' => OPENSSL_ALGO_SHA256,
            '1.2.840.10045.4.3.3' => OPENSSL_ALGO_SHA384,
            '1.2.840.10045.4.3.4' => OPENSSL_ALGO_SHA512,
        ];
        return $map[$oid] ?? null;
    }
}
