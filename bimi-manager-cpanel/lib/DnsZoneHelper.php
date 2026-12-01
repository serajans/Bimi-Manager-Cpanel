<?php
declare(strict_types=1);

/**
 * Shared pure helpers for parsing cPanel/WHM DNS zone records and enforcing
 * the strict read-only safety invariant for SPF, DKIM, and DMARC records.
 */
class DnsZoneHelper
{
    /**
     * Strict safety guard: ONLY allows writing/deleting TXT records whose host is *_bimi*.
     * Prevents any accidental modification of SPF, DKIM, or DMARC records.
     */
    public static function assertBimiWriteAllowed(string $dname, string $recordType): void
    {
        if (strtoupper(trim($recordType)) !== 'TXT') {
            throw new RuntimeException('Safety guard blocked non-TXT DNS write: ' . $recordType);
        }
        $norm = strtolower(rtrim(trim($dname), '.'));
        if (!preg_match('/^(?:[a-z0-9_-]+\.)?_bimi(?:\..+)?$/', $norm)) {
            throw new RuntimeException('Safety guard blocked non-BIMI DNS host: ' . $dname);
        }
    }

    /**
     * Candidate DNS zone names for a domain (e.g. mail.example.com -> [mail.example.com, example.com]).
     *
     * @return array<int, array{zone:string,subprefix:string}>
     */
    public static function candidateZones(string $domain): array
    {
        $domain = strtolower(rtrim(trim($domain), '.'));
        $labels = explode('.', $domain);
        $candidates = [];
        $count = count($labels);
        for ($i = 0; $i <= $count - 2; $i++) {
            $zone = implode('.', array_slice($labels, $i));
            $subprefix = $i === 0 ? '' : implode('.', array_slice($labels, 0, $i));
            $candidates[] = ['zone' => $zone, 'subprefix' => $subprefix];
        }
        return $candidates;
    }

    /**
     * Relative dname within $zone for BIMI record (e.g., default._bimi or default._bimi.mail).
     */
    public static function relativeBimiDname(string $selector, string $subprefix): string
    {
        $selector = strtolower(trim($selector));
        return $subprefix === '' ? ($selector . '._bimi') : ($selector . '._bimi.' . $subprefix);
    }

    /**
     * Normalizes decoded parse_zone dname into FQDN without trailing dot.
     */
    public static function normalizeDnameFqdn(string $rawDname, string $zone): string
    {
        $zone = strtolower(rtrim($zone, '.'));
        $trimmed = trim($rawDname);
        if ($trimmed === '' || $trimmed === '@') {
            return $zone;
        }
        $hasDot = substr($trimmed, -1) === '.';
        $clean = strtolower(rtrim($trimmed, '.'));
        if ($hasDot) {
            return $clean;
        }
        if ($clean === $zone || substr($clean, -strlen('.' . $zone)) === '.' . $zone) {
            return $clean;
        }
        return $clean . '.' . $zone;
    }

    /**
     * Parses cPanel parse_zone / WHM parse_dns_zone records into a uniform structure
     * and extracts SOA serial.
     *
     * @return array{serial:string,records:array<int,array<string,mixed>>}
     */
    public static function normalizeParsedZoneRows(array $rows, string $zone): array
    {
        $serial = '';
        $records = [];

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            if (($row['type'] ?? 'record') !== 'record') {
                continue;
            }
            $rtype = strtoupper((string)($row['record_type'] ?? ''));
            if ($rtype === '') {
                continue;
            }

            $dnameRaw = '';
            if (isset($row['dname_b64'])) {
                $decoded = base64_decode((string)$row['dname_b64'], true);
                $dnameRaw = $decoded !== false ? $decoded : '';
            } elseif (isset($row['dname'])) {
                $dnameRaw = (string)$row['dname'];
            }

            $dataChunks = [];
            if (isset($row['data_b64']) && is_array($row['data_b64'])) {
                foreach ($row['data_b64'] as $chunk) {
                    $dec = base64_decode((string)$chunk, true);
                    $dataChunks[] = $dec !== false ? $dec : '';
                }
            } elseif (isset($row['data']) && is_array($row['data'])) {
                foreach ($row['data'] as $chunk) {
                    $dataChunks[] = (string)$chunk;
                }
            }

            if ($rtype === 'SOA' && isset($dataChunks[2]) && ctype_digit(trim($dataChunks[2]))) {
                $serial = trim($dataChunks[2]);
            }

            $fqdn = self::normalizeDnameFqdn($dnameRaw, $zone);
            $txtJoined = ($rtype === 'TXT') ? implode('', $dataChunks) : implode(' ', $dataChunks);

            $records[] = [
                'line_index' => isset($row['line_index']) ? (int)$row['line_index'] : -1,
                'dname_raw' => $dnameRaw,
                'fqdn' => $fqdn,
                'record_type' => $rtype,
                'ttl' => (int)($row['ttl'] ?? 3600),
                'chunks' => $dataChunks,
                'value' => $txtJoined,
            ];
        }

        return ['serial' => $serial, 'records' => $records];
    }

    /**
     * Converts legacy ZoneEdit::fetchzone rows into the same uniform normalized structure.
     *
     * @return array{serial:string,records:array<int,array<string,mixed>>}
     */
    public static function normalizeLegacyZoneRows(array $rows, string $zone): array
    {
        $serial = '';
        $records = [];

        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $rtype = strtoupper((string)($row['type'] ?? ''));
            if ($rtype === '') {
                continue;
            }
            if ($rtype === 'SOA' && !empty($row['serial'])) {
                $serial = (string)$row['serial'];
            }
            $name = (string)($row['name'] ?? '');
            $fqdn = self::normalizeDnameFqdn($name, $zone);
            $val = (string)($row['txtdata'] ?? $row['record'] ?? '');
            $records[] = [
                'line_index' => isset($row['line']) ? (int)$row['line'] : -1,
                'dname_raw' => $name,
                'fqdn' => $fqdn,
                'record_type' => $rtype,
                'ttl' => (int)($row['ttl'] ?? 3600),
                'chunks' => [$val],
                'value' => $val,
            ];
        }

        return ['serial' => $serial, 'records' => $records];
    }

    public static function buildBimiTxtValue(string $logoUrl, string $vmcUrl = ''): string
    {
        $logoUrl = trim($logoUrl);
        $vmcUrl = trim($vmcUrl);
        if ($vmcUrl !== '') {
            return 'v=BIMI1; l=' . $logoUrl . '; a=' . $vmcUrl;
        }
        return 'v=BIMI1; l=' . $logoUrl . '; a=';
    }

    public static function parseBimiTxt(string $txt): ?array
    {
        if (!preg_match('/(?:^|;)\s*v\s*=\s*BIMI1\b/i', $txt)) {
            return null;
        }
        $l = '';
        $a = '';
        if (preg_match('/(?:^|;)\s*l\s*=\s*([^;\s]+)/i', $txt, $lm)) {
            $l = trim($lm[1]);
        }
        if (preg_match('/(?:^|;)\s*a\s*=\s*([^;\s]*)/i', $txt, $am)) {
            $a = trim($am[1]);
        }
        return [
            'raw' => $txt,
            'l' => $l,
            'a' => $a,
        ];
    }
}
