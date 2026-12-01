<?php
declare(strict_types=1);

interface AdapterInterface
{
    public function getMode(): string;

    public function getOperatorName(): string;

    public function getLocale(): string;

    /**
     * @return array<int, array{domain:string,user:string,type:string,docroot:string}>
     */
    public function listDomains(): array;

    /**
     * @return array{domain:string,user:string,type:string,docroot:string}|null
     */
    public function getDomainInfo(string $domain): ?array;

    /**
     * Parses local DNS zone for a domain (walking parent zone if subdomain).
     *
     * @return array{ok:bool,zone:string,subprefix:string,serial:string,records:array<int,array<string,mixed>>,error:string}
     */
    public function parseLocalZone(string $domain): array;

    /**
     * Creates or updates a BIMI TXT record strictly inside the local cPanel DNS zone.
     *
     * @return array{ok:bool,action:string,message:string}
     */
    public function upsertBimiTxtRecord(string $domain, string $selector, string $txtValue, int $ttl = 3600): array;

    /**
     * Deletes a BIMI TXT record matching selector._bimi.domain from local DNS zone.
     *
     * @return array{ok:bool,message:string}
     */
    public function deleteBimiTxtRecord(string $domain, string $selector): array;

    /**
     * Saves an SVG file safely inside the domain's own cPanel document root.
     *
     * @return array{ok:bool,path:string,url:string,message:string}
     */
    public function saveLogoFile(string $domain, string $relativeDir, string $filename, string $svgContent): array;
}
