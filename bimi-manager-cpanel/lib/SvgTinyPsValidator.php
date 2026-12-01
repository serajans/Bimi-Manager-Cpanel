<?php
declare(strict_types=1);

/**
 * Validates and optionally normalizes SVG logos against the BIMI SVG Tiny-PS profile.
 */
class SvgTinyPsValidator
{
    public const MAX_BYTES = 32768; // 32 KB limit per BIMI spec

    /**
     * Closed grammar allowlist derived from BIMI SVG Tiny-PS 1.2 (draft-ietf-bimi-svg-tiny-ps).
     */
    private const ALLOWED_ELEMENTS = [
        'svg',
        'g',
        'defs',
        'use',
        'title',
        'desc',
        'path',
        'rect',
        'circle',
        'ellipse',
        'line',
        'polyline',
        'polygon',
        'lineargradient',
        'radialgradient',
        'stop',
        'solidcolor',
        'text',
        'tspan',
    ];

    private const SAFE_STYLE_PROPS = [
        'fill',
        'fill-opacity',
        'fill-rule',
        'stroke',
        'stroke-width',
        'stroke-opacity',
        'stroke-linecap',
        'stroke-linejoin',
        'stroke-miterlimit',
        'opacity',
        'display',
        'visibility',
        'stop-color',
        'stop-opacity',
    ];

    /**
     * Validates raw SVG string against SVG Tiny-PS rules.
     *
     * @return array{ok:bool,errors:array<int,string>,warnings:array<int,string>,info:array<string,mixed>}
     */
    public static function validate(string $svg, string $lang = 'tr'): array
    {
        $errors = [];
        $warnings = [];
        $info = [
            'bytes' => strlen($svg),
            'sha256' => hash('sha256', $svg),
            'version' => '',
            'baseProfile' => '',
            'viewBox' => '',
            'title' => '',
            'square' => false,
        ];

        if (trim($svg) === '') {
            $errors[] = $lang === 'en' ? 'SVG content is empty.' : 'SVG içeriği boş.';
            return ['ok' => false, 'errors' => $errors, 'warnings' => $warnings, 'info' => $info];
        }

        if ($info['bytes'] > self::MAX_BYTES) {
            $errors[] = $lang === 'en'
                ? 'SVG size (' . $info['bytes'] . ' bytes) exceeds the 32 KB (32,768 bytes) BIMI limit.'
                : 'SVG dosya boyutu (' . $info['bytes'] . ' bayt) 32 KB (32.768 bayt) BIMI sınırını aşıyor.';
        }

        if (preg_match('/<!(?:DOCTYPE|ENTITY)/i', $svg)) {
            $errors[] = $lang === 'en'
                ? 'DOCTYPE and ENTITY declarations are disallowed in SVG Tiny-PS.'
                : 'SVG Tiny-PS profilinde DOCTYPE ve ENTITY tanımlarına izin verilmez.';
            return ['ok' => false, 'errors' => $errors, 'warnings' => $warnings, 'info' => $info];
        }

        if (!class_exists('DOMDocument')) {
            $errors[] = $lang === 'en' ? 'PHP DOM extension is required for SVG validation.' : 'SVG doğrulaması için PHP DOM eklentisi gereklidir.';
            return ['ok' => false, 'errors' => $errors, 'warnings' => $warnings, 'info' => $info];
        }

        $prevUseErrors = libxml_use_internal_errors(true);
        $dom = new DOMDocument('1.0', 'UTF-8');
        $loaded = $dom->loadXML($svg, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xmlErrors = libxml_get_errors();
        libxml_clear_errors();
        libxml_use_internal_errors($prevUseErrors);

        if (!$loaded || !$dom->documentElement) {
            $detail = !empty($xmlErrors) ? trim($xmlErrors[0]->message) : 'Malformed XML';
            $errors[] = ($lang === 'en' ? 'Invalid XML/SVG syntax: ' : 'Geçersiz XML/SVG sözdizimi: ') . $detail;
            return ['ok' => false, 'errors' => $errors, 'warnings' => $warnings, 'info' => $info];
        }

        $root = $dom->documentElement;
        if (strtolower($root->localName) !== 'svg') {
            $errors[] = $lang === 'en' ? 'Root XML element must be <svg>.' : 'Kök XML öğesi <svg> olmalıdır.';
            return ['ok' => false, 'errors' => $errors, 'warnings' => $warnings, 'info' => $info];
        }

        $ns = (string)$root->namespaceURI;
        if ($ns !== 'http://www.w3.org/2000/svg') {
            $errors[] = $lang === 'en'
                ? 'Root <svg> element must declare xmlns="http://www.w3.org/2000/svg".'
                : 'Kök <svg> öğesi xmlns="http://www.w3.org/2000/svg" ad alanına sahip olmalıdır.';
        }

        $version = trim((string)$root->getAttribute('version'));
        $baseProfile = trim((string)$root->getAttribute('baseProfile'));
        $viewBox = trim((string)$root->getAttribute('viewBox'));
        $info['version'] = $version;
        $info['baseProfile'] = $baseProfile;
        $info['viewBox'] = $viewBox;

        if ($version !== '1.2') {
            $errors[] = $lang === 'en'
                ? 'Root <svg> attribute version must be "1.2" (found "' . $version . '").'
                : 'Kök <svg> öğesinde version="1.2" olmalıdır (mevcut: "' . $version . '").';
        }
        if ($baseProfile !== 'tiny-ps') {
            $errors[] = $lang === 'en'
                ? 'Root <svg> attribute baseProfile must be "tiny-ps" (found "' . $baseProfile . '").'
                : 'Kök <svg> öğesinde baseProfile="tiny-ps" olmalıdır (mevcut: "' . $baseProfile . '").';
        }
        if ($root->hasAttribute('x') || $root->hasAttribute('y')) {
            $errors[] = $lang === 'en'
                ? 'Root <svg> element must not contain x or y attributes.'
                : 'Kök <svg> öğesinde x veya y niteliği bulunmamalıdır.';
        }

        if ($viewBox === '') {
            $errors[] = $lang === 'en'
                ? 'Root <svg> must define a square viewBox attribute (e.g. viewBox="0 0 512 512").'
                : 'Kök <svg> öğesinde kare bir viewBox tanımlı olmalıdır (ör. viewBox="0 0 512 512").';
        } else {
            $nums = preg_split('/[\s,]+/', $viewBox);
            if (!is_array($nums) || count($nums) !== 4 || !is_numeric($nums[0]) || !is_numeric($nums[1]) || !is_numeric($nums[2]) || !is_numeric($nums[3])) {
                $errors[] = $lang === 'en' ? 'Invalid viewBox format.' : 'viewBox formatı geçersiz.';
            } else {
                $vw = (float)$nums[2];
                $vh = (float)$nums[3];
                if ($vw <= 0 || $vh <= 0) {
                    $errors[] = $lang === 'en' ? 'viewBox width and height must be greater than 0.' : 'viewBox genişlik ve yüksekliği 0\'dan büyük olmalıdır.';
                } elseif (abs($vw - $vh) > 0.01) {
                    $errors[] = $lang === 'en'
                        ? 'viewBox must have a 1:1 square aspect ratio (found ' . $vw . 'x' . $vh . ').'
                        : 'viewBox 1:1 kare oranda olmalıdır (mevcut: ' . $vw . 'x' . $vh . ').';
                } else {
                    $info['square'] = true;
                }
            }
        }

        // Direct <title> child check (mandatory, non-empty, occurs once directly under <svg>; <=65 chars recommended)
        $titleText = '';
        $directTitleCount = 0;
        foreach ($root->childNodes as $child) {
            if ($child instanceof DOMElement && strtolower($child->localName) === 'title') {
                $directTitleCount++;
                if ($directTitleCount === 1) {
                    $titleText = trim((string)$child->textContent);
                }
            }
        }
        $info['title'] = $titleText;
        if ($directTitleCount === 0 || $titleText === '') {
            $errors[] = $lang === 'en'
                ? 'A non-empty <title> element directly inside <svg> is required.'
                : '<svg> içinde doğrudan boş olmayan bir <title> etiketi bulunmalıdır.';
        } else {
            if ($directTitleCount > 1) {
                $errors[] = $lang === 'en'
                    ? 'Only one direct <title> element is permitted under <svg> (found ' . $directTitleCount . ').'
                    : '<svg> altında yalnızca bir adet doğrudan <title> etiketi bulunmalıdır (mevcut: ' . $directTitleCount . ').';
            }
            $titleLen = self::utf8Len($titleText);
            if ($titleLen > 65) {
                $warnings[] = $lang === 'en'
                    ? '<title> exceeds recommended 65 characters (' . $titleLen . ').'
                    : '<title> metni önerilen 65 karakterden uzun (' . $titleLen . ').';
            }
        }

        // Recursive closed-grammar element & attribute inspection
        self::inspectNodeTree($root, $errors, $warnings, $lang);

        return [
            'ok' => empty($errors),
            'errors' => array_values(array_unique($errors)),
            'warnings' => array_values(array_unique($warnings)),
            'info' => $info,
        ];
    }

    private static function inspectNodeTree(DOMElement $el, array &$errors, array &$warnings, string $lang): void
    {
        $tag = strtolower($el->localName);
        $elNs = (string)$el->namespaceURI;

        if ($elNs !== '' && $elNs !== 'http://www.w3.org/2000/svg') {
            $errors[] = $lang === 'en'
                ? 'Foreign namespace element <' . $el->tagName . '> (' . $elNs . ') is disallowed in SVG Tiny-PS.'
                : 'Yabancı XML ad alanındaki <' . $el->tagName . '> öğesi SVG Tiny-PS profilinde yasaktır.';
        } elseif (!in_array($tag, self::ALLOWED_ELEMENTS, true) || bimi_starts_with($tag, 'fe')) {
            $errors[] = $lang === 'en'
                ? 'Disallowed element <' . $tag . '> is not permitted in the SVG Tiny-PS closed allowlist.'
                : 'İzin verilmeyen <' . $tag . '> öğesi SVG Tiny-PS kapalı profil listesinde yer almıyor.';
        } elseif ($tag === 'text' || $tag === 'tspan') {
            $warnings[] = $lang === 'en'
                ? '<text>/<tspan> elements may render inconsistently across mail clients; converting text to <path> outlines is recommended.'
                : '<text>/<tspan> öğeleri e-posta istemcilerinde farklı görünebilir; yazıların <path> vektör çizimine dönüştürülmesi önerilir.';
        }

        if ($el->hasAttributes()) {
            foreach ($el->attributes as $attr) {
                $localName = strtolower($attr->localName ?: $attr->name);
                if ($localName === 'xmlns' || bimi_starts_with(strtolower($attr->name), 'xmlns:')) {
                    continue;
                }
                $val = trim((string)$attr->value);

                if (bimi_starts_with($localName, 'on')) {
                    $errors[] = $lang === 'en'
                        ? 'Event handler attribute "' . $attr->name . '" is forbidden.'
                        : 'Olay işleyici niteliği ("' . $attr->name . '") yasaktır.';
                }

                if ($localName === 'style') {
                    $errors[] = $lang === 'en'
                        ? 'Inline style="..." attributes are disallowed in SVG Tiny-PS; use presentation attributes instead.'
                        : 'Satır içi style="..." niteliği SVG Tiny-PS\'de izinli değildir; doğrudan XML nitelikleri (fill, stroke vb.) kullanın.';
                }

                if ($localName === 'href') {
                    if ($val === '' || $val[0] !== '#' || !preg_match('/^#[A-Za-z_][A-Za-z0-9_.:-]*$/', $val)) {
                        $errors[] = $lang === 'en'
                            ? 'Only local #fragment references are allowed in "' . $attr->name . '".'
                            : '"' . $attr->name . '" niteliğinde yalnızca yerel #id referanslarına izin verilir.';
                    }
                }

                if (!self::isSafeStyleValue($val, true)) {
                    $errors[] = $lang === 'en'
                        ? 'Unsafe external/script URI or url(...) reference inside attribute "' . $attr->name . '".'
                        : '"' . $attr->name . '" niteliğinde güvensiz harici/betik URI veya url(...) referansı tespit edildi.';
                }
            }
        }

        foreach ($el->childNodes as $child) {
            if ($child instanceof DOMElement) {
                self::inspectNodeTree($child, $errors, $warnings, $lang);
            }
        }
    }

    /**
     * Safely normalizes benign Illustrator/Figma SVG exports to Tiny-PS
     * without stripping security failures (scripts/images/animations still fail validation).
     *
     * @return array{ok:bool,svg:string,changes:array<int,string>,validation:array<string,mixed>}
     */
    public static function normalizeToTinyPs(string $svg, string $defaultTitle, string $lang = 'tr'): array
    {
        $changes = [];
        if (preg_match('/<!(?:DOCTYPE|ENTITY)/i', $svg) || !class_exists('DOMDocument')) {
            return [
                'ok' => false,
                'svg' => $svg,
                'changes' => [],
                'validation' => self::validate($svg, $lang),
            ];
        }

        $prev = libxml_use_internal_errors(true);
        $dom = new DOMDocument('1.0', 'UTF-8');
        $loaded = $dom->loadXML($svg, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);

        if (!$loaded || !$dom->documentElement || strtolower($dom->documentElement->localName) !== 'svg') {
            return [
                'ok' => false,
                'svg' => $svg,
                'changes' => [],
                'validation' => self::validate($svg, $lang),
            ];
        }

        $root = $dom->documentElement;
        if ($root->getAttribute('version') !== '1.2') {
            $root->setAttribute('version', '1.2');
            $changes[] = 'version="1.2"';
        }
        if ($root->getAttribute('baseProfile') !== 'tiny-ps') {
            $root->setAttribute('baseProfile', 'tiny-ps');
            $changes[] = 'baseProfile="tiny-ps"';
        }
        if ($root->hasAttribute('x')) {
            $root->removeAttribute('x');
            $changes[] = 'removed x';
        }
        if ($root->hasAttribute('y')) {
            $root->removeAttribute('y');
            $changes[] = 'removed y';
        }

        // Derive square viewBox from width/height if missing
        if (trim($root->getAttribute('viewBox')) === '') {
            $w = self::parsePxNumber($root->getAttribute('width'));
            $h = self::parsePxNumber($root->getAttribute('height'));
            if ($w !== null && $h !== null && $w > 0 && abs($w - $h) < 0.01) {
                $root->setAttribute('viewBox', '0 0 ' . $w . ' ' . $h);
                $changes[] = 'viewBox="0 0 ' . $w . ' ' . $h . '"';
            }
        }

        // Remove editor metadata/comments and convert safe inline styles
        self::cleanNodeRecursive($dom, $root, $changes);

        // Ensure <title> is first element child
        $hasTitle = false;
        foreach ($root->childNodes as $child) {
            if ($child instanceof DOMElement && strtolower($child->localName) === 'title' && trim((string)$child->textContent) !== '') {
                $hasTitle = true;
                break;
            }
        }
        if (!$hasTitle) {
            $cleanTitle = preg_replace('/[\r\n]+/', ' ', trim($defaultTitle)) ?: 'Brand Logo';
            $safeTitle = self::utf8Substr($cleanTitle, 0, 64);
            $titleEl = $dom->createElementNS('http://www.w3.org/2000/svg', 'title', $safeTitle);
            if ($root->firstChild !== null) {
                $root->insertBefore($titleEl, $root->firstChild);
            } else {
                $root->appendChild($titleEl);
            }
            $changes[] = '<title>' . $safeTitle . '</title>';
        }

        $out = $dom->saveXML($dom->documentElement);
        if (!is_string($out)) {
            $out = $svg;
        } else {
            $out = '<?xml version="1.0" encoding="UTF-8"?>' . "\n" . $out . "\n";
        }

        $validation = self::validate($out, $lang);
        return [
            'ok' => $validation['ok'],
            'svg' => $out,
            'changes' => array_values(array_unique($changes)),
            'validation' => $validation,
        ];
    }

    private static function cleanNodeRecursive(DOMDocument $dom, DOMNode $node, array &$changes): void
    {
        $toRemove = [];
        foreach ($node->childNodes as $child) {
            if ($child instanceof DOMComment) {
                $toRemove[] = $child;
                continue;
            }
            if ($child instanceof DOMElement) {
                $tag = strtolower($child->localName);
                $ns = (string)$child->namespaceURI;
                if ($tag === 'metadata' || strpos($ns, 'inkscape') !== false || strpos($ns, 'sodipodi') !== false) {
                    $toRemove[] = $child;
                    continue;
                }
                self::cleanNodeRecursive($dom, $child, $changes);
            }
        }
        foreach ($toRemove as $rem) {
            $node->removeChild($rem);
            $changes[] = 'stripped metadata/comments';
        }

        if ($node instanceof DOMElement && $node->hasAttribute('style')) {
            $style = trim($node->getAttribute('style'));
            $remaining = [];
            foreach (explode(';', $style) as $decl) {
                $decl = trim($decl);
                if ($decl === '' || strpos($decl, ':') === false) {
                    continue;
                }
                [$prop, $val] = explode(':', $decl, 2);
                $prop = strtolower(trim($prop));
                $val = trim($val);
                if (in_array($prop, self::SAFE_STYLE_PROPS, true) && self::isSafeStyleValue($val)) {
                    if (!$node->hasAttribute($prop)) {
                        $node->setAttribute($prop, $val);
                    }
                    $changes[] = 'converted inline style to attributes';
                } else {
                    $remaining[] = $prop . ':' . $val;
                }
            }
            if (empty($remaining)) {
                $node->removeAttribute('style');
            } else {
                $node->setAttribute('style', implode(';', $remaining));
            }
        }

        if ($node instanceof DOMElement && $node->hasAttributes()) {
            $removeAttrs = [];
            foreach ($node->attributes as $attr) {
                $prefix = strtolower((string)$attr->prefix);
                if (in_array($prefix, ['inkscape', 'sodipodi'], true)) {
                    $removeAttrs[] = $attr->nodeName;
                }
            }
            foreach ($removeAttrs as $attrName) {
                $node->removeAttribute($attrName);
                $changes[] = 'stripped editor attributes';
            }
        }
    }

    private static function isSafeStyleValue(string $val, bool $checkHttpSchemes = false): bool
    {
        if (stripos($val, 'javascript:') !== false
            || stripos($val, 'vbscript:') !== false
            || stripos($val, 'data:') !== false
            || stripos($val, 'expression(') !== false
        ) {
            return false;
        }
        if ($checkHttpSchemes && preg_match('#(?:https?|file)://#i', $val)) {
            return false;
        }
        if (stripos($val, 'url') === false) {
            return true;
        }
        if (!preg_match_all('/url\s*\(([^)]*)\)/i', $val, $matches, PREG_SET_ORDER)) {
            return !preg_match('/url\s*\(/i', $val);
        }
        $remainder = preg_replace('/url\s*\([^)]*\)/i', '', $val);
        if (!is_string($remainder) || preg_match('/url\s*\(/i', $remainder)) {
            return false;
        }
        foreach ($matches as $m) {
            $inner = trim($m[1], " \t\n\r\"'");
            if ($inner === '' || $inner[0] !== '#' || !preg_match('/^#[A-Za-z_][A-Za-z0-9_.:-]*$/', $inner)) {
                return false;
            }
        }
        return true;
    }

    private static function utf8Len(string $text): int
    {
        if (function_exists('mb_strlen')) {
            return mb_strlen($text, 'UTF-8');
        }
        $count = @preg_match_all('/./us', $text, $m);
        return is_int($count) ? $count : strlen($text);
    }

    private static function utf8Substr(string $text, int $start, int $length): string
    {
        if (function_exists('mb_substr')) {
            return mb_substr($text, $start, $length, 'UTF-8');
        }
        if (@preg_match_all('/./us', $text, $m) !== false && !empty($m[0])) {
            return implode('', array_slice($m[0], $start, $length));
        }
        return substr($text, $start, $length);
    }

    private static function parsePxNumber(string $val): ?float
    {
        $val = trim($val);
        if (preg_match('/^([0-9]+(?:\.[0-9]+)?)\s*(?:px)?$/i', $val, $m)) {
            return (float)$m[1];
        }
        return null;
    }
}
