<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/lib/TestHarness.php';

echo "=== [Group D] SVG Tiny-PS Profile Validation & Normalization Tests ===\n";

// Valid SVG Tiny-PS
$validSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><rect width="100" height="100" fill="#1769aa"/></svg>';
$validRes = SvgTinyPsValidator::validate($validSvg, 'tr');
t_assert($validRes['ok'] && strlen((string)$validRes['info']['sha256']) === 64, 'Valid Tiny-PS SVG passes with SHA-256 hash');

// Malformed XML rejected
$badXmlRes = SvgTinyPsValidator::validate('<svg xmlns="http://www.w3.org/2000/svg"><unclosed>', 'en');
t_assert(!$badXmlRes['ok'] && stripos(implode(' ', $badXmlRes['errors']), 'XML') !== false, 'Malformed XML fails validation cleanly');

// <script> and event handler rejected
$scriptSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><script>alert(1)</script><rect width="100" height="100" onclick="x()"/></svg>';
$scriptRes = SvgTinyPsValidator::validate($scriptSvg, 'en');
t_assert(!$scriptRes['ok'] && count($scriptRes['errors']) >= 2, 'SVG with <script> and onclick event handler fails validation');

// Closed allowlist rejects <clipPath>, <filter>, <mask>, <foreignObject>, <a>, <image>, foreign namespace
$disallowedTags = [
    '<clipPath id="c"><rect width="10" height="10"/></clipPath>',
    '<filter id="f"></filter>',
    '<mask id="m"></mask>',
    '<foreignObject width="10" height="10"/>',
    '<a href="https://evil.example"><rect width="10" height="10"/></a>',
    '<image href="https://evil.example/a.png" width="10" height="10"/>',
    '<custom:tag xmlns:custom="http://example.com/ns"/>',
];
foreach ($disallowedTags as $snippet) {
    $testSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title>' . $snippet . '</svg>';
    $r = SvgTinyPsValidator::validate($testSvg, 'en');
    t_assert(!$r['ok'], 'SVG Tiny-PS closed allowlist rejects: ' . substr($snippet, 0, 32));
}

// External url(...) / href rejected, local <use href="#id"> and internal <linearGradient> allowed
$extUrlSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><rect width="100" height="100" fill="url(https://evil.example/g)"/></svg>';
t_assert(!SvgTinyPsValidator::validate($extUrlSvg, 'en')['ok'], 'External url(...) inside presentation attribute rejected');

$useValidSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><defs><rect id="box" width="80" height="80" fill="#0f4c81"/></defs><use href="#box" x="10" y="10"/></svg>';
t_assert(SvgTinyPsValidator::validate($useValidSvg, 'en')['ok'], 'Internal <use href="#id"> allowed in SVG Tiny-PS');

$useExtSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Acme</title><use href="https://evil.example/x.svg#box"/></svg>';
t_assert(!SvgTinyPsValidator::validate($useExtSvg, 'en')['ok'], 'External <use href="https://..."> rejected');

// DOCTYPE and ENTITY declarations rejected (XXE defense)
$docSvg = '<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.2//EN" "http://evil"><svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>A</title></svg>';
$entSvg = '<?xml version="1.0"?><!ENTITY xxe SYSTEM "file:///etc/passwd"><svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>A</title></svg>';
t_assert(!SvgTinyPsValidator::validate($docSvg, 'en')['ok'], 'DOCTYPE declaration rejected');
t_assert(!SvgTinyPsValidator::validate($entSvg, 'en')['ok'], 'ENTITY declaration rejected');

// Non-square viewBox, missing baseProfile/version, x/y on <svg>, >32KB size rejected
$rectSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 200 100"><title>A</title><rect width="200" height="100"/></svg>';
t_assert(!SvgTinyPsValidator::validate($rectSvg, 'en')['ok'], 'Non-square viewBox rejected');

$wrongProfile = '<svg xmlns="http://www.w3.org/2000/svg" version="1.1" baseProfile="tiny" x="0" viewBox="0 0 100 100"><title>A</title><rect width="100" height="100"/></svg>';
$wpRes = SvgTinyPsValidator::validate($wrongProfile, 'en');
t_assert(!$wpRes['ok'] && count($wpRes['errors']) >= 3, 'Wrong version, wrong baseProfile, and root x/y rejected');

$hugeSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>Huge</title><path d="' . str_repeat('M0 0L1 1', 5000) . '"/></svg>';
t_assert(!SvgTinyPsValidator::validate($hugeSvg, 'en')['ok'], 'SVG exceeding 32 KB limit rejected');

// <title> rules (missing => error; duplicate <title> => error; >65 chars => warning NOT error) + <text> => warning NOT error
$noTitleSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><rect width="100" height="100"/></svg>';
t_assert(!SvgTinyPsValidator::validate($noTitleSvg, 'en')['ok'], 'Missing <title> rejected');

$dupTitleSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>A</title><title>B</title></svg>';
t_assert(!SvgTinyPsValidator::validate($dupTitleSvg, 'en')['ok'], 'Multiple direct <title> elements rejected');

$longTitleSvg = '<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100"><title>' . str_repeat('Ş', 70) . '</title><text x="10" y="50">Hi</text></svg>';
$ltRes = SvgTinyPsValidator::validate($longTitleSvg, 'en');
t_assert($ltRes['ok'] && count($ltRes['warnings']) >= 2, 'Recommended >65-char <title> and <text> outline advice produce warnings instead of hard errors');

// Normalization tests
$figmaSvg = '<!-- Generated --><svg xmlns="http://www.w3.org/2000/svg" x="0" y="0" width="256px" height="256px"><rect width="256" height="256" style="fill:#1769aa;stroke:none"/></svg>';
$fixed = SvgTinyPsValidator::normalizeToTinyPs($figmaSvg, 'acme.com', 'tr');
t_assert($fixed['ok'], 'Benign Figma/Illustrator SVG normalized cleanly to compliant Tiny-PS');

$maliciousNormalize = SvgTinyPsValidator::normalizeToTinyPs('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><script>evil()</script><rect width="100" height="100"/></svg>', 'acme.com', 'tr');
t_assert(!$maliciousNormalize['ok'], 'Normalization never allows SVG with <script>');

$longTrTitle = 'Şirketimizin Özel Çok Uzun Türkçe Marka Logosu Başlığı Deneme Metni 1234567890';
$gradSvg = '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128"><defs><linearGradient id="g1"><stop offset="0%" stop-color="#0f4c81"/></linearGradient></defs><rect width="128" height="128" style="fill:url(#g1);stroke:#ffffff"/></svg>';
$gradNorm = SvgTinyPsValidator::normalizeToTinyPs($gradSvg, $longTrTitle, 'tr');
t_assert(
    $gradNorm['ok'] && preg_match('//u', $gradNorm['svg']) === 1 && strpos($gradNorm['svg'], 'fill="url(#g1)"') !== false,
    'Normalization preserves internal url(#id) gradients and safely truncates UTF-8 <title>'
);

$badStyleUrl = SvgTinyPsValidator::normalizeToTinyPs('<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100"><rect width="100" height="100" style="fill:url(https://evil.com/x)"/></svg>', 'evil', 'en');
t_assert(!$badStyleUrl['ok'], 'Normalization still blocks external url(...) in inline style');

t_finish_if_standalone(__FILE__);
