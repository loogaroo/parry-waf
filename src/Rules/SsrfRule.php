<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Server-side request forgery: URL targeting cloud metadata, loopback or a
 * private network (including decimal, octal or hexadecimal notation),
 * dangerous schemes (gopher, dict, file…).
 *
 * Internal URLs are only detected when they make up the whole value ("url",
 * "callback", "webhook"… parameter), not in the middle of a text.
 */
final class SsrfRule extends PatternRule
{
    public function category(): Category
    {
        return Category::Ssrf;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Header];
    }

    public function signatures(): array
    {
        $octet = '(?:25[0-5]|2[0-4]\d|1?\d?\d)';
        $private = "(?:localhost|127(?:\\.\\d{1,3}){3}|0(?:\\.0){0,3}|10(?:\\.{$octet}){3}|192\\.168(?:\\.{$octet}){2}|172\\.(?:1[6-9]|2\\d|3[01])(?:\\.{$octet}){2}|169\\.254(?:\\.{$octet}){2}|100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])(?:\\.{$octet}){2}|0x[0-9a-f]{1,8}(?:\\.0x[0-9a-f]{1,2}){0,3}|\\d{8,10}|0[0-7]+(?:\\.[0-7]+){0,3}|\\[[0-9a-f:.]*\\]|[\\w.-]+\\.(?:local|internal|localdomain|intranet|corp|lan))";

        return [
            new Signature('SSRF-001', '169\.254\.169\.254|\bmetadata\.google\.internal\b|\bmetadata\.azure\.com\b|100\.100\.100\.200|\bfd00:ec2::254\b|\binstance-data\b|/latest/meta-data/|/computemetadata/v1', 5, critical: true, description: 'Cloud metadata'),
            new Signature('SSRF-002', '\b(?:gopher|dict|file|ldaps?|tftp|jar|netdoc|sftp)://', 5, description: 'Dangerous URL scheme'),
            new Signature('SSRF-003', "^\\s*(?:https?|ftps?|wss?)://(?:[^/@\\s]*@)?{$private}(?:[:/?#\\\\]|$)", 5, description: 'URL to an internal address'),
            new Signature('SSRF-004', '\b(?:\d{1,3}\.){3}\d{1,3}\.(?:nip|xip|sslip)\.io\b|\blocaltest\.me\b|\blvh\.me\b|\b(?:\d{1,3}-){3}\d{1,3}\.(?:nip|sslip)\.io\b', 5, description: 'DNS rebinding to an internal address'),
            new Signature('SSRF-006', '\b(?:oast\.(?:me|fun|live|pro|site|online)|oastify\.com|burpcollaborator\.net|interact\.sh|interactsh\.com|dnslog\.cn|ceye\.io|requestbin\.net|canarytokens\.com|pipedream\.net)\b', 5, description: 'Out-of-band callback domain (scanner)'),
            new Signature('SSRF-005', "(?:https?|ftps?)://(?:[^/@\\s]*@)?{$private}(?:[:/?#]|$)", 3, paranoia: 2, description: 'Internal URL in text'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['://', '169.254', 'metadata', 'instance-data', 'nip.io', 'sslip.io', 'xip.io', 'localtest.me', 'lvh.me', 'oast', 'burpcollaborator', 'interact', 'dnslog', 'ceye', 'requestbin', 'canarytokens', 'pipedream'];
    }
}
