<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\CompiledRule;
use Loogaroo\Parry\Engine\Detection;
use Loogaroo\Parry\Engine\RequestContext;
use Loogaroo\Parry\Rules\Contracts\RequestRule;

/**
 * User agents of attack tools and vulnerability scanners.
 *
 * Request rule: only the User-Agent header is examined (not the Referer,
 * where a word such as "vega" may legitimately appear).
 *
 * Generic HTTP clients (curl, python-requests…) are only reported from
 * level 2: they are legitimate for an API.
 */
final class ScannerUserAgentRule implements RequestRule
{
    public function category(): Category
    {
        return Category::Scanner;
    }

    public function signatures(): array
    {
        return [
            new Signature('SCAN-001', '\b(?:sqlmap|havij|sqlninja|bsqlbf|pangolin|absinthe|marathon tool|sqlsus)\b', 5, description: 'SQL injection tool'),
            new Signature('SCAN-002', '\b(?:nikto|nuclei|acunetix|netsparker|invicti|appscan|webinspect|openvas\w*|nessus|\w+\.nasl|qualys|arachni|w3af|skipfish|jaeles|xsstrike|commix|owasp zap|zaproxy|burp ?suite|burpcollaborator|vega|wapiti|grabber|paros|webscarab|vooki|nmap scripting engine)\b', 5, description: 'Vulnerability scanner'),
            new Signature('SCAN-003', '\b(?:wpscan|joomscan|droopescan|cmsmap|cmseek|dirbuster|gobuster|dirb|dirsearch|wfuzz|ffuf|fuzz faster u fool|feroxbuster|whatweb|httpx - open-source|jorgee|fimap|hydra|medusa|brutus)\b', 5, description: 'Content enumeration / brute force'),
            new Signature('SCAN-004', '\b(?:masscan|zgrab|zmap|zmeu|morfeus|nmap|nimbostratus|blackwidow|netcraft ?web ?server ?survey)\b', 5, description: 'Network scanner'),
            new Signature('SCAN-005', '^(?:curl|wget|python-requests|python-urllib|python-httpx|aiohttp|go-http-client|libwww-perl|lwp-trivial|java/|okhttp|apache-httpclient|scrapy|httpie|php/|guzzlehttp)', 2, paranoia: 2, description: 'Generic HTTP client'),
        ];
    }

    public function inspect(RequestContext $context): array
    {
        if ($context->userAgent === '') {
            return [];
        }

        $userAgent = strtolower($context->userAgent);
        $detections = [];

        foreach ($this->signatures() as $signature) {
            if (preg_match(CompiledRule::wrap($signature->pattern), $userAgent, $m) === 1) {
                $detections[] = new Detection($signature->id, Category::Scanner, $signature->score, 'header.user-agent', substr($m[0], 0, 200), $signature->critical);
            }
        }

        return $detections;
    }
}
