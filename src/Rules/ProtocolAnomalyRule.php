<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\Detection;
use Loogaroo\Parry\Engine\RequestContext;
use Loogaroo\Parry\Rules\Contracts\RequestRule;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Wildcard;

/**
 * Protocol anomalies: method not allowed, body too large, too many
 * parameters, inconsistent Content-Type or exotic charset (encoding
 * evasion), control characters in the path, host not allowed.
 *
 * PROTO-009 (incomplete inspection) is evaluated by the engine, target by
 * target, to honour parameter exclusions.
 */
final class ProtocolAnomalyRule implements RequestRule
{
    /** Charsets accepted in Content-Type (like OWASP CRS 920480). */
    private const CHARSETS = ['utf-8', 'utf8', 'iso-8859-1', 'iso-8859-15', 'windows-1252', 'us-ascii'];

    /** @var array<string, true> */
    private readonly array $methods;

    /** Compiled allowed hosts (null = check disabled). */
    private readonly ?string $hosts;

    public function __construct(
        private readonly Settings $settings,
    ) {
        $this->methods = array_fill_keys($settings->allowedMethods, true);
        $this->hosts = Wildcard::compileInsensitive($settings->allowedHosts);
    }

    public function category(): Category
    {
        return Category::ProtocolAnomaly;
    }

    public function signatures(): array
    {
        return [
            new Signature('PROTO-001', '', 5, description: 'HTTP method not allowed'),
            new Signature('PROTO-002', '', 5, description: 'Request body too large'),
            new Signature('PROTO-003', '', 5, description: 'Too many parameters'),
            new Signature('PROTO-004', '', 3, description: 'multipart/form-data without boundary'),
            new Signature('PROTO-005', '', 5, description: 'Charset not allowed'),
            new Signature('PROTO-006', '', 5, description: 'Control character in the path'),
            new Signature('PROTO-007', '', 2, paranoia: 2, description: 'Request body without Content-Type'),
            new Signature('PROTO-008', '', 2, paranoia: 2, description: 'Missing User-Agent'),
            new Signature('PROTO-009', '', 2, description: 'Incomplete inspection (value too long or too deeply nested)'),
            new Signature('PROTO-010', '', 5, description: 'Host not allowed (Host header injection)'),
        ];
    }

    public function inspect(RequestContext $context): array
    {
        $detections = [];

        if ($this->methods !== [] && ! isset($this->methods[$context->method])) {
            $detections[] = $this->detection('PROTO-001', 5, 'method', $context->method);
        }

        $length = $context->contentLength;
        if ($length !== null && $this->settings->maxBodySize > 0 && $length > $this->settings->maxBodySize) {
            $detections[] = $this->detection('PROTO-002', 5, 'header.content-length', (string) $length);
        }

        if ($this->settings->maxParameters > 0 && $context->parameterCount > $this->settings->maxParameters) {
            $detections[] = $this->detection('PROTO-003', 5, 'request.parameters', (string) $context->parameterCount);
        }

        $contentType = strtolower(trim((string) $context->contentType));

        if ($contentType !== '') {
            if (str_starts_with($contentType, 'multipart/') && ! str_contains($contentType, 'boundary=')) {
                $detections[] = $this->detection('PROTO-004', 3, 'header.content-type', $contentType);
            }

            if (preg_match('~charset\s*=\s*["\']?([^"\';\s]+)~', $contentType, $m) === 1 && ! \in_array($m[1], self::CHARSETS, true)) {
                $detections[] = $this->detection('PROTO-005', 5, 'header.content-type', $m[1]);
            }
        } elseif ($length !== null && $length > 0 && \in_array($context->method, ['POST', 'PUT', 'PATCH'], true)) {
            $detections[] = $this->detection('PROTO-007', 2, 'header.content-type', '');
        }

        // Bounded decoding without removing null bytes (unlike the Normalizer).
        $path = $context->path;
        for ($pass = 0; $pass < 3 && str_contains($path, '%'); $pass++) {
            $path = rawurldecode($path);
        }
        if (preg_match('~[\x00-\x08\x0a-\x1f\x7f]~', $path, $m) === 1) {
            $detections[] = $this->detection('PROTO-006', 5, 'path', \sprintf('\x%02x', \ord($m[0])));
        }

        if ($context->userAgent === '') {
            $detections[] = $this->detection('PROTO-008', 2, 'header.user-agent', '');
        }

        if ($this->hosts !== null) {
            if ($context->host === null || ! Wildcard::matches($this->hosts, $context->host)) {
                $detections[] = $this->detection('PROTO-010', 5, 'header.host', (string) $context->host);
            }

            if ($context->forwardedHost !== null && $context->forwardedHost !== '') {
                foreach (explode(',', strtolower($context->forwardedHost)) as $forwarded) {
                    $forwarded = trim(explode(':', trim($forwarded))[0]);
                    if ($forwarded !== '' && ! Wildcard::matches($this->hosts, $forwarded)) {
                        $detections[] = $this->detection('PROTO-010', 5, 'header.x-forwarded-host', $forwarded);

                        break;
                    }
                }
            }
        }

        return $detections;
    }

    private function detection(string $id, int $score, string $target, string $excerpt): Detection
    {
        return new Detection($id, Category::ProtocolAnomaly, $score, $target, substr($excerpt, 0, 200));
    }
}
