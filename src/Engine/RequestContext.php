<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Request data extracted once for inspection.
 */
final readonly class RequestContext
{
    /**
     * @param  string  $path  Decoded path, without the leading "/" ("/" for the root), like Request::path().
     * @param  list<Target>  $targets  Values to inspect, in inspection order.
     * @param  int  $parameterCount  Number of parameters after flattening (query + body).
     * @param  bool  $truncated  Whether at least one value was not fully inspected.
     * @param  bool  $budgetExceeded  Whether some values were not inspected at all (total budget exhausted).
     * @param  string|null  $host  Request host (null when the Host header is invalid).
     */
    public function __construct(
        public string $ip,
        public string $method,
        public string $path,
        public array $targets,
        public ?string $contentType = null,
        public ?int $contentLength = null,
        public int $parameterCount = 0,
        public bool $truncated = false,
        public string $userAgent = '',
        public ?string $routeName = null,
        public bool $budgetExceeded = false,
        public ?string $host = '',
        public ?string $forwardedHost = null,
    ) {}
}
