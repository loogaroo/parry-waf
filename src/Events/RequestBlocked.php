<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Events;

use Loogaroo\Parry\Engine\Verdict;

/**
 * A request was blocked (403).
 *
 * "reason": "rules", "banned" (banned IP) or "blocklist". Requests from
 * banned or blocklisted IPs only dispatch the event when
 * "parry.logging.banned_requests" is enabled.
 */
final readonly class RequestBlocked
{
    public function __construct(
        public string $incidentId,
        public string $ip,
        public string $method,
        public string $path,
        public string $reason,
        public Verdict $verdict,
    ) {}
}
