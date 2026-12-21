<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Events;

/**
 * Too many failed logins.
 *
 * - "scope" = "ip": the same IP keeps failing (it is banned in block mode,
 *   which also dispatches IpBanned);
 * - "scope" = "account": the same identifier is targeted from several IPs
 *   (credential stuffing); no ban is possible, the event is meant for
 *   alerting.
 *
 * The identifier is never sent in clear text: only a hash and a masked
 *
 * form ("zo***@example.com").
 */
final readonly class BruteForceDetected
{
    public function __construct(
        public string $scope,
        public string $ip,
        public int $attempts,
        public ?string $account = null,
        public ?string $accountHash = null,
    ) {}
}
