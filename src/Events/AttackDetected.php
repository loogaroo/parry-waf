<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Events;

use Loogaroo\Parry\Engine\Verdict;

/**
 * One or more rules matched a request (blocked or not).
 *
 * Dispatched after the response has been sent. Serializable: can be handled
 * by a queued listener (Slack notification, e-mail…).
 */
final readonly class AttackDetected
{
    /**
     * @param  list<string>  $rules
     * @param  list<string>  $categories
     */
    public function __construct(
        public string $incidentId,
        public string $ip,
        public string $method,
        public string $path,
        public int $score,
        public array $rules,
        public array $categories,
        public bool $blocked,
        public Verdict $verdict,
    ) {}
}
