<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Loogaroo\Parry\Ip\IpState;

/**
 * WAF verdict for a request.
 */
final readonly class Verdict
{
    /**
     * @param  list<Detection>  $detections
     * @param  list<string>  $errors  Non-blocking internal errors (e.g. PCRE failure in fail open).
     * @param  int|null  $retryAfter  Delay in seconds before retrying (rate limiting).
     * @param  string|null  $reason  Technical reason of the verdict ("rules", "banned", "blocklist", "allowlist", "flood").
     * @param  IpState|null  $ban  Current ban (reason "banned") or ban created by this request (automatic banning).
     * @param  string|null  $limit  Exceeded flood limit ("ip", "global", "group:auth").
     */
    public function __construct(
        public Action $action,
        public int $score = 0,
        public array $detections = [],
        public ?string $incidentId = null,
        public array $errors = [],
        public ?int $retryAfter = null,
        public ?string $reason = null,
        public ?IpState $ban = null,
        public ?string $limit = null,
    ) {}

    /**
     * Verdict of a request without any detection.
     */
    public static function allow(): self
    {
        return new self(Action::Allow);
    }

    /**
     * Copy of the verdict carrying the ban created by this request.
     */
    public function withBan(IpState $ban): self
    {
        return new self($this->action, $this->score, $this->detections, $this->incidentId, $this->errors, $this->retryAfter, $this->reason, $ban, $this->limit);
    }

    /**
     * Whether the request triggered an automatic ban.
     */
    public function triggeredBan(): bool
    {
        return $this->ban !== null && $this->reason === 'rules';
    }

    /**
     * Whether the verdict must be logged (detection, block, rate limit, error).
     */
    public function isIncident(): bool
    {
        return $this->incidentId !== null || $this->errors !== [];
    }

    /**
     * Whether at least one rule matched.
     */
    public function hasDetections(): bool
    {
        return $this->detections !== [];
    }

    /**
     * Whether the request must be interrupted.
     */
    public function interrupts(): bool
    {
        return $this->action->interrupts();
    }

    /**
     * Ids of the triggered rules (no duplicates).
     *
     * @return list<string>
     */
    public function ruleIds(): array
    {
        return array_values(array_unique(array_map(static fn (Detection $d): string => $d->ruleId, $this->detections)));
    }

    /**
     * Triggered categories (no duplicates).
     *
     * @return list<string>
     */
    public function categories(): array
    {
        return array_values(array_unique(array_map(static fn (Detection $d): string => $d->category->value, $this->detections)));
    }
}
