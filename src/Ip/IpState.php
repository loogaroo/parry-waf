<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Ip;

use Illuminate\Support\Carbon;

/**
 * Dynamic state of an IP stored in the cache: ban or temporary
 * allowance.
 */
final readonly class IpState
{
    public const BAN = 'ban';

    public const ALLOW = 'allow';

    /**
     * @param  string  $type  "ban" or "allow".
     * @param  int  $until  Expiration (Unix timestamp).
     * @param  string  $by  Origin: "auto", "manual", "admin", "console"…
     * @param  int  $at  Creation date (Unix timestamp).
     * @param  int  $offenses  Number of previous automatic bans (repeat offenses).
     */
    public function __construct(
        public string $ip,
        public string $type,
        public int $until,
        public string $reason = '',
        public string $by = 'manual',
        public int $at = 0,
        public int $offenses = 0,
    ) {}

    /**
     * Whether this is a ban.
     */
    public function isBan(): bool
    {
        return $this->type === self::BAN;
    }

    /**
     * Whether the state is still active.
     */
    public function isActive(?int $now = null): bool
    {
        return $this->until > ($now ?? Carbon::now()->getTimestamp());
    }

    /**
     * Seconds left before expiration.
     */
    public function remainingSeconds(?int $now = null): int
    {
        return max(0, $this->until - ($now ?? Carbon::now()->getTimestamp()));
    }

    /**
     * @return array{ip: string, type: string, until: int, reason: string, by: string, at: int, offenses: int}
     */
    public function toArray(): array
    {
        return [
            'ip' => $this->ip,
            'type' => $this->type,
            'until' => $this->until,
            'reason' => $this->reason,
            'by' => $this->by,
            'at' => $this->at,
            'offenses' => $this->offenses,
        ];
    }

    /**
     * Rebuilds a state from the cache; null when the value is invalid.
     */
    public static function fromArray(mixed $data): ?self
    {
        if (! \is_array($data) || ! \is_string($data['ip'] ?? null) || ! \is_string($data['type'] ?? null) || ! \is_int($data['until'] ?? null)) {
            return null;
        }

        return new self(
            ip: $data['ip'],
            type: $data['type'],
            until: $data['until'],
            reason: \is_string($data['reason'] ?? null) ? $data['reason'] : '',
            by: \is_string($data['by'] ?? null) ? $data['by'] : 'manual',
            at: \is_int($data['at'] ?? null) ? $data['at'] : 0,
            offenses: \is_int($data['offenses'] ?? null) ? $data['offenses'] : 0,
        );
    }
}
