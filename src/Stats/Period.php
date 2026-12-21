<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats;

/**
 * Display period of the statistics (dashboard, parry:stats).
 */
enum Period: string
{
    case Hour = '1h';
    case Day = '24h';
    case Week = '7d';
    case Month = '30d';

    /**
     * Parses an input ("1h", "24h", "7d", "30d"…); 24 hours by default.
     */
    public static function fromInput(mixed $value): self
    {
        $value = \is_string($value) ? strtolower(trim($value)) : '';

        return self::tryFrom(str_replace('j', 'd', $value)) ?? self::Day;
    }

    /**
     * Granularity of the buckets read for the period.
     */
    public function granularity(): Granularity
    {
        return match ($this) {
            self::Hour => Granularity::Minute,
            self::Day => Granularity::Hour,
            self::Week, self::Month => Granularity::Day,
        };
    }

    /**
     * Number of buckets covered by the period.
     */
    public function buckets(): int
    {
        return match ($this) {
            self::Hour => 60,
            self::Day => 24,
            self::Week => 7,
            self::Month => 30,
        };
    }

    /**
     * Number of buckets grouped per chart bar (5-minute slots for 1 hour).
     */
    public function bucketsPerBar(): int
    {
        return $this === self::Hour ? 5 : 1;
    }

    /**
     * Human-readable label of the period.
     */
    public function label(): string
    {
        return match ($this) {
            self::Hour => 'last hour',
            self::Day => 'last 24 hours',
            self::Week => 'last 7 days',
            self::Month => 'last 30 days',
        };
    }

    /**
     * Unit of the chart bars.
     */
    public function unit(): string
    {
        return match ($this) {
            self::Hour => 'per 5 minutes',
            self::Day => 'per hour',
            self::Week, self::Month => 'per day',
        };
    }
}
