<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats;

use Carbon\CarbonInterface;

/**
 * Granularity of the statistics time buckets.
 */
enum Granularity: string
{
    case Minute = 'm';
    case Hour = 'h';
    case Day = 'd';

    /**
     * Id of the bucket containing the given instant (application time zone).
     */
    public function bucket(CarbonInterface $time): string
    {
        return $time->format(match ($this) {
            self::Minute => 'YmdHi',
            self::Hour => 'YmdH',
            self::Day => 'Ymd',
        });
    }

    /**
     * Start of the bucket containing the given instant.
     */
    public function start(CarbonInterface $time): CarbonInterface
    {
        return match ($this) {
            self::Minute => $time->copy()->startOfMinute(),
            self::Hour => $time->copy()->startOfHour(),
            self::Day => $time->copy()->startOfDay(),
        };
    }

    /**
     * Steps back $count buckets.
     */
    public function sub(CarbonInterface $time, int $count): CarbonInterface
    {
        return match ($this) {
            self::Minute => $time->copy()->subMinutes($count),
            self::Hour => $time->copy()->subHours($count),
            self::Day => $time->copy()->subDays($count),
        };
    }

    /**
     * Ids of the $count buckets ending with the one of $end (oldest first).
     *
     * @return list<string>
     */
    public function range(CarbonInterface $end, int $count): array
    {
        $buckets = [];
        for ($i = $count - 1; $i >= 0; $i--) {
            $buckets[] = $this->bucket($this->sub($end, $i));
        }

        return $buckets;
    }

    /**
     * Retention (seconds) of the buckets of this granularity.
     *
     * @param  array{minute: int, hour: int, day: int}  $retention  In minutes, hours and days.
     */
    public function ttl(array $retention): int
    {
        return match ($this) {
            self::Minute => $retention['minute'] * 60 + 60,
            self::Hour => $retention['hour'] * 3600 + 3600,
            self::Day => $retention['day'] * 86400 + 86400,
        };
    }
}
