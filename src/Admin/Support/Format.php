<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Support;

use Carbon\CarbonInterface;
use Illuminate\Support\Carbon;

/**
 * Formatting helpers for the administration interface.
 */
final class Format
{
    /**
     * Integer: "184,230".
     */
    public static function number(int|float $value): string
    {
        return number_format((float) $value, 0, '.', ',');
    }

    /**
     * Percentage: "72%".
     */
    public static function percent(int|float $part, int|float $total): string
    {
        if ($total <= 0) {
            return '—';
        }

        return self::number(round($part / $total * 100)).'%';
    }

    /**
     * Change compared with the previous period: "+4%", "−3%", "—".
     */
    public static function delta(int $current, int $previous): string
    {
        if ($previous <= 0) {
            return $current > 0 ? 'new' : '—';
        }

        $change = (int) round(($current - $previous) / $previous * 100);

        return ($change > 0 ? '+' : ($change < 0 ? '−' : '')).self::number(abs($change)).'%';
    }

    /**
     * Remaining duration: "57 min", "11h 18m", "6d 20h", "1d".
     */
    public static function duration(int $seconds): string
    {
        $minutes = (int) ceil(max(0, $seconds) / 60);

        if ($minutes < 60) {
            return $minutes.' min';
        }

        $hours = intdiv($minutes, 60);
        if ($hours < 24) {
            return \sprintf('%dh %02dm', $hours, $minutes % 60);
        }

        return $hours % 24 === 0 ? intdiv($hours, 24).'d' : \sprintf('%dd %dh', intdiv($hours, 24), $hours % 24);
    }

    /**
     * Short relative date: "Today 15:44", "Yesterday 10:02", "Nov 28 18:05".
     */
    public static function since(int $timestamp): string
    {
        $date = self::local(Carbon::createFromTimestamp($timestamp));
        $now = self::local(Carbon::now());

        return match (true) {
            $date->isSameDay($now) => 'Today '.$date->format('H:i'),
            $date->isSameDay($now->copy()->subDay()) => 'Yesterday '.$date->format('H:i'),
            default => $date->format('M j H:i'),
        };
    }

    /**
     * Time of an ISO 8601 timestamp: "15:47:12".
     */
    public static function time(mixed $iso): string
    {
        $date = self::parse($iso);

        return $date === null ? '—' : $date->format('H:i:s');
    }

    /**
     * Full date of an ISO 8601 timestamp: "2026-11-29 15:47:12".
     */
    public static function dateTime(mixed $iso): string
    {
        $date = self::parse($iso);

        return $date === null ? '—' : $date->format('Y-m-d H:i:s');
    }

    /**
     * File size: "1.8 MB".
     */
    public static function bytes(int $bytes): string
    {
        $units = ['B', 'KB', 'MB', 'GB'];
        $value = (float) $bytes;
        $unit = 0;

        while ($value >= 1024 && $unit < \count($units) - 1) {
            $value /= 1024;
            $unit++;
        }

        return number_format($value, $unit === 0 ? 0 : 1, '.', ',').' '.$units[$unit];
    }

    /**
     * Shortened incident id: "01JDZ8…CHWS".
     */
    public static function shortId(string $id): string
    {
        return \strlen($id) > 12 ? substr($id, 0, 6).'…'.substr($id, -4) : $id;
    }

    private static function parse(mixed $iso): ?CarbonInterface
    {
        if (! \is_string($iso) || $iso === '') {
            return null;
        }

        try {
            return self::local(Carbon::parse($iso));
        } catch (\Throwable) {
            return null;
        }
    }

    private static function local(CarbonInterface $date): CarbonInterface
    {
        $timezone = config('app.timezone');

        return \is_string($timezone) && $timezone !== '' ? $date->copy()->setTimezone($timezone) : $date;
    }
}
