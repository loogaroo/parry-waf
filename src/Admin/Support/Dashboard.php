<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Support;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Stats\Granularity;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;

/**
 * Dashboard data, in the format expected by the page and by the
 * "api/stats" JSON endpoint (numbers already formatted, except the chart
 * bars).
 */
final class Dashboard
{
    /** Usable chart height (SVG units). */
    public const CHART_HEIGHT = 170;

    public function __construct(
        private readonly Statistics $statistics,
        private readonly BanManager $bans,
        private readonly RuleSet $rules,
    ) {}

    /**
     * @return array<string, mixed>
     */
    public function data(Period $period): array
    {
        $summary = $this->statistics->summary($period);
        $current = $summary['current'];
        $previous = $summary['previous'];

        $detected = $current['detected'] ?? 0;
        $blocked = $current['blocked'] ?? 0;
        $bannedHits = $current['banned_hits'] ?? 0;
        $blockedByRules = max(0, $blocked - $bannedHits);

        $activeBans = $this->bans->active(IpState::BAN);

        return [
            'period' => $period->value,
            'label' => $period->label(),
            'unit' => $period->unit(),
            'requests' => Format::number($current['requests'] ?? 0),
            'reqDelta' => Format::delta($current['requests'] ?? 0, $previous['requests'] ?? 0),
            'detTotal' => Format::number($detected),
            'detDelta' => Format::delta($detected, $previous['detected'] ?? 0),
            'blkTotal' => Format::number($blocked),
            'blkDelta' => Format::delta($blocked, $previous['blocked'] ?? 0),
            'blkRate' => Format::percent($blockedByRules, $detected),
            'bannedHits' => Format::number($bannedHits),
            'rateLimited' => Format::number($current['rate_limited'] ?? 0),
            'errors' => Format::number($current['errors'] ?? 0),
            'bans' => Format::number($current['banned'] ?? 0),
            'activeBans' => Format::number(\count($activeBans)),
            'recidivists' => Format::number(\count(array_filter($activeBans, static fn (IpState $s): bool => $s->offenses > 0))),
            'bars' => $this->bars($period),
            'categories' => $this->categories($summary['categories'], $period),
            'topIps' => $this->topIps($period, 5),
            'topRules' => $this->topRules($period, 5),
        ];
    }

    /**
     * Chart bars: detections and blocks per slot.
     *
     * @return list<array{det: int, blk: int, label: string}>
     */
    public function bars(Period $period): array
    {
        $series = $this->statistics->series($period, ['detected', 'blocked', 'banned_hits']);
        $every = match ($period) {
            Period::Hour, Period::Day => 3,
            Period::Week => 1,
            Period::Month => 5,
        };

        $bars = [];
        foreach ($series as $i => $bar) {
            $values = $bar['values'];
            $det = $values['detected'];
            $start = $bar['start'];
            $bars[] = [
                'det' => $det,
                'blk' => min($det, max(0, $values['blocked'] - $values['banned_hits'])),
                'label' => $i % $every === 0 ? match ($period->granularity()) {
                    Granularity::Minute => $start->format('H:i'),
                    Granularity::Hour => $start->format('H').'h',
                    Granularity::Day => $start->format('d/m'),
                } : '',
            ];
        }

        return $bars;
    }

    /**
     * SVG geometry of the bars (rendered by Blade, without raw HTML).
     *
     * @param  list<array{det: int, blk: int, label: string}>  $bars
     * @return list<array{x: float, logged: array{y: int, height: int}, blocked: array{y: int, height: int}}>
     */
    public static function geometry(array $bars): array
    {
        $max = max(1, ...array_map(static fn (array $b): int => $b['det'], $bars ?: [['det' => 1]]));
        $out = [];

        foreach ($bars as $i => $bar) {
            $height = max(2, (int) round($bar['det'] / $max * self::CHART_HEIGHT));
            $blocked = (int) round($bar['blk'] / $max * self::CHART_HEIGHT);
            $logged = max(1, $height - $blocked);
            $out[] = [
                'x' => $i * 10 + 1.5,
                'logged' => ['y' => 180 - $blocked - $logged, 'height' => $logged],
                'blocked' => ['y' => 180 - $blocked, 'height' => $blocked],
            ];
        }

        return $out;
    }

    /**
     * @param  array<string, int>  $categories
     * @return list<array{name: string, value: string, pct: int, url: string}>
     */
    private function categories(array $categories, Period $period): array
    {
        $max = max(1, ...array_values($categories ?: [1]));
        $out = [];

        foreach ($categories as $key => $count) {
            $out[] = [
                'name' => Category::tryFrom($key)?->label() ?? $key,
                'value' => Format::number($count),
                'pct' => (int) round($count / $max * 100),
                'url' => self::incidentsUrl($period, ['category' => $key]),
            ];
        }

        return $out;
    }

    /**
     * @return list<array{ip: string, value: string, banned: bool, url: string}>
     */
    public function topIps(Period $period, int $limit): array
    {
        $out = [];
        foreach ($this->statistics->top('ip', $period, $limit) as $ip => $count) {
            $state = null;
            try {
                $state = $this->bans->state((string) $ip);
            } catch (\InvalidArgumentException) {
                // IP that cannot be normalized: shown without a state.
            }
            $out[] = [
                'ip' => (string) $ip,
                'value' => Format::number($count),
                'banned' => $state?->isBan() ?? false,
                'url' => self::incidentsUrl($period, ['q' => (string) $ip]),
            ];
        }

        return $out;
    }

    /**
     * @return list<array{id: string, name: string, value: string, url: string}>
     */
    public function topRules(Period $period, int $limit): array
    {
        $categories = [];
        foreach ($this->rules->catalog() as $entry) {
            $categories[$entry['signature']->id] = $entry['category']->label();
        }

        $out = [];
        foreach ($this->statistics->top('rule', $period, $limit) as $id => $count) {
            $id = (string) $id;
            $description = $this->rules->describe($id);
            $out[] = [
                'id' => $id,
                'name' => trim(($categories[$id] ?? '').($description !== '' ? ' — '.$description : ''), ' —'),
                'value' => Format::number($count),
                'url' => self::incidentsUrl($period, ['q' => $id]),
            ];
        }

        return $out;
    }

    /**
     * Incidents page, filtered and limited to the displayed period.
     *
     * @param  array<string, string>  $filters
     */
    private static function incidentsUrl(Period $period, array $filters): string
    {
        return route('parry.incidents', $filters + ['period' => $period->value]);
    }

    /**
     * @return list<array{path: string, value: string}>
     */
    public function topPaths(Period $period, int $limit): array
    {
        $out = [];
        foreach ($this->statistics->top('path', $period, $limit) as $path => $count) {
            $out[] = ['path' => (string) $path, 'value' => Format::number($count)];
        }

        return $out;
    }
}
