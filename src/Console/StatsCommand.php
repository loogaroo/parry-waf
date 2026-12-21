<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Loogaroo\Parry\Admin\Support\Format;
use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Stats\Period;
use Loogaroo\Parry\Stats\Statistics;

/**
 * Statistics over a period.
 */
final class StatsCommand extends Command
{
    protected $signature = 'parry:stats {--period=24h : 1h, 24h, 7d or 30d} {--top=5 : Number of items per top list}';

    protected $description = 'Shows Parry statistics over a period.';

    public function handle(Statistics $statistics): int
    {
        $period = Period::fromInput($this->option('period'));
        $limit = max(1, (int) $this->option('top'));
        $summary = $statistics->summary($period);
        $current = $summary['current'];
        $previous = $summary['previous'];

        $this->components->info('Parry — '.$period->label());

        $labels = [
            'requests' => 'Analyzed requests (estimate)',
            'detected' => 'Detections',
            'blocked' => 'Blocked requests',
            'rate_limited' => 'Rate limited (flood)',
            'banned' => 'Bans issued',
            'banned_hits' => 'Requests from banned IPs',
            'errors' => 'Internal errors',
        ];

        $this->table(['Metric', 'Period', 'Previous', 'Change'], array_map(
            static fn (string $metric, string $label): array => [$label, Format::number($current[$metric] ?? 0), Format::number($previous[$metric] ?? 0), Format::delta($current[$metric] ?? 0, $previous[$metric] ?? 0)],
            array_keys($labels),
            $labels,
        ));

        if ($summary['categories'] !== []) {
            $this->table(['Category', 'Detections'], array_map(
                static fn (string $category, int $count): array => [Category::tryFrom($category)?->label() ?? $category, Format::number($count)],
                array_keys($summary['categories']),
                $summary['categories'],
            ));
        }

        foreach (['ip' => 'IP', 'rule' => 'Rule', 'path' => 'Path'] as $dimension => $label) {
            $top = $statistics->top($dimension, $period, $limit);
            if ($top !== []) {
                $this->table(['Top '.$label, 'Incidents'], array_map(static fn (string|int $item, int $count): array => [(string) $item, Format::number($count)], array_keys($top), $top));
            }
        }

        return self::SUCCESS;
    }
}
