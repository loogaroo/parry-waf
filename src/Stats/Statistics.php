<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats;

use Carbon\CarbonInterface;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;

/**
 * Parry statistics: recording incidents and aggregated reads (dashboard,
 * commands).
 *
 * Metrics: requests (sampled then extrapolated), detected, blocked,
 * rate_limited, banned (bans created), banned_hits (requests refused
 * because of a ban or the blocklist), errors, cat:<category>.
 */
final class Statistics
{
    public const METRICS = ['requests', 'detected', 'blocked', 'rate_limited', 'banned', 'banned_hits', 'errors'];

    public const DIMENSIONS = ['ip', 'rule', 'path'];

    public function __construct(
        private readonly StatsRepository $repository,
        private readonly Settings $settings,
    ) {}

    /**
     * Storage strategy in use.
     */
    public function repository(): StatsRepository
    {
        return $this->repository;
    }

    /**
     * Counts a sampled request, weighted by the inverse of the sampling
     * rate (extrapolation at write time: changing the rate does not distort
     * the history).
     */
    public function recordSample(): void
    {
        $rate = $this->settings->sampleRate;
        if ($rate <= 0.0) {
            return;
        }

        $this->repository->increment(['requests' => max(1, (int) round(1 / $rate))], [], $this->buckets());
    }

    /**
     * Counts an incident.
     *
     * @param  list<array<string, mixed>>  $events  Logged events (already redacted), added to recent incidents.
     */
    public function recordVerdict(Request $request, Verdict $verdict, array $events = []): void
    {
        $counters = [];
        $tops = [];
        $ip = (string) $request->ip();
        $path = mb_substr($request->getPathInfo(), 0, 200);

        if ($verdict->errors !== []) {
            $counters['errors'] = \count($verdict->errors);
        }

        if (\in_array($verdict->reason, ['banned', 'blocklist'], true)) {
            // Requests from IPs already refused: counters only (minimal cost against a persistent attacker).
            $counters['banned_hits'] = 1;
            $counters['blocked'] = 1;
        } elseif ($verdict->reason === 'flood') {
            $counters['rate_limited'] = 1;
            $tops = ['ip' => [$ip], 'path' => [$path]];
        } elseif ($verdict->hasDetections()) {
            $counters['detected'] = 1;
            if ($verdict->action === Action::Block) {
                $counters['blocked'] = 1;
            }
            foreach ($verdict->categories() as $category) {
                $counters['cat:'.$category] = 1;
            }
            $tops = ['ip' => [$ip], 'rule' => $verdict->ruleIds(), 'path' => [$path]];
        }

        if ($verdict->triggeredBan()) {
            $counters['banned'] = 1;
        }

        if ($counters !== []) {
            $this->repository->increment($counters, $tops, $this->buckets());
        }

        foreach ($events as $event) {
            $this->repository->pushRecent($event);
        }
    }

    /**
     * Counts a manual ban (console, admin).
     */
    public function recordBan(): void
    {
        $this->repository->increment(['banned' => 1], [], $this->buckets());
    }

    /**
     * Totals of the period and of the previous period.
     *
     * @return array{current: array<string, int>, previous: array<string, int>, categories: array<string, int>}
     */
    public function summary(Period $period, ?CarbonInterface $now = null): array
    {
        $now ??= Carbon::now();
        $granularity = $period->granularity();
        $count = $period->buckets();
        $categoryMetrics = array_map(static fn (Category $c): string => 'cat:'.$c->value, Category::cases());

        $current = $this->sum($this->repository->counters($granularity, $granularity->range($now, $count), [...self::METRICS, ...$categoryMetrics]));
        $previous = $this->sum($this->repository->counters($granularity, $granularity->range($granularity->sub($now, $count), $count), self::METRICS));

        $categories = [];
        foreach (Category::cases() as $category) {
            $value = $current['cat:'.$category->value] ?? 0;
            unset($current['cat:'.$category->value]);
            if ($value > 0) {
                $categories[$category->value] = $value;
            }
        }
        arsort($categories);

        return ['current' => $current, 'previous' => $previous, 'categories' => $categories];
    }

    /**
     * Time series of the period (one entry per chart bar).
     *
     * @param  list<string>  $metrics
     * @return list<array{start: CarbonInterface, values: array<string, int>}>
     */
    public function series(Period $period, array $metrics = ['detected', 'blocked'], ?CarbonInterface $now = null): array
    {
        $now ??= Carbon::now();
        $granularity = $period->granularity();
        $count = $period->buckets();
        $perBar = max(1, $period->bucketsPerBar());
        $end = $granularity->start($now);
        $buckets = $granularity->range($now, $count);
        $values = $this->repository->counters($granularity, $buckets, $metrics);

        $series = [];
        foreach (array_chunk($buckets, $perBar) as $i => $chunk) {
            $bar = array_fill_keys($metrics, 0);
            foreach ($chunk as $bucket) {
                foreach ($metrics as $metric) {
                    $bar[$metric] += $values[$bucket][$metric] ?? 0;
                }
            }
            $series[] = ['start' => $granularity->sub($end, $count - 1 - $i * $perBar), 'values' => $bar];
        }

        return $series;
    }

    /**
     * Most targeted items of a dimension (ip, rule, path) over the period.
     *
     * @return array<string, int>
     */
    public function top(string $dimension, Period $period, int $limit = 10, ?CarbonInterface $now = null): array
    {
        $now ??= Carbon::now();

        // Tops are kept per hour and per day: the last hour reads the current and previous hourly buckets.
        [$granularity, $count] = match ($period) {
            Period::Hour => [Granularity::Hour, 2],
            Period::Day => [Granularity::Hour, 24],
            Period::Week => [Granularity::Day, 7],
            Period::Month => [Granularity::Day, 30],
        };

        return $this->repository->top($dimension, $granularity, $granularity->range($now, $count), $limit);
    }

    /**
     * Filtered recent incidents.
     *
     * @param  array{action?: string|null, category?: string|null, ip?: string|null, q?: string|null, since?: int|null}  $filters
     * @return list<array<string, mixed>>
     */
    public function recent(int $limit = 50, array $filters = []): array
    {
        $events = $this->repository->recent($this->settings->recentSize);
        $out = [];

        foreach ($events as $event) {
            if (! $this->accepts($event, $filters)) {
                continue;
            }
            $out[] = $event;
            if (\count($out) >= $limit) {
                break;
            }
        }

        return $out;
    }

    /**
     * Recent incident by id.
     *
     * @return array<string, mixed>|null
     */
    public function incident(string $incidentId): ?array
    {
        foreach ($this->repository->recent($this->settings->recentSize) as $event) {
            if (($event['incident_id'] ?? null) === $incidentId) {
                return $event;
            }
        }

        return null;
    }

    /**
     * Clears all statistics and recent incidents.
     */
    public function clear(): void
    {
        $this->repository->clear();
    }

    /**
     * Current buckets for each granularity.
     *
     * @return array<string, string>
     */
    private function buckets(): array
    {
        $now = Carbon::now();
        $buckets = [];

        foreach (Granularity::cases() as $granularity) {
            $buckets[$granularity->value] = $granularity->bucket($now);
        }

        return $buckets;
    }

    /**
     * @param  array<string, array<string, int>>  $counters
     * @return array<string, int>
     */
    private function sum(array $counters): array
    {
        $totals = [];

        foreach ($counters as $values) {
            foreach ($values as $metric => $value) {
                $totals[$metric] = ($totals[$metric] ?? 0) + $value;
            }
        }

        return $totals;
    }

    /**
     * @param  array<string, mixed>  $event
     * @param  array{action?: string|null, category?: string|null, ip?: string|null, q?: string|null, since?: int|null}  $filters
     */
    private function accepts(array $event, array $filters): bool
    {
        if (($filters['action'] ?? null) !== null && $filters['action'] !== '' && ($event['action'] ?? null) !== $filters['action']) {
            return false;
        }

        if (($filters['category'] ?? null) !== null && $filters['category'] !== '') {
            $categories = $event['categories'] ?? [];
            if (! \is_array($categories) || ! \in_array($filters['category'], $categories, true)) {
                return false;
            }
        }

        if (($filters['ip'] ?? null) !== null && $filters['ip'] !== '' && ($event['ip'] ?? null) !== $filters['ip']) {
            return false;
        }

        if (($filters['since'] ?? null) !== null) {
            $time = \is_string($event['timestamp'] ?? null) ? strtotime($event['timestamp']) : false;
            if ($time === false || $time < $filters['since']) {
                return false;
            }
        }

        $q = $filters['q'] ?? null;
        if ($q !== null && $q !== '') {
            // A complete IP is compared exactly: "203.0.113.1" must not match "203.0.113.10".
            $ip = $event['ip'] ?? '';
            if (filter_var($q, FILTER_VALIDATE_IP) !== false) {
                if (\is_string($ip) && strcasecmp($ip, $q) === 0) {
                    return true;
                }
                $ip = '';
            }

            $haystack = strtolower(implode(' ', array_filter([
                $event['path'] ?? '', $ip, $event['incident_id'] ?? '', $event['route'] ?? '',
                \is_array($event['rules'] ?? null) ? implode(' ', $event['rules']) : '',
            ], 'is_string')));
            if (! str_contains($haystack, strtolower($q))) {
                return false;
            }
        }

        return true;
    }
}
