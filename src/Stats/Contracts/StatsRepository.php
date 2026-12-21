<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats\Contracts;

use Loogaroo\Parry\Stats\Granularity;

/**
 * Statistics storage in the cache: counters per time bucket, capped tops
 * and a circular buffer of recent incidents.
 *
 * Writes only happen on incidents (and for the sampled request counter);
 * none of them takes a lock.
 */
interface StatsRepository
{
    /**
     * Increments counters in the current buckets of each granularity, and
     * the tops (hour and day granularities).
     *
     * @param  array<string, int>  $counters  Metric => increment.
     * @param  array<string, list<string>>  $tops  Dimension (ip, rule, path) => items.
     * @param  array<string, string>  $buckets  Granularity (value) => current bucket.
     */
    public function increment(array $counters, array $tops, array $buckets): void;

    /**
     * Adds aggregated amounts to one bucket, current or past (log import).
     * Tops are ignored for the minute granularity, as in increment().
     *
     * @param  array<string, int>  $counters  Metric => amount.
     * @param  array<string, array<string, int>>  $tops  Dimension => (item => amount).
     */
    public function add(Granularity $granularity, string $bucket, array $counters, array $tops): void;

    /**
     * Metric sums over a list of buckets, bucket by bucket.
     *
     * @param  list<string>  $buckets
     * @param  list<string>  $metrics
     * @return array<string, array<string, int>> Bucket => (metric => value).
     */
    public function counters(Granularity $granularity, array $buckets, array $metrics): array;

    /**
     * Top of a dimension over a list of buckets (hour or day).
     *
     * @param  list<string>  $buckets
     * @return array<string, int> Item => total, sorted by decreasing total.
     */
    public function top(string $dimension, Granularity $granularity, array $buckets, int $limit): array;

    /**
     * Adds an incident to the circular buffer.
     *
     * @param  array<string, mixed>  $event
     */
    public function pushRecent(array $event): void;

    /**
     * Recent incidents, most recent first.
     *
     * @return list<array<string, mixed>>
     */
    public function recent(int $limit): array;

    /**
     * Clears all statistics (generation change: the old keys expire on
     * their own).
     */
    public function clear(): void;
}
