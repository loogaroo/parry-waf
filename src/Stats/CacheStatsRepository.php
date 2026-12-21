<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats;

use Illuminate\Contracts\Cache\Repository;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Statistics on any cache store (file, database, array…), through the
 * Cache API only.
 *
 * - counters: one key per (granularity, bucket, metric), add() then
 *   increment();
 * - tops: one counter per item and one capped index per bucket. Counters
 *   are exact; the index is best effort (no lock: under heavy concurrency,
 *   a new item may be missing from the index);
 * - recent incidents: atomic sequence and "seq modulo size" slots.
 */
final class CacheStatsRepository implements StatsRepository
{
    public function __construct(
        private readonly ParryCache $cache,
        private readonly Settings $settings,
    ) {}

    public function increment(array $counters, array $tops, array $buckets): void
    {
        $repository = $this->cache->repository();
        $generation = $this->generation();

        foreach (Granularity::cases() as $granularity) {
            $bucket = $buckets[$granularity->value] ?? null;
            if ($bucket === null) {
                continue;
            }

            $ttl = $granularity->ttl($this->settings->statsRetention);

            foreach ($counters as $metric => $amount) {
                $this->incr($repository, $this->counterKey($generation, $granularity, $bucket, $metric), $amount, $ttl);
            }

            if ($granularity === Granularity::Minute) {
                continue;
            }

            foreach ($tops as $dimension => $items) {
                foreach ($items as $item) {
                    $this->incrementTop($repository, $generation, $dimension, $granularity, $bucket, $item, $ttl);
                }
            }
        }
    }

    public function add(Granularity $granularity, string $bucket, array $counters, array $tops): void
    {
        $repository = $this->cache->repository();
        $generation = $this->generation();
        $ttl = $granularity->ttl($this->settings->statsRetention);

        foreach ($counters as $metric => $amount) {
            if ($amount > 0) {
                $this->incr($repository, $this->counterKey($generation, $granularity, $bucket, $metric), $amount, $ttl);
            }
        }

        if ($granularity === Granularity::Minute) {
            return;
        }

        foreach ($tops as $dimension => $items) {
            // Largest first: the bucket index is capped at "top_size" items.
            arsort($items);
            foreach ($items as $item => $amount) {
                if ($amount > 0) {
                    $this->incrementTop($repository, $generation, $dimension, $granularity, $bucket, (string) $item, $ttl, $amount);
                }
            }
        }
    }

    public function counters(Granularity $granularity, array $buckets, array $metrics): array
    {
        $generation = $this->generation();
        $keys = [];

        foreach ($buckets as $bucket) {
            foreach ($metrics as $metric) {
                $keys[$this->counterKey($generation, $granularity, $bucket, $metric)] = [$bucket, $metric];
            }
        }

        $result = array_fill_keys($buckets, array_fill_keys($metrics, 0));

        if ($keys === []) {
            return $result;
        }

        foreach ($this->cache->repository()->many(array_keys($keys)) as $key => $value) {
            [$bucket, $metric] = $keys[$key];
            $result[$bucket][$metric] = is_numeric($value) ? (int) $value : 0;
        }

        return $result;
    }

    public function top(string $dimension, Granularity $granularity, array $buckets, int $limit): array
    {
        $repository = $this->cache->repository();
        $generation = $this->generation();
        $totals = [];

        foreach ($buckets as $bucket) {
            $index = $repository->get($this->topKey($generation, $dimension, $granularity, $bucket, 'index'), []);
            if (! \is_array($index) || $index === []) {
                continue;
            }

            $keys = [];
            foreach (array_keys($index) as $item) {
                $keys[$this->topKey($generation, $dimension, $granularity, $bucket, md5((string) $item))] = (string) $item;
            }

            foreach ($repository->many(array_keys($keys)) as $key => $value) {
                if (is_numeric($value)) {
                    $item = $keys[$key];
                    $totals[$item] = ($totals[$item] ?? 0) + (int) $value;
                }
            }
        }

        arsort($totals);

        return \array_slice($totals, 0, $limit, true);
    }

    public function pushRecent(array $event): void
    {
        $repository = $this->cache->repository();
        $generation = $this->generation();
        $size = $this->settings->recentSize;

        $sequence = $this->incr($repository, $this->cache->key('recent', $generation, 'seq'), 1, null);

        $repository->put($this->cache->key('recent', $generation, (string) ($sequence % $size)), $event, 30 * 86400);
    }

    public function recent(int $limit): array
    {
        $repository = $this->cache->repository();
        $generation = $this->generation();
        $size = $this->settings->recentSize;
        $sequence = $repository->get($this->cache->key('recent', $generation, 'seq'), 0);
        $sequence = is_numeric($sequence) ? (int) $sequence : 0;

        $count = min($limit, $size, $sequence);
        if ($count <= 0) {
            return [];
        }

        $keys = [];
        for ($i = 0; $i < $count; $i++) {
            $keys[] = $this->cache->key('recent', $generation, (string) (($sequence - $i) % $size));
        }

        $events = [];
        foreach ($repository->many($keys) as $value) {
            if (\is_array($value)) {
                /** @var array<string, mixed> $value */
                $events[] = $value;
            }
        }

        return $events;
    }

    public function clear(): void
    {
        $this->incr($this->cache->repository(), $this->cache->key('stats', 'generation'), 1, null);
    }

    /**
     * Current generation (incremented by clear()).
     */
    private function generation(): string
    {
        $value = $this->cache->repository()->get($this->cache->key('stats', 'generation'), 0);

        return 'g'.(is_numeric($value) ? (int) $value : 0);
    }

    private function counterKey(string $generation, Granularity $granularity, string $bucket, string $metric): string
    {
        return $this->cache->key('stats', $generation, $granularity->value, $bucket, $metric);
    }

    private function topKey(string $generation, string $dimension, Granularity $granularity, string $bucket, string $suffix): string
    {
        return $this->cache->key('top', $generation, $dimension, $granularity->value, $bucket, $suffix);
    }

    /**
     * Increments a top counter and adds the item to the bucket index when it is new.
     */
    private function incrementTop(Repository $repository, string $generation, string $dimension, Granularity $granularity, string $bucket, string $item, int $ttl, int $amount = 1): void
    {
        $value = $this->incr($repository, $this->topKey($generation, $dimension, $granularity, $bucket, md5($item)), $amount, $ttl);

        if ($value !== $amount) {
            return;
        }

        $indexKey = $this->topKey($generation, $dimension, $granularity, $bucket, 'index');
        $index = $repository->get($indexKey, []);
        $index = \is_array($index) ? $index : [];

        if (\count($index) >= $this->settings->topSize) {
            return;
        }

        $index[$item] = 1;
        $repository->put($indexKey, $index, $ttl);
    }

    /**
     * Atomic increment (depending on the store) that creates the key if needed.
     *
     * With a TTL: add() (atomic on redis, database, memcached) then
     * increment(), which keeps the expiration. Without a TTL: increment()
     * first (creates the key on most stores), add() otherwise.
     */
    private function incr(Repository $repository, string $key, int $amount, ?int $ttl): int
    {
        if ($ttl !== null) {
            if ($repository->add($key, $amount, $ttl)) {
                return $amount;
            }

            $value = $repository->increment($key, $amount);

            return \is_int($value) ? $value : $amount;
        }

        $value = $repository->increment($key, $amount);
        if (\is_int($value)) {
            return $value;
        }

        if ($repository->add($key, $amount)) {
            return $amount;
        }

        $value = $repository->increment($key, $amount);

        return \is_int($value) ? $value : $amount;
    }
}
