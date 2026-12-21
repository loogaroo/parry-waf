<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Stats;

use Closure;
use Illuminate\Cache\RedisStore;
use Illuminate\Redis\Connections\Connection;
use Illuminate\Redis\Connections\PhpRedisConnection;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Support\ParryCache;
use RuntimeException;

/**
 * Statistics on Redis, in one round trip per incident (pipeline):
 * - counters: one hash per (granularity, bucket), HINCRBY;
 * - tops: one sorted set per (dimension, granularity, bucket), ZINCRBY,
 *   trimmed to the "top_size" best items;
 * - recent incidents: LPUSH + LTRIM list.
 *
 * Keys share the prefix of the Redis cache store.
 */
final class RedisStatsRepository implements StatsRepository
{
    public function __construct(
        private readonly ParryCache $cache,
        private readonly Settings $settings,
    ) {}

    public function increment(array $counters, array $tops, array $buckets): void
    {
        $generation = $this->generation();
        $topSize = $this->settings->topSize;
        $retention = $this->settings->statsRetention;

        $this->pipeline(function ($pipe) use ($counters, $tops, $buckets, $generation, $topSize, $retention): void {
            foreach (Granularity::cases() as $granularity) {
                $bucket = $buckets[$granularity->value] ?? null;
                if ($bucket === null) {
                    continue;
                }

                $ttl = $granularity->ttl($retention);
                $hash = $this->key('stats', $generation, $granularity->value, $bucket);

                foreach ($counters as $metric => $amount) {
                    $pipe->hincrby($hash, $metric, $amount);
                }
                $pipe->expire($hash, $ttl);

                if ($granularity === Granularity::Minute) {
                    continue;
                }

                foreach ($tops as $dimension => $items) {
                    $set = $this->key('top', $generation, $dimension, $granularity->value, $bucket);
                    foreach ($items as $item) {
                        $pipe->zincrby($set, 1, $item);
                    }
                    // Cap: only the "top_size" best items are kept.
                    $pipe->zremrangebyrank($set, 0, -($topSize + 1));
                    $pipe->expire($set, $ttl);
                }
            }
        });
    }

    public function add(Granularity $granularity, string $bucket, array $counters, array $tops): void
    {
        $generation = $this->generation();
        $topSize = $this->settings->topSize;
        $ttl = $granularity->ttl($this->settings->statsRetention);

        $this->pipeline(function ($pipe) use ($granularity, $bucket, $counters, $tops, $generation, $topSize, $ttl): void {
            $hash = $this->key('stats', $generation, $granularity->value, $bucket);
            foreach ($counters as $metric => $amount) {
                if ($amount > 0) {
                    $pipe->hincrby($hash, $metric, $amount);
                }
            }
            $pipe->expire($hash, $ttl);

            if ($granularity === Granularity::Minute) {
                return;
            }

            foreach ($tops as $dimension => $items) {
                $set = $this->key('top', $generation, $dimension, $granularity->value, $bucket);
                foreach ($items as $item => $amount) {
                    if ($amount > 0) {
                        $pipe->zincrby($set, $amount, (string) $item);
                    }
                }
                $pipe->zremrangebyrank($set, 0, -($topSize + 1));
                $pipe->expire($set, $ttl);
            }
        });
    }

    public function counters(Granularity $granularity, array $buckets, array $metrics): array
    {
        $generation = $this->generation();
        $result = array_fill_keys($buckets, array_fill_keys($metrics, 0));

        if ($buckets === []) {
            return $result;
        }

        $replies = $this->pipeline(function ($pipe) use ($buckets, $generation, $granularity): void {
            foreach ($buckets as $bucket) {
                $pipe->hgetall($this->key('stats', $generation, $granularity->value, $bucket));
            }
        });

        foreach ($buckets as $i => $bucket) {
            $values = $replies[$i] ?? [];
            if (! \is_array($values)) {
                continue;
            }
            foreach ($metrics as $metric) {
                $value = $values[$metric] ?? 0;
                $result[$bucket][$metric] = is_numeric($value) ? (int) $value : 0;
            }
        }

        return $result;
    }

    public function top(string $dimension, Granularity $granularity, array $buckets, int $limit): array
    {
        $generation = $this->generation();
        $connection = $this->connection();
        $phpredis = $connection instanceof PhpRedisConnection;

        $replies = $this->pipeline(function ($pipe) use ($buckets, $generation, $dimension, $granularity, $phpredis): void {
            foreach ($buckets as $bucket) {
                $key = $this->key('top', $generation, $dimension, $granularity->value, $bucket);
                $phpredis ? $pipe->zrevrange($key, 0, -1, true) : $pipe->zrevrange($key, 0, -1, ['withscores' => true]);
            }
        });

        $totals = [];
        foreach ($replies as $reply) {
            if (! \is_array($reply)) {
                continue;
            }
            foreach ($reply as $item => $score) {
                if (is_numeric($score)) {
                    $totals[(string) $item] = ($totals[(string) $item] ?? 0) + (int) $score;
                }
            }
        }

        arsort($totals);

        return \array_slice($totals, 0, $limit, true);
    }

    public function pushRecent(array $event): void
    {
        $key = $this->key('recent', $this->generation());
        $size = $this->settings->recentSize;
        $payload = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);

        $this->pipeline(function ($pipe) use ($key, $size, $payload): void {
            $pipe->lpush($key, $payload);
            $pipe->ltrim($key, 0, $size - 1);
            $pipe->expire($key, 30 * 86400);
        });
    }

    public function recent(int $limit): array
    {
        $items = $this->connection()->lrange($this->key('recent', $this->generation()), 0, min($limit, $this->settings->recentSize) - 1);

        $events = [];
        foreach (\is_array($items) ? $items : [] as $item) {
            $event = \is_string($item) ? json_decode($item, true) : null;
            if (\is_array($event)) {
                /** @var array<string, mixed> $event */
                $events[] = $event;
            }
        }

        return $events;
    }

    public function clear(): void
    {
        $this->connection()->incr($this->key('stats', 'generation'));
    }

    private function generation(): string
    {
        $value = $this->connection()->get($this->key('stats', 'generation'));

        return 'g'.(is_numeric($value) ? (int) $value : 0);
    }

    /**
     * Full key: cache store prefix + Parry prefix.
     */
    private function key(string ...$parts): string
    {
        return $this->store()->getPrefix().$this->cache->key(...$parts);
    }

    private function store(): RedisStore
    {
        $store = $this->cache->repository()->getStore();

        if (! $store instanceof RedisStore) {
            throw new RuntimeException('The Parry Redis stats strategy requires a Redis cache store.');
        }

        return $store;
    }

    private function connection(): Connection
    {
        return $this->store()->connection();
    }

    /**
     * Runs commands in a pipeline (single round trip) and returns the replies.
     *
     * @param  Closure(mixed): void  $commands
     * @return list<mixed>
     */
    private function pipeline(Closure $commands): array
    {
        $connection = $this->connection();

        $replies = $connection instanceof PhpRedisConnection
            ? $connection->pipeline($commands)
            : $connection->command('pipeline', [$commands]);

        return \is_array($replies) ? array_values($replies) : [];
    }
}
