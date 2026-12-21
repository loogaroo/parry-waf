<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Support;

use Closure;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Config\Repository as Config;
use Loogaroo\Parry\Settings;

/**
 * Access to Parry's cache store (the application's default one) with a
 * dedicated key prefix.
 */
final class ParryCache
{
    private ?Repository $repository = null;

    public function __construct(
        private readonly CacheFactory $cache,
        private readonly Settings $settings,
        private readonly Config $config,
    ) {}

    /**
     * Cache repository used by Parry (resolved on first use).
     */
    public function repository(): Repository
    {
        return $this->repository ??= $this->cache->store($this->settings->cacheStore);
    }

    /**
     * Name of the effective store ("redis", "file", "database"…).
     */
    public function storeName(): string
    {
        $default = $this->config->get('cache.default');

        return $this->settings->cacheStore ?? (\is_string($default) ? $default : 'file');
    }

    /**
     * Driver of the effective store.
     */
    public function driver(): string
    {
        $driver = $this->config->get('cache.stores.'.$this->storeName().'.driver');

        return \is_string($driver) ? $driver : 'unknown';
    }

    /**
     * Builds a prefixed key.
     */
    public function key(string ...$parts): string
    {
        return $this->settings->cachePrefix.implode(':', $parts);
    }

    /**
     * Runs $callback under a lock when the store supports it (otherwise without).
     * The lock is only used for rare writes (bans, index).
     *
     * @template T
     *
     * @param  Closure(): T  $callback
     * @return T
     */
    public function withLock(string $name, Closure $callback): mixed
    {
        $store = $this->repository()->getStore();

        if (! $store instanceof LockProvider) {
            return $callback();
        }

        try {
            return $store->lock($this->key('lock', $name), 5)->block(2, $callback);
        } catch (LockTimeoutException) {
            // Lock not acquired in time (contention): best effort, without a lock.
            return $callback();
        }
    }
}
