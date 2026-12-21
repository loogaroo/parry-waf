<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Str;
use Loogaroo\Parry\Support\ParryCache;
use Throwable;

/**
 * Environment checks shared by parry:install and parry:status.
 *
 * @internal
 *
 * @phpstan-require-extends Command
 */
trait RunsChecks
{
    /**
     * Checks the cache store and the log channel; returns false on a blocking error.
     */
    protected function runChecks(ParryCache $cache): bool
    {
        $store = $cache->storeName();
        $driver = $cache->driver();

        try {
            $key = $cache->key('install-check', Str::random(8));
            $repository = $cache->repository();
            $repository->put($key, 'ok', 10);
            $works = $repository->get($key) === 'ok';
            $repository->forget($key);
        } catch (Throwable $e) {
            $works = false;
            $this->components->error('Cache store "'.$store.'" unreachable: '.$e->getMessage());
        }

        $this->components->twoColumnDetail('Cache store', $store.' ('.$driver.')'.($works ? ' <fg=green>✓</>' : ' <fg=red>✗</>'));
        $ok = $works;

        if ($driver === 'database') {
            $this->components->warn('"database" store: checking bans costs one SQL query per HTTP request. Redis is recommended (PARRY_CACHE_STORE).');
        } elseif ($driver === 'array') {
            $this->components->warn('"array" store: state (bans, statistics) is lost on every request. Use file, redis or database.');
        } elseif ($driver === 'file') {
            $this->components->warn('"file" store: works, but Redis is recommended in production (atomic counters, cheaper incidents).');
        }

        $channel = config('parry.logging.channel', 'parry');
        $path = config('logging.channels.'.(\is_string($channel) ? $channel : 'parry').'.path');

        if (\is_string($path) && $path !== '') {
            $directory = \dirname($path);
            $writable = is_dir($directory) ? is_writable($directory) : @mkdir($directory, 0775, true);
            $this->components->twoColumnDetail('Log channel "'.$channel.'"', $path.($writable ? ' <fg=green>✓</>' : ' <fg=red>✗ not writable</>'));
            $ok = $ok && $writable;
        } else {
            $this->components->twoColumnDetail('Log channel "'.$channel.'"', 'defined by the application (no file)');
        }

        return $ok;
    }
}
