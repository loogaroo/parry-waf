<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests;

use Illuminate\Contracts\Container\Container;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\ServiceProvider;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\ParryServiceProvider;
use Loogaroo\Parry\Settings;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    /**
     * @return list<class-string<ServiceProvider>>
     */
    protected function getPackageProviders($app): array
    {
        return [ParryServiceProvider::class];
    }

    /**
     * Changes the Parry configuration and resets its singletons.
     *
     * @param  array<string, mixed>  $config  Keys relative to "parry" (dot notation).
     */
    protected function parry(array $config): static
    {
        foreach ($config as $key => $value) {
            config()->set('parry.'.$key, $value);
        }

        foreach (ParryServiceProvider::SINGLETONS as $abstract) {
            $this->app->forgetInstance($abstract);
        }

        return $this;
    }

    /**
     * Replaces the default rule set with the given rules only
     * (engine tests independent from the real rules).
     *
     * @param  list<class-string>  $classes
     */
    protected function withRules(array $classes): static
    {
        $this->app->singleton(RuleSet::class, static fn (Container $app): RuleSet => new RuleSet(
            $app->make(Settings::class),
            array_map(static fn (string $class): object => $app->make($class), $classes),
        ));
        $this->app->forgetInstance(RuleSet::class);

        return $this;
    }

    /**
     * Uses a real cache store for Parry (array, file, database, redis),
     * flushed before the test. Redis is skipped when unreachable.
     */
    protected function useCacheStore(string $store): static
    {
        if ($store === 'database') {
            $this->loadLaravelMigrations();
        }

        if ($store === 'file') {
            // One directory per parallel process: a flush must not delete the files another process is reading.
            $token = getenv('TEST_TOKEN');
            config()->set('cache.stores.file.path', storage_path('framework/cache/data-parry-'.(\is_string($token) && $token !== '' ? $token : '0')));
            Cache::forgetDriver('file');
        }

        if ($store === 'redis') {
            if (! \extension_loaded('redis')) {
                $this->markTestSkipped('ext-redis missing');
            }

            try {
                $this->app->make('redis')->connection('cache')->ping();
            } catch (\Throwable $e) {
                $this->markTestSkipped('Redis unreachable: '.$e->getMessage());
            }
        }

        config()->set('cache.default', $store);

        if ($store === 'redis') {
            // No flush: the Redis database is shared by the parallel processes.
            // A unique prefix isolates the test instead.
            $this->parry(['cache.store' => $store, 'cache.prefix' => 'parry-test:'.bin2hex(random_bytes(6)).':']);
        } else {
            $this->parry(['cache.store' => $store]);
            Cache::store($store)->flush();
        }

        return $this;
    }
}
