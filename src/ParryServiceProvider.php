<?php

declare(strict_types=1);

namespace Loogaroo\Parry;

use Illuminate\Auth\Events\Failed;
use Illuminate\Cache\RedisStore;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Foundation\Http\Kernel as FoundationKernel;
use Illuminate\Support\ServiceProvider;
use Loogaroo\Parry\Engine\Exclusions;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\Normalizer;
use Loogaroo\Parry\Engine\RequestContextFactory;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Http\BlockResponseFactory;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\AbuseMonitor;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Logging\JsonLineFormatter;
use Loogaroo\Parry\Logging\WafLogger;
use Loogaroo\Parry\RateLimit\FloodGuard;
use Loogaroo\Parry\Reporting\IncidentReporter;
use Loogaroo\Parry\Stats\CacheStatsRepository;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Stats\RedisStatsRepository;
use Loogaroo\Parry\Stats\Statistics;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Parry service provider: configuration, engine (singletons), views and
 * optional registration of the global middleware.
 */
final class ParryServiceProvider extends ServiceProvider
{
    /**
     * Services instantiated once per process.
     *
     * @var list<class-string>
     */
    public const SINGLETONS = [
        Settings::class,
        Normalizer::class,
        Exclusions::class,
        RuleSet::class,
        RequestContextFactory::class,
        Firewall::class,
        BlockResponseFactory::class,
        ParryCache::class,
        BanManager::class,
        FloodGuard::class,
        WafLogger::class,
        IncidentReporter::class,
        StatsRepository::class,
        Statistics::class,
    ];

    /**
     * Registers the package services in the container.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/parry.php', 'parry');

        $this->app->singleton(Settings::class, static function (Container $app): Settings {
            $config = $app->make('config')->get('parry', []);

            return Settings::fromArray(\is_array($config) ? $config : []);
        });

        $this->app->singleton(Normalizer::class);
        $this->app->singleton(Exclusions::class);
        $this->app->singleton(RequestContextFactory::class);
        $this->app->singleton(Firewall::class);
        $this->app->singleton(BlockResponseFactory::class);
        $this->app->singleton(ParryCache::class);
        $this->app->singleton(BanManager::class);
        $this->app->singleton(FloodGuard::class);
        $this->app->singleton(WafLogger::class);
        $this->app->singleton(IncidentReporter::class);
        $this->app->singleton(Statistics::class);
        $this->app->singleton(StatsRepository::class, static function (Container $app): StatsRepository {
            $settings = $app->make(Settings::class);
            $cache = $app->make(ParryCache::class);

            $redis = match ($settings->statsDriver) {
                'redis' => true,
                'cache' => false,
                default => $cache->repository()->getStore() instanceof RedisStore,
            };

            return $redis ? new RedisStatsRepository($cache, $settings) : new CacheStatsRepository($cache, $settings);
        });

        $this->registerLogChannel();

        $this->app->singleton(RuleSet::class, static fn (Container $app): RuleSet => RuleSet::make(
            $app->make(Settings::class),
            static fn (string $class): object => $app->make($class),
        ));
    }

    /**
     * Boots the package: views, publishable resources and middleware.
     */
    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'parry');
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'parry');

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__.'/../config/parry.php' => $this->app->configPath('parry.php'),
            ], 'parry-config');

            $this->publishes([
                __DIR__.'/../resources/views/block.blade.php' => $this->app->resourcePath('views/vendor/parry/block.blade.php'),
            ], 'parry-views');

            $this->publishes([
                __DIR__.'/../resources/lang' => $this->app->langPath('vendor/parry'),
            ], 'parry-translations');

            $this->commands([
                Console\InstallCommand::class,
                Console\AuditCommand::class,
                Console\StatusCommand::class,
                Console\StatsCommand::class,
                Console\BanCommand::class,
                Console\UnbanCommand::class,
                Console\BansCommand::class,
                Console\TestCommand::class,
                Console\ClearStatsCommand::class,
                Console\ImportLogsCommand::class,
                Console\UpdateGeoipCommand::class,
            ]);
        }

        $this->registerMiddleware();
        $this->registerAbuseListeners();

        if ($this->app->make('config')->get('parry.admin.enabled', true)) {
            $this->loadRoutesFrom(__DIR__.'/Admin/routes.php');
        }
    }

    /**
     * Registers the "parry" log channel (daily, one JSON line per event),
     * unless the application already defines it.
     */
    private function registerLogChannel(): void
    {
        $config = $this->app->make('config');

        if ($config->get('parry.logging.channel', 'parry') !== 'parry' || $config->has('logging.channels.parry')) {
            return;
        }

        $path = $config->get('parry.logging.path');

        $config->set('logging.channels.parry', [
            'driver' => 'daily',
            'path' => \is_string($path) && $path !== '' ? $path : $this->app->storagePath('logs/parry.log'),
            'days' => (int) $config->get('parry.logging.days', 30),
            'level' => 'debug',
            'formatter' => JsonLineFormatter::class,
            'replace_placeholders' => false,
        ]);
    }

    /**
     * Listens to failed logins (brute force, credential stuffing).
     */
    private function registerAbuseListeners(): void
    {
        if (! class_exists(Failed::class) || ! $this->app->make('config')->get('parry.abuse.brute_force.enabled', true)) {
            return;
        }

        $this->app->make('events')->listen(Failed::class, function (Failed $event): void {
            try {
                if ($this->app->runningInConsole() && ! $this->app->runningUnitTests()) {
                    return;
                }

                $this->app->make(AbuseMonitor::class)->failedLogin($this->app->make('request'), $event->credentials);
            } catch (\Throwable $e) {
                $this->app->make(IncidentReporter::class)->failure($e);
            }
        });
    }

    /**
     * Adds the middleware at the top of the global stack when "auto_register" is enabled.
     */
    private function registerMiddleware(): void
    {
        if (! $this->app->make('config')->get('parry.auto_register', false)) {
            return;
        }

        $this->callAfterResolving(HttpKernel::class, static function (HttpKernel $kernel): void {
            if ($kernel instanceof FoundationKernel && ! $kernel->hasMiddleware(ParryMiddleware::class)) {
                $kernel->prependMiddleware(ParryMiddleware::class);
            }
        });
    }
}
