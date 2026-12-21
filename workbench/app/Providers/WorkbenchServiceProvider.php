<?php

declare(strict_types=1);

namespace Workbench\App\Providers;

use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Workbench\App\Console\DemoSeedCommand;

/**
 * Package development environment (testbench serve): admin reachable
 * without authentication, WAF active on demo routes.
 * Never loaded by a host application.
 */
final class WorkbenchServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        config()->set('parry.admin.middleware', ['web']);
        config()->set('parry.auto_register', true);
        config()->set('parry.mode', 'block');
        config()->set('app.timezone', 'Europe/Paris');

        if (self::bench()) {
            // GoTestWAF bench: we measure the rules alone. Otherwise the auto-ban
            // would block the tool after a few attacks and skew the false
            // positive rate.
            config()->set('parry.ip.auto_ban.enabled', false);
            config()->set('parry.flood.enabled', false);
            config()->set('parry.abuse.brute_force.enabled', false);
            config()->set('parry.abuse.not_found.enabled', false);
            config()->set('parry.stats.enabled', false);
            config()->set('logging.channels.parry.path', storage_path('logs/gotestwaf.log'));
            config()->set('parry.paranoia_level', (int) env('PARRY_PARANOIA_LEVEL', 1));
        }
    }

    /**
     * Benchmark mode (PARRY_BENCH=1).
     */
    public static function bench(): bool
    {
        return (bool) env('PARRY_BENCH', false);
    }

    public function boot(): void
    {
        Route::middleware('web')->group(static function (): void {
            Route::get('/', static fn () => 'Parry workbench — admin: /parry');
            Route::match(['GET', 'POST'], '/recherche', static fn () => 'Results')->name('recherche');
            Route::post('/login', static fn () => 'Connexion')->name('login');
        });

        if (self::bench()) {
            // Any request that is not blocked must answer 200 (any method and path).
            Route::any('/bench/{any?}', static fn () => 'ok')->where('any', '.*');
        }

        if ($this->app->runningInConsole()) {
            $this->commands([DemoSeedCommand::class]);
        }
    }
}
