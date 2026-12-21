<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Installation: publishes the configuration, explains how to register the
 * middleware and checks the cache store and the log channel.
 */
final class InstallCommand extends Command
{
    use RunsChecks;

    protected $signature = 'parry:install {--force : Overwrite config/parry.php if it already exists}';

    protected $description = 'Installs Parry: publishes the configuration and checks the environment.';

    public function handle(ParryCache $cache): int
    {
        $this->components->info('Installing Parry — WAF for Laravel');

        $this->callSilently('vendor:publish', ['--tag' => 'parry-config', '--force' => (bool) $this->option('force')]);
        $this->components->task('Configuration published to config/parry.php', static fn (): bool => true);

        if (config('parry.auto_register')) {
            $this->components->info('The middleware is registered automatically (parry.auto_register).');
        } else {
            $this->newLine();
            $this->line('  Add the middleware at the top of the global stack, in <comment>bootstrap/app.php</comment>:');
            $this->newLine();
            $this->line('  <fg=gray>->withMiddleware(function (Middleware $middleware): void {</>');
            $this->line('      <fg=green>$middleware->prepend(\Loogaroo\Parry\Http\Middleware\ParryMiddleware::class);</>');
            $this->line('  <fg=gray>})</>');
            $this->newLine();
            $this->line('  (or set <comment>PARRY_AUTO_REGISTER=true</comment>).');
        }

        $this->newLine();
        $ok = $this->runChecks($cache);

        $this->newLine();
        $this->line('  Next steps:');
        $this->line('  1. Start in <comment>detect</comment> mode (default) and watch <comment>storage/logs/parry.log</comment>.');
        $this->line('  2. Add the exclusions you need (rich text editors, webhooks), then set <comment>PARRY_MODE=block</comment>.');
        $this->line('  3. Define the <comment>viewParry</comment> Gate to access the admin (/'.config('parry.admin.path', 'parry').') outside the local environment.');
        $this->line('  4. Check the TrustProxies configuration if the application runs behind a proxy or Cloudflare.');

        return $ok ? self::SUCCESS : self::FAILURE;
    }
}
