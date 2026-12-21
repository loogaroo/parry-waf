<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Foundation\Http\Kernel as FoundationKernel;
use Loogaroo\Parry\Engine\RuleSet;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Contracts\StatsRepository;
use Loogaroo\Parry\Stats\RedisStatsRepository;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Parry status: mode, rules, middleware, cache, log, admin, configuration anomalies.
 */
final class StatusCommand extends Command
{
    use RunsChecks;

    protected $signature = 'parry:status';

    protected $description = 'Shows the status and effective configuration of Parry.';

    public function handle(Settings $settings, RuleSet $rules, ParryCache $cache, BanManager $bans, StatsRepository $stats): int
    {
        $catalog = $rules->catalog();
        $enabled = \count(array_filter($catalog, static fn (array $e): bool => $e['enabled']));

        $this->components->twoColumnDetail('<fg=default;options=bold>Engine</>');
        $this->components->twoColumnDetail('Mode', match ($settings->mode->value) {
            'block' => '<fg=red;options=bold>block</>',
            'detect' => '<fg=yellow>detect</> (logging only)',
            default => '<fg=gray>off</>',
        });
        $this->components->twoColumnDetail('Threshold / paranoia', $settings->blockThreshold.' / '.$settings->paranoiaLevel);
        $this->components->twoColumnDetail('Active rules', $enabled.' / '.\count($catalog));
        $this->components->twoColumnDetail('Fail open', $settings->failOpen ? 'yes' : 'no (fail closed)');
        $this->components->twoColumnDetail('Middleware', $this->middlewareStatus($settings));
        $this->components->twoColumnDetail('Unicode normalization', class_exists(\Normalizer::class) ? 'yes (ext-intl)' : '<fg=yellow>no (ext-intl missing)</>');

        $this->newLine();
        $this->components->twoColumnDetail('<fg=default;options=bold>IP</>');
        $this->components->twoColumnDetail('Allowlist / blocklist', \count($settings->allowlist).' / '.\count($settings->blocklist));
        $this->components->twoColumnDetail('Active bans', (string) \count($bans->active(IpState::BAN)));
        $this->components->twoColumnDetail('Auto-ban', $settings->autoBan ? $settings->autoBanThreshold.' blocked requests / '.$settings->autoBanWindowMinutes.' min' : 'disabled');

        $invalid = [...(new IpMatcher($settings->allowlist))->invalidEntries(), ...(new IpMatcher($settings->blocklist))->invalidEntries()];
        if ($invalid !== []) {
            $this->components->warn('Invalid IP entries ignored: '.implode(', ', $invalid));
        }

        $trusted = config('trustedproxy.proxies');
        $this->components->twoColumnDetail('Request IP', 'via $request->ip() (TrustProxies'.(\is_string($trusted) || \is_array($trusted) ? ' configured' : ': check the configuration behind a proxy').')');

        $this->newLine();
        $this->components->twoColumnDetail('<fg=default;options=bold>Storage and logging</>');
        $ok = $this->runChecks($cache);
        $this->components->twoColumnDetail('Statistics', $settings->statsEnabled ? ($stats instanceof RedisStatsRepository ? 'Redis' : 'generic').' · sample '.($settings->sampleRate * 100).'%' : 'disabled');

        $this->newLine();
        $this->components->twoColumnDetail('<fg=default;options=bold>Admin</>');
        if ($settings->adminEnabled) {
            $gate = $this->laravel->make(Gate::class);
            $this->components->twoColumnDetail('URL', ($settings->adminDomain !== null ? $settings->adminDomain : '').'/'.$settings->adminPath);
            $this->components->twoColumnDetail('viewParry Gate', $gate->has('viewParry') ? 'defined' : ($this->laravel->environment('local') ? '<fg=yellow>not defined (open access in local)</>' : '<fg=red>not defined: access denied</>'));
        } else {
            $this->components->twoColumnDetail('Admin', 'disabled');
        }

        return $ok ? self::SUCCESS : self::FAILURE;
    }

    private function kernel(): HttpKernel
    {
        return $this->laravel->make(HttpKernel::class);
    }

    private function middlewareStatus(Settings $settings): string
    {
        $kernel = $this->kernel();

        if ($kernel instanceof FoundationKernel && $kernel->hasMiddleware(ParryMiddleware::class)) {
            return '<fg=green>registered (global)</>'.($settings->autoRegister ? ' · auto_register' : '');
        }

        return $settings->autoRegister ? 'auto_register' : '<fg=yellow>not found in the global stack</> (bootstrap/app.php or PARRY_AUTO_REGISTER)';
    }
}
