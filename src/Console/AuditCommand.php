<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Barryvdh\Debugbar\ServiceProvider;
use Illuminate\Console\Command;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Foundation\Http\Kernel as FoundationKernel;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Routing\Router;
use Loogaroo\Parry\Http\Middleware\ParryMiddleware;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\ParryCache;
use ReflectionProperty;
use Throwable;

/**
 * Configuration audit: what the WAF cannot compensate for (debug mode in
 * production, exposed diagnostic tools, insecure cookies…).
 */
final class AuditCommand extends Command
{
    protected $signature = 'parry:audit {--production : Audit as if the environment were production}';

    protected $description = 'Audits the security configuration of the application and of Parry.';

    /** @var list<array{0: string, 1: string, 2: string}> Niveau (error, warn, ok), sujet, message. */
    private array $findings = [];

    public function handle(Settings $settings, ParryCache $cache, Router $router): int
    {
        $production = $this->option('production') || $this->laravel->environment('production');

        $this->components->info('Security audit'.($production ? ' (production)' : ' ('.$this->laravel->environment().' environment — use --production for a full audit)'));

        $this->application($production);
        $this->session($production);
        $this->tools($production, $router);
        $this->proxies();
        $this->files();
        $this->parry($settings, $cache, $production);

        foreach ($this->findings as [$level, $subject, $message]) {
            $this->components->twoColumnDetail($subject, match ($level) {
                'error' => '<fg=red;options=bold>✗ '.$message.'</>',
                'warn' => '<fg=yellow>! '.$message.'</>',
                default => '<fg=green>✓ '.$message.'</>',
            });
        }

        $errors = \count(array_filter($this->findings, static fn (array $f): bool => $f[0] === 'error'));
        $warnings = \count(array_filter($this->findings, static fn (array $f): bool => $f[0] === 'warn'));

        $this->newLine();
        if ($errors > 0) {
            $this->components->error("{$errors} blocking issue(s), {$warnings} warning(s).");

            return self::FAILURE;
        }

        $warnings > 0
            ? $this->components->warn("No blocking issue, {$warnings} warning(s).")
            : $this->components->info('No issue found.');

        return self::SUCCESS;
    }

    private function application(bool $production): void
    {
        $debug = (bool) config('app.debug');
        $this->add($debug && $production ? 'error' : ($debug ? 'warn' : 'ok'), 'APP_DEBUG', $debug
            ? 'enabled: stack traces, variables and SQL queries exposed on errors'.($production ? '' : ' (disable it in production)')
            : 'disabled');

        $key = config('app.key');
        $this->add(\is_string($key) && $key !== '' ? 'ok' : 'error', 'APP_KEY', \is_string($key) && $key !== '' ? 'set' : 'missing: sessions and encrypted data are not protected');

        $url = (string) config('app.url');
        if ($production) {
            $this->add(str_starts_with($url, 'https://') ? 'ok' : 'warn', 'APP_URL', str_starts_with($url, 'https://') ? $url : ($url === '' ? 'not set' : $url.' is not HTTPS'));
        }
    }

    private function session(bool $production): void
    {
        $secure = config('session.secure');
        if ($production) {
            $this->add($secure === true ? 'ok' : 'warn', 'Session cookie', $secure === true ? 'Secure (HTTPS only)' : 'without the Secure attribute (SESSION_SECURE_COOKIE=true)');
        }

        $this->add(config('session.http_only', true) === false ? 'error' : 'ok', 'Session cookie (HttpOnly)', config('session.http_only', true) === false ? 'readable from JavaScript: session theft through XSS' : 'HttpOnly');

        $sameSite = config('session.same_site');
        $this->add(\in_array($sameSite, ['lax', 'strict'], true) ? 'ok' : 'warn', 'Session cookie (SameSite)', \is_string($sameSite) ? $sameSite : 'not set (lax recommended)');
    }

    private function tools(bool $production, Router $router): void
    {
        $gate = $this->laravel->make(Gate::class);

        if (class_exists(ServiceProvider::class) && (bool) config('debugbar.enabled', config('app.debug'))) {
            $this->add($production ? 'error' : 'warn', 'Laravel Debugbar', 'enabled: queries, sessions and variables exposed');
        }

        foreach (['telescope' => 'viewTelescope', 'horizon' => 'viewHorizon', 'pulse' => 'viewPulse'] as $tool => $ability) {
            if (! $this->hasRouteStartingWith($router, $tool)) {
                continue;
            }

            $protected = $gate->has($ability);
            $this->add($protected ? 'ok' : ($production ? 'error' : 'warn'), ucfirst($tool), $protected ? 'protected by the '.$ability.' Gate' : 'public route without a '.$ability.' Gate');
        }

        if ($this->hasRouteStartingWith($router, '_ignition') && $production) {
            $this->add('error', 'Ignition', '_ignition routes exposed (remote code execution possible, CVE-2021-3129)');
        }
    }

    private function proxies(): void
    {
        try {
            $property = new ReflectionProperty(TrustProxies::class, 'alwaysTrustProxies');
            $trusted = $property->getValue();
        } catch (Throwable) {
            $trusted = null;
        }

        if ($trusted === '*' || $trusted === '**') {
            $this->add('warn', 'TrustProxies', 'every proxy is trusted ("*"): X-Forwarded-* headers are accepted from anyone if the server can be reached directly');
        } else {
            $this->add('ok', 'TrustProxies', $trusted === null ? 'no trusted proxy declared (check behind a load balancer or Cloudflare)' : 'trusted proxies declared');
        }
    }

    private function files(): void
    {
        foreach (['.env', '.git', 'composer.json', 'composer.lock', '.env.backup'] as $file) {
            if (file_exists($this->laravel->publicPath($file))) {
                $this->add('error', 'public/'.$file, 'present in the public directory: reachable from the web');
            }
        }
    }

    private function parry(Settings $settings, ParryCache $cache, bool $production): void
    {
        $kernel = $this->kernel();
        $registered = $settings->autoRegister || ($kernel instanceof FoundationKernel && $kernel->hasMiddleware(ParryMiddleware::class));
        $this->add($registered ? 'ok' : 'error', 'Parry: middleware', $registered ? 'registered' : 'not found in the global stack: no request is inspected');

        $mode = $settings->mode->value;
        $this->add($mode === 'block' ? 'ok' : 'warn', 'Parry: mode', $mode === 'block' ? 'block' : $mode.' (nothing is blocked; switch to block after the observation period)');

        $driver = $cache->driver();
        $this->add(match ($driver) {
            'array' => 'error',
            'database' => 'warn',
            default => 'ok',
        }, 'Parry: cache', match ($driver) {
            'array' => '"array" store: bans and statistics lost on every request',
            'database' => '"database" store: one SQL query per visit; Redis recommended',
            default => $cache->storeName().' ('.$driver.')',
        });

        $this->add($settings->allowedHosts === [] ? 'warn' : 'ok', 'Parry: allowed hosts', $settings->allowedHosts === []
            ? 'not configured: Host header injection not detected (PARRY_ALLOWED_HOSTS)'
            : implode(', ', $settings->allowedHosts));

        if ($settings->adminEnabled && $production) {
            $gate = $this->laravel->make(Gate::class)->has('viewParry');
            $this->add($gate ? 'ok' : 'warn', 'Parry: admin', $gate ? 'protected by the viewParry Gate' : 'viewParry Gate not defined: admin unreachable');
        }
    }

    private function add(string $level, string $subject, string $message): void
    {
        $this->findings[] = [$level, $subject, $message];
    }

    private function hasRouteStartingWith(Router $router, string $prefix): bool
    {
        foreach ($router->getRoutes()->getRoutes() as $route) {
            $uri = ltrim($route->uri(), '/');
            if ($uri === $prefix || str_starts_with($uri, $prefix.'/')) {
                return true;
            }
        }

        return false;
    }

    private function kernel(): HttpKernel
    {
        return $this->laravel->make(HttpKernel::class);
    }
}
