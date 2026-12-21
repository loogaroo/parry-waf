<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Controllers;

use Composer\InstalledVersions;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\ParryCache;

/**
 * Base class of the admin controllers: data shared by the layout.
 */
abstract class AdminController
{
    public function __construct(
        protected readonly Settings $settings,
        protected readonly ViewFactory $views,
        protected readonly ParryCache $cache,
    ) {}

    /**
     * @param  view-string  $view  Full view name ("parry::admin.dashboard").
     * @param  array<string, mixed>  $data
     */
    protected function page(string $view, string $page, string $title, array $data = []): View
    {
        return $this->views->make($view, $data + [
            'page' => $page,
            'title' => $title,
            'settings' => $this->settings,
            'version' => self::version(),
            'laravel' => app()->version(),
            'cacheStore' => $this->cache->storeName(),
            'logChannel' => $this->settings->logChannel,
            'polling' => (int) config('parry.admin.polling', 30),
        ]);
    }

    /**
     * Response of an action: JSON (fetch call) or redirect with a message.
     */
    protected function done(Request $request, string $route, string $message, bool $ok = true, int $status = 200): JsonResponse|RedirectResponse
    {
        if ($request->expectsJson()) {
            return new JsonResponse(['ok' => $ok, 'message' => $message], $ok ? $status : 422);
        }

        return redirect()->route($route)->with('parry_status', $message)->with('parry_status_ok', $ok);
    }

    /**
     * Installed version of the package.
     */
    public static function version(): string
    {
        if (class_exists(InstalledVersions::class) && InstalledVersions::isInstalled('loogaroo/parry-waf')) {
            $version = InstalledVersions::getPrettyVersion('loogaroo/parry-waf');
            // Root package without a version (development of the package itself).
            if (\is_string($version) && ! str_contains($version, 'no-version-set')) {
                return $version;
            }
        }

        return 'dev';
    }
}
