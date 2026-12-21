<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Middleware;

use Closure;
use Illuminate\Contracts\Auth\Access\Gate;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\HttpException;

/**
 * Admin access: "viewParry" Gate, defined by the application (like Horizon
 * and Telescope). In the local environment, access is always granted;
 * elsewhere, without a Gate, it is denied.
 */
final class Authorize
{
    public function __construct(
        private readonly Application $app,
        private readonly Gate $gate,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $this->allowed($request)) {
            throw new HttpException(403);
        }

        return $next($request);
    }

    private function allowed(Request $request): bool
    {
        if ($this->app->environment('local')) {
            return true;
        }

        return $this->gate->has('viewParry') && $this->gate->forUser($request->user())->allows('viewParry');
    }
}
