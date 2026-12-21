<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Http;

use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Illuminate\Foundation\Http\Kernel as FoundationKernel;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/**
 * Applies the application's trusted proxies before the inspection.
 *
 * Parry runs first in the global stack, hence before TrustProxies: without
 * this, $request->ip() is the reverse proxy's address during the inspection,
 * and stays so for every request Parry blocks.
 */
final class TrustedProxies
{
    public function __construct(
        private readonly Container $container,
    ) {}

    /**
     * Runs the TrustProxies middleware of the global stack (or the
     * application's subclass) on its own. It runs again at its usual place,
     * with the same result.
     */
    public function apply(Request $request): void
    {
        /** @var HttpKernel $kernel */
        $kernel = $this->container->make(HttpKernel::class);
        if (! $kernel instanceof FoundationKernel) {
            return;
        }

        foreach ($kernel->getGlobalMiddleware() as $middleware) {
            if (is_a($middleware, TrustProxies::class, true)) {
                $this->container->make($middleware)->handle($request, static fn (): Response => new Response);

                return;
            }
        }
    }
}
