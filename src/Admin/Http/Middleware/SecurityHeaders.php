<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Http\Middleware;

use Closure;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Strict security headers on every admin page: CSP with a nonce (no
 * external resource, no inline script), X-Frame-Options, Referrer-Policy,
 * X-Content-Type-Options, pages never cached.
 */
final class SecurityHeaders
{
    public function __construct(
        private readonly ViewFactory $views,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $nonce = rtrim(strtr(base64_encode(random_bytes(18)), '+/', '-_'), '=');
        $this->views->share('parryNonce', $nonce);

        $response = $next($request);

        $headers = $response->headers;
        $headers->set('Content-Security-Policy', implode('; ', [
            "default-src 'none'",
            "script-src 'self' 'nonce-{$nonce}'",
            "style-src 'self'",
            "img-src 'self' data:",
            "connect-src 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "base-uri 'none'",
        ]));
        $headers->set('X-Frame-Options', 'DENY');
        $headers->set('X-Content-Type-Options', 'nosniff');
        $headers->set('Referrer-Policy', 'same-origin');
        $headers->set('Cross-Origin-Opener-Policy', 'same-origin');
        $headers->set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
        $headers->set('X-Robots-Tag', 'noindex, nofollow');

        if (! $headers->has('Cache-Control') || ! str_contains((string) $headers->get('Cache-Control'), 'immutable')) {
            $headers->set('Cache-Control', 'no-store, private');
        }

        return $response;
    }
}
