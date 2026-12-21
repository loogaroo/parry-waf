<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\Mode;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Http\BlockResponseFactory;
use Loogaroo\Parry\Http\TrustedProxies;
use Loogaroo\Parry\Reporting\IncidentReporter;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Parry global middleware.
 *
 * - handle()    : decides (let through, block, rate limit);
 * - terminate() : logs the incident, if any, after the response has been
 *                 sent (no cost on response time, and the authenticated
 *                 user is known by then).
 *
 * Any internal WAF exception is caught: in fail open mode (default), the
 * request goes through. Application exceptions ($next) are never
 * intercepted.
 */
final class ParryMiddleware
{
    /** Request attribute carrying the verdict until terminate(). */
    public const VERDICT_ATTRIBUTE = '_parry_verdict';

    /** Request attribute flagging a request sampled for statistics. */
    public const SAMPLE_ATTRIBUTE = '_parry_sample';

    /** Request attribute: client subject to 404 counting (inspected, not allowlisted). */
    public const WATCH_ATTRIBUTE = '_parry_watch';

    public function __construct(
        private readonly Firewall $firewall,
        private readonly BlockResponseFactory $responses,
        private readonly IncidentReporter $reporter,
        private readonly TrustedProxies $proxies,
    ) {}

    /**
     * Inspects the request, then lets it through or blocks it.
     *
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        if ($this->firewall->settings()->mode !== Mode::Off) {
            try {
                $this->proxies->apply($request);
            } catch (Throwable $e) {
                // Separate from the inspection, which must still take place.
                $this->reporter->failure($e, $request);
            }
        }

        try {
            $verdict = $this->firewall->process($request);
        } catch (Throwable $e) {
            $this->reporter->failure($e, $request);

            if ($this->firewall->settings()->failOpen) {
                return $next($request);
            }

            return $this->responses->forbidden($request);
        }

        if ($verdict !== null && $verdict->isIncident()) {
            $request->attributes->set(self::VERDICT_ATTRIBUTE, $verdict);
        }

        if ($verdict !== null && $this->reporter->shouldSample()) {
            $request->attributes->set(self::SAMPLE_ATTRIBUTE, true);
        }

        if ($verdict !== null && $verdict->reason !== 'allowlist') {
            $request->attributes->set(self::WATCH_ATTRIBUTE, true);
        }

        if ($verdict !== null && $verdict->interrupts()) {
            return $this->responses->for($request, $verdict);
        }

        return $next($request);
    }

    /**
     * Reports the incident after the response has been sent.
     */
    public function terminate(Request $request, Response $response): void
    {
        $verdict = $request->attributes->get(self::VERDICT_ATTRIBUTE);

        if ($request->attributes->get(self::SAMPLE_ATTRIBUTE) === true) {
            $request->attributes->remove(self::SAMPLE_ATTRIBUTE);
            $this->reporter->sample();
        }

        if ($verdict instanceof Verdict) {
            $request->attributes->remove(self::VERDICT_ATTRIBUTE);
            $this->reporter->report($request, $verdict);
        }

        // 404 scanning: only counted on 404 responses.
        if ($response->getStatusCode() === 404 && $request->attributes->get(self::WATCH_ATTRIBUTE) === true) {
            $request->attributes->remove(self::WATCH_ATTRIBUTE);
            $this->reporter->notFound($request);
        }
    }
}
