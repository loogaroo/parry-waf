<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Reporting;

use Illuminate\Contracts\Auth\Factory;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Events\AttackDetected;
use Loogaroo\Parry\Events\RequestBlocked;
use Loogaroo\Parry\Ip\AbuseMonitor;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Logging\WafLogger;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Statistics;
use Throwable;

/**
 * Triggers the effects of an incident: logging, statistics (and Laravel
 * events). Nothing is done for a clean request, apart from the sampled
 * request counter.
 */
final class IncidentReporter
{
    public function __construct(
        private readonly WafLogger $logger,
        private readonly Settings $settings,
        private readonly Container $container,
    ) {}

    /**
     * Draws the request for the sampled request counter.
     */
    public function shouldSample(): bool
    {
        $rate = $this->settings->sampleRate;

        return $this->settings->statsEnabled && $rate > 0.0 && ($rate >= 1.0 || mt_rand() / mt_getrandmax() < $rate);
    }

    /**
     * Counts a sampled request. Never throws.
     */
    public function sample(): void
    {
        try {
            $this->statistics()->recordSample();
        } catch (Throwable) {
            // Statistics must never break the request.
        }
    }

    /**
     * Reports an incident. Never throws.
     */
    public function report(Request $request, Verdict $verdict): void
    {
        if (! $verdict->isIncident()) {
            return;
        }

        $verdict = $this->countOffense($request, $verdict);
        $events = [];

        try {
            $events = $this->logger->incident($request, $verdict, $this->userId());
        } catch (Throwable) {
            // Reporting an incident must never break the request.
        }

        $this->dispatchEvents($request, $verdict);

        if (! $this->settings->statsEnabled) {
            return;
        }

        try {
            $this->statistics()->recordVerdict($request, $verdict, $events);
        } catch (Throwable $e) {
            $this->failure($e, $request);
        }
    }

    /**
     * Counts a 404 response (scanning). Never throws.
     */
    public function notFound(Request $request): void
    {
        try {
            $this->container->make(AbuseMonitor::class)->notFound($request);
        } catch (Throwable $e) {
            $this->failure($e, $request);
        }
    }

    /**
     * Reports an internal WAF error. Never throws.
     */
    public function failure(Throwable $error, ?Request $request = null): void
    {
        try {
            $this->logger->error($error, $request);
        } catch (Throwable) {
            // Same: a logging failure never breaks the request.
        }
    }

    /**
     * Counts the request for automatic banning when the rules blocked it
     * ("block" mode only); any resulting ban applies from the next request on.
     *
     * A detection below the blocking threshold never counts: it is too weak
     * to reject one request, so it must not lock the visitor out either (long
     * fields such as a drawn signature repeat PROTO-009 on every update).
     */
    private function countOffense(Request $request, Verdict $verdict): Verdict
    {
        if (! $this->settings->autoBan || $verdict->action !== Action::Block || $verdict->reason !== 'rules') {
            return $verdict;
        }

        $ip = IpMatcher::normalize((string) $request->ip());
        if ($ip === null) {
            return $verdict;
        }

        try {
            $ban = $this->container->make(BanManager::class)->recordOffense($ip);
        } catch (Throwable $e) {
            $this->failure($e, $request);

            return $verdict;
        }

        return $ban === null ? $verdict : $verdict->withBan($ban);
    }

    /**
     * Dispatches the Laravel events of the incident (automatic bans dispatch
     * IpBanned from the BanManager).
     */
    private function dispatchEvents(Request $request, Verdict $verdict): void
    {
        if ($verdict->incidentId === null) {
            return;
        }

        $ip = (string) $request->ip();
        $method = strtoupper($request->getMethod());
        $path = mb_substr($request->getPathInfo(), 0, 1000);
        $events = [];

        if ($verdict->hasDetections()) {
            $events[] = new AttackDetected($verdict->incidentId, $ip, $method, $path, $verdict->score, $verdict->ruleIds(), $verdict->categories(), $verdict->action === Action::Block, $verdict);
        }

        $refused = \in_array($verdict->reason, ['banned', 'blocklist'], true);
        if ($verdict->action === Action::Block && (! $refused || $this->settings->logBannedRequests)) {
            $events[] = new RequestBlocked($verdict->incidentId, $ip, $method, $path, (string) $verdict->reason, $verdict);
        }

        if ($events === []) {
            return;
        }

        try {
            $dispatcher = $this->container->make(Dispatcher::class);
            foreach ($events as $event) {
                $dispatcher->dispatch($event);
            }
        } catch (Throwable $e) {
            $this->failure($e, $request);
        }
    }

    /**
     * Resolved on demand: nothing is instantiated for a clean request.
     */
    private function statistics(): Statistics
    {
        return $this->container->make(Statistics::class);
    }

    /**
     * Id of the authenticated user, without ever forcing authentication to
     * be resolved (the global middleware runs before the session).
     */
    private function userId(): ?string
    {
        try {
            if (! $this->container->resolved('auth')) {
                return null;
            }

            /** @var Factory $auth */
            $auth = $this->container->make('auth');
            $guard = $auth->guard();

            if (! $guard->hasUser()) {
                return null;
            }

            $id = $guard->id();

            return \is_scalar($id) ? (string) $id : null;
        } catch (Throwable) {
            return null;
        }
    }
}
