<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Ip;

use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\Request;
use Loogaroo\Parry\Engine\Mode;
use Loogaroo\Parry\Events\BruteForceDetected;
use Loogaroo\Parry\Logging\WafLogger;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Stats\Statistics;
use Throwable;

/**
 * Behavioral abuse, invisible to signatures: login brute force and
 * 404 scanning.
 *
 * Counters are only written when the abuse happens (failed login, 404
 * response), never for a clean request. In "detect" mode, abuse is logged
 * without banning.
 */
final class AbuseMonitor
{
    public function __construct(
        private readonly Settings $settings,
        private readonly BanManager $bans,
        private readonly WafLogger $logger,
        private readonly Statistics $statistics,
        private readonly Dispatcher $events,
    ) {}

    /**
     * Failed login (Auth\Events\Failed event).
     *
     * @param  array<mixed>  $credentials
     */
    public function failedLogin(Request $request, array $credentials): void
    {
        if (! $this->settings->bruteForce || $this->settings->mode === Mode::Off) {
            return;
        }

        $subject = $this->bans->subjectFor((string) $request->ip());
        if ($subject === null || $this->isAllowed((string) $request->ip())) {
            return;
        }

        $decay = $this->settings->bruteForceDecayMinutes * 60;

        // Per IP: ban above the threshold.
        $attempts = $this->bans->hit('bf-ip', $subject, $decay);
        if ($attempts >= $this->settings->bruteForceIpAttempts) {
            $this->bans->clearCounter('bf-ip', $subject);
            $this->dispatch(new BruteForceDetected('ip', $subject, $attempts));
            $this->punish($request, $subject, 'brute_force', \sprintf('%d failed logins in %d min', $attempts, $this->settings->bruteForceDecayMinutes), ['attempts' => $attempts]);
        }

        // Per identifier, all IPs combined: alert (credential stuffing).
        $identifier = self::identifier($credentials);
        if ($identifier === null) {
            return;
        }

        $hash = hash('sha256', $identifier);
        $accountAttempts = $this->bans->hit('bf-account', $hash, $decay);
        if ($accountAttempts === $this->settings->bruteForceAccountAttempts) {
            $masked = self::mask($identifier);
            $this->dispatch(new BruteForceDetected('account', $subject, $accountAttempts, $masked, $hash));
            $this->remember($this->logger->abuse('detected', $request, 'credential_stuffing', [
                'account' => $masked,
                'attempts' => $accountAttempts,
                'window_minutes' => $this->settings->bruteForceDecayMinutes,
            ]));
        }
    }

    /**
     * 404 response sent to the client (called after the response).
     */
    public function notFound(Request $request): void
    {
        if (! $this->settings->notFoundScan || $this->settings->mode === Mode::Off) {
            return;
        }

        $subject = $this->bans->subjectFor((string) $request->ip());
        if ($subject === null) {
            return;
        }

        $count = $this->bans->hit('nf', $subject, $this->settings->notFoundDecaySeconds);
        if ($count <= $this->settings->notFoundMax) {
            return;
        }

        $this->bans->clearCounter('nf', $subject);
        $this->punish($request, $subject, 'not_found_scan', \sprintf('%d 404 responses in %d s', $count, $this->settings->notFoundDecaySeconds), ['responses' => $count]);
    }

    /**
     * Bans (block mode) or logs (detect mode).
     *
     * @param  array<string, mixed>  $details
     */
    private function punish(Request $request, string $subject, string $reason, string $label, array $details): void
    {
        if ($this->settings->mode !== Mode::Block || ! $this->settings->autoBan) {
            $this->remember($this->logger->abuse('detected', $request, $reason, $details + ['label' => $label]));

            return;
        }

        $state = $this->bans->autoBan($subject, $label);
        $this->remember($this->logger->abuse('banned', $request, $reason, $details, $state));

        try {
            $this->statistics->recordBan();
        } catch (Throwable) {
            // Statistics must never break the request.
        }
    }

    /**
     * IP allowlisted (configuration) or temporarily allowed.
     */
    private function isAllowed(string $ip): bool
    {
        if ((new IpMatcher($this->settings->allowlist))->matches(IpMatcher::normalize($ip))) {
            return true;
        }

        $state = $this->bans->state($ip);

        return $state !== null && ! $state->isBan();
    }

    /**
     * @param  array<string, mixed>  $event
     */
    private function remember(array $event): void
    {
        if (! $this->settings->statsEnabled) {
            return;
        }

        try {
            $this->statistics->repository()->pushRecent($event);
        } catch (Throwable) {
            // Same: statistics never break the request.
        }
    }

    private function dispatch(object $event): void
    {
        try {
            $this->events->dispatch($event);
        } catch (Throwable) {
            // A failing listener must not prevent detection.
        }
    }

    /**
     * Login identifier (e-mail, username…): first text value of the
     * credentials, password excluded.
     *
     * @param  array<mixed>  $credentials
     */
    private static function identifier(array $credentials): ?string
    {
        foreach ($credentials as $key => $value) {
            if (\is_string($value) && $value !== '' && ! str_contains(strtolower((string) $key), 'password')) {
                return mb_strtolower(trim($value));
            }
        }

        return null;
    }

    /**
     * Masked form of an identifier: "zo***@example.com", "ad***".
     */
    private static function mask(string $identifier): string
    {
        $at = strrpos($identifier, '@');
        $local = $at === false ? $identifier : substr($identifier, 0, $at);
        $domain = $at === false ? '' : substr($identifier, $at);

        return mb_substr($local, 0, 2).'***'.$domain;
    }
}
