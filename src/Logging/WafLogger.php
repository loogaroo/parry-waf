<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Logging;

use Illuminate\Http\Request;
use Illuminate\Log\LogManager;
use Illuminate\Routing\Route;
use Illuminate\Support\Carbon;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Detection;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Ip\IpState;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Ulid;
use Throwable;

/**
 * Logs incidents to the dedicated "parry" channel: one JSON line per
 * event, sensitive values redacted, excerpts truncated.
 *
 * Actions: detected, blocked, banned, unbanned, rate_limited, error.
 * Logging never throws.
 */
final class WafLogger
{
    private const DEFAULT_LEVELS = [
        'detected' => 'warning',
        'blocked' => 'error',
        'banned' => 'error',
        'unbanned' => 'notice',
        'rate_limited' => 'notice',
        'error' => 'critical',
    ];

    private readonly Redactor $redactor;

    public function __construct(
        private readonly LogManager $logs,
        private readonly Settings $settings,
    ) {
        $this->redactor = new Redactor($settings->redact);
    }

    /**
     * Logs the events matching a verdict (none for a clean
     * request).
     *
     * @return list<array<string, mixed>> The events written.
     */
    public function incident(Request $request, Verdict $verdict, ?string $userId = null): array
    {
        $events = [];

        foreach ($verdict->errors as $error) {
            $events[] = $this->base('error', $request, $verdict, $userId) + ['message' => $this->redactor->clean($error, 500)];
        }

        $action = match (true) {
            $verdict->reason === 'flood' => 'rate_limited',
            \in_array($verdict->reason, ['banned', 'blocklist'], true) => $this->settings->logBannedRequests ? 'blocked' : null,
            $verdict->hasDetections() => $verdict->action === Action::Block ? 'blocked' : 'detected',
            default => null,
        };

        if ($action !== null) {
            $events[] = $this->base($action, $request, $verdict, $userId) + $this->details($verdict);
        }

        if ($verdict->triggeredBan() && $verdict->ban !== null) {
            $events[] = $this->base('banned', $request, $verdict, $userId) + ['ban' => $this->banDetails($verdict->ban)];
        }

        foreach ($events as $event) {
            $this->write($event);
        }

        return $events;
    }

    /**
     * Logs an internal WAF error.
     */
    public function error(Throwable|string $error, ?Request $request = null): void
    {
        $message = $error instanceof Throwable
            ? \sprintf('%s: %s (%s:%d)', $error::class, $error->getMessage(), basename($error->getFile()), $error->getLine())
            : $error;

        $event = [
            'timestamp' => $this->now(),
            'incident_id' => Ulid::generate(),
            'action' => 'error',
            'mode' => $this->settings->mode->value,
            'message' => $this->redactor->clean($message, 1000),
        ];

        if ($request !== null) {
            $event += $this->requestFields($request);
        }

        $this->write($event);
    }

    /**
     * Logs a behavioral abuse (brute force, 404 scanning).
     *
     * @param  string  $action  "detected" (detect mode, alert) or "banned".
     * @param  array<string, mixed>  $details
     * @return array<string, mixed> The event written.
     */
    public function abuse(string $action, Request $request, string $reason, array $details = [], ?IpState $ban = null): array
    {
        $event = [
            'timestamp' => $this->now(),
            'incident_id' => Ulid::generate(),
            'action' => $action,
            'mode' => $this->settings->mode->value,
            'reason' => $reason,
        ] + $this->requestFields($request) + $details;

        if ($ban !== null) {
            $event['ban'] = $this->banDetails($ban);
        }

        $this->write($event);

        return $event;
    }

    /**
     * Logs a manual ban or unban (console, admin).
     */
    public function banChange(string $action, IpState|string $subject, string $by): void
    {
        $event = [
            'timestamp' => $this->now(),
            'incident_id' => Ulid::generate(),
            'action' => $action,
            'mode' => $this->settings->mode->value,
            'ip' => $subject instanceof IpState ? $subject->ip : $subject,
            'by' => $by,
        ];

        if ($subject instanceof IpState) {
            $event['ban'] = $this->banDetails($subject);
        }

        $this->write($event);
    }

    /**
     * Common fields of a request-related event.
     *
     * @return array<string, mixed>
     */
    private function base(string $action, Request $request, Verdict $verdict, ?string $userId): array
    {
        return [
            'timestamp' => $this->now(),
            'incident_id' => $verdict->incidentId ?? Ulid::generate(),
            'action' => $action,
            'mode' => $this->settings->mode->value,
            'reason' => $verdict->reason,
        ] + $this->requestFields($request) + [
            'user_id' => $userId,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function requestFields(Request $request): array
    {
        $route = $request->route();

        return [
            'ip' => (string) $request->ip(),
            'method' => $this->redactor->clean(strtoupper($request->getMethod()), 16),
            'path' => $this->redactor->clean($request->getPathInfo(), 1000),
            'route' => $route instanceof Route ? $route->getName() : null,
            'user_agent' => $this->redactor->clean((string) $request->userAgent(), 500),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function details(Verdict $verdict): array
    {
        $details = [];

        if ($verdict->hasDetections()) {
            $details = [
                'score' => $verdict->score,
                'threshold' => $this->settings->blockThreshold,
                'rules' => $verdict->ruleIds(),
                'categories' => $verdict->categories(),
                'matches' => array_map(fn (Detection $d): array => [
                    'rule' => $d->ruleId,
                    'category' => $d->category->value,
                    'score' => $d->score,
                    'target' => $this->redactor->clean($d->target, 200),
                    'excerpt' => $this->redactor->excerpt($d->target, $d->excerpt, $this->settings->maxExcerptLength),
                ], $verdict->detections),
            ];
        }

        if ($verdict->ban !== null && $verdict->reason === 'banned') {
            $details['ban'] = $this->banDetails($verdict->ban);
        }

        if ($verdict->limit !== null) {
            $details['limit'] = $verdict->limit;
            $details['retry_after'] = $verdict->retryAfter;
        }

        return $details;
    }

    /**
     * @return array<string, mixed>
     */
    private function banDetails(IpState $ban): array
    {
        return [
            'until' => Carbon::createFromTimestamp($ban->until)->toIso8601String(),
            'minutes' => (int) round(($ban->until - $ban->at) / 60),
            'offenses' => $ban->offenses,
            'by' => $ban->by,
            'reason' => $this->redactor->clean($ban->reason, 200),
        ];
    }

    /**
     * @param  array<string, mixed>  $event
     */
    private function write(array $event): void
    {
        $action = \is_string($event['action'] ?? null) ? $event['action'] : 'error';
        $level = $this->settings->logLevels[$action] ?? self::DEFAULT_LEVELS[$action] ?? 'warning';
        $event['level'] = $level;

        try {
            $this->logs->channel($this->settings->logChannel)->log($level, 'parry.'.$action, $event);
        } catch (Throwable) {
            // Logging must never break the request.
        }
    }

    private function now(): string
    {
        return Carbon::now()->format('Y-m-d\TH:i:s.vP');
    }
}
