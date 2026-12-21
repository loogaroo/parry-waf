<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Ip;

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Loogaroo\Parry\Events\IpBanned;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\ParryCache;

/**
 * IP bans and temporary allowances, stored in the cache.
 *
 * A single key per IP ("ip:{ip}") holds the ban/allow state: checking it
 * costs one cache read per request. IPv6 addresses are handled per network
 * (/64 by default, "ip.ipv6_prefix"). An index (written only on ban/unban)
 * lists the active states.
 *
 * Automatic banning: "threshold" blocked requests in "window_minutes" minutes →
 * ban of "ban_minutes" × "multiplier"^offenses, capped.
 */
final class BanManager
{
    /** Maximum number of entries kept in the index. */
    private const INDEX_LIMIT = 5000;

    private ?RateLimiter $limiter = null;

    public function __construct(
        private readonly ParryCache $cache,
        private readonly Settings $settings,
        private readonly ?Dispatcher $events = null,
    ) {}

    /**
     * Active state of an IP (one cache read); null if none.
     */
    public function state(string $ip): ?IpState
    {
        $subject = $this->subjectFor($ip);
        if ($subject === null) {
            return null;
        }

        $state = IpState::fromArray($this->cache->repository()->get($this->stateKey($subject)));

        return $state !== null && $state->isActive() ? $state : null;
    }

    /**
     * Bans an IP. Without a duration, the default one ("ban_minutes") applies.
     *
     * @throws InvalidArgumentException when the IP is invalid.
     */
    public function ban(string $ip, ?int $minutes = null, string $reason = '', string $by = 'manual', int $offenses = 0): IpState
    {
        $state = $this->store(IpState::BAN, $ip, $minutes ?? $this->settings->banMinutes, $reason, $by, $offenses);

        try {
            $this->events?->dispatch(new IpBanned($state->ip, $state, $by === 'auto'));
        } catch (\Throwable) {
            // A failing listener must not prevent the ban.
        }

        return $state;
    }

    /**
     * Restores a ban as it was (same expiration, origin and offenses),
     * without dispatching IpBanned. Does nothing when the ban has expired
     * or when the IP already has a state.
     *
     * @return bool Whether the ban was restored.
     */
    public function restore(IpState $state): bool
    {
        $subject = $this->subjectFor($state->ip);
        $ttl = $state->remainingSeconds();

        if ($subject === null || ! $state->isBan() || $ttl <= 0 || $this->state($subject) !== null) {
            return false;
        }

        $state = new IpState($subject, IpState::BAN, $state->until, mb_substr($state->reason, 0, 200), $state->by, $state->at, $state->offenses);

        $this->cache->repository()->put($this->stateKey($subject), $state->toArray(), $ttl);
        $this->updateIndex(static function (array $index) use ($state): array {
            $index[$state->ip] = $state->toArray();

            return $index;
        });

        return true;
    }

    /**
     * Restores the repeat-offense memory of an IP (number of automatic bans
     * and date of the last one); keeps the highest value.
     */
    public function restoreOffenses(string $ip, int $offenses, int $lastBanAt): void
    {
        $subject = $this->subjectFor($ip);
        $ttl = $lastBanAt + $this->settings->offenseMemoryDays * 86400 - Carbon::now()->getTimestamp();

        if ($subject === null || $offenses <= 0 || $ttl <= 0 || $this->offenses($subject) >= $offenses) {
            return;
        }

        $this->cache->repository()->put($this->cache->key('offenses', $subject), $offenses, $ttl);
    }

    /**
     * Temporarily allows an IP (bypasses bans and inspection).
     *
     * @throws InvalidArgumentException when the IP is invalid.
     */
    public function allow(string $ip, int $minutes, string $reason = '', string $by = 'manual'): IpState
    {
        return $this->store(IpState::ALLOW, $ip, $minutes, $reason, $by);
    }

    /**
     * Lifts the ban (or temporary allowance) of an IP.
     */
    public function unban(string $ip): bool
    {
        $ip = $this->normalize($ip);
        $existed = $this->state($ip) !== null;

        $this->cache->repository()->forget($this->stateKey($ip));
        $this->updateIndex(static function (array $index) use ($ip): array {
            unset($index[$ip]);

            return $index;
        });

        return $existed;
    }

    /**
     * Counts a blocked request for the IP and bans it when the threshold is
     * reached (only called when the rules blocked the request).
     *
     * @return IpState|null The ban created, if any.
     */
    public function recordOffense(string $ip): ?IpState
    {
        if (! $this->settings->autoBan) {
            return null;
        }

        $ip = $this->normalize($ip);
        $key = $this->cache->key('hits', $ip);
        $limiter = $this->limiter();

        if ($limiter->hit($key, $this->settings->autoBanWindowMinutes * 60) < $this->settings->autoBanThreshold) {
            return null;
        }

        $limiter->clear($key);

        return $this->autoBan($ip, \sprintf('%d blocked requests in %d min', $this->settings->autoBanThreshold, $this->settings->autoBanWindowMinutes));
    }

    /**
     * Bans an IP automatically, for a duration that grows with its offenses
     * (detections, brute force, scanning…).
     *
     * @throws InvalidArgumentException when the IP is invalid.
     */
    public function autoBan(string $ip, string $reason): IpState
    {
        $ip = $this->normalize($ip);
        $offenses = $this->offenses($ip);

        $this->cache->repository()->put($this->cache->key('offenses', $ip), $offenses + 1, $this->settings->offenseMemoryDays * 86400);

        return $this->ban($ip, $this->durationFor($offenses), $reason, 'auto', $offenses);
    }

    /**
     * Increments an abuse counter for the IP (simple fixed window) and
     * returns its value.
     */
    public function hit(string $counter, string $subject, int $decaySeconds): int
    {
        return $this->limiter()->hit($this->cache->key($counter, $subject), $decaySeconds);
    }

    /**
     * Resets an abuse counter.
     */
    public function clearCounter(string $counter, string $subject): void
    {
        $this->limiter()->clear($this->cache->key($counter, $subject));
    }

    /**
     * Number of automatic bans remembered for the IP.
     */
    public function offenses(string $ip): int
    {
        $value = $this->cache->repository()->get($this->cache->key('offenses', $this->normalize($ip)), 0);

        return is_numeric($value) ? (int) $value : 0;
    }

    /**
     * Duration (minutes) of an automatic ban after $offenses offenses.
     */
    public function durationFor(int $offenses): int
    {
        $minutes = $this->settings->banMinutes * ($this->settings->banMultiplier ** max(0, $offenses));

        return (int) min($this->settings->maxBanMinutes, round($minutes));
    }

    /**
     * Active states (bans and allowances), most recent first.
     *
     * @return list<IpState>
     */
    public function active(?string $type = null): array
    {
        $now = Carbon::now()->getTimestamp();
        $states = [];

        foreach ($this->index() as $data) {
            $state = IpState::fromArray($data);
            if ($state === null || ! $state->isActive($now) || ($type !== null && $state->type !== $type)) {
                continue;
            }
            $states[] = $state;
        }

        usort($states, static fn (IpState $a, IpState $b): int => $b->at <=> $a->at);

        return $states;
    }

    /**
     * Removes every ban and temporary allowance.
     */
    public function flush(): int
    {
        $states = $this->active();

        foreach ($states as $state) {
            $this->cache->repository()->forget($this->stateKey($state->ip));
        }

        $this->cache->repository()->forget($this->cache->key('ip', 'index'));

        return \count($states);
    }

    /**
     * @throws InvalidArgumentException
     */
    private function store(string $type, string $ip, int $minutes, string $reason, string $by, int $offenses = 0): IpState
    {
        $ip = $this->normalize($ip);
        $minutes = max(1, $minutes);
        $now = Carbon::now()->getTimestamp();

        $state = new IpState($ip, $type, $now + $minutes * 60, mb_substr($reason, 0, 200), $by, $now, $offenses);

        $this->cache->repository()->put($this->stateKey($ip), $state->toArray(), $minutes * 60);
        $this->updateIndex(static function (array $index) use ($state): array {
            $index[$state->ip] = $state->toArray();

            return $index;
        });

        return $state;
    }

    /**
     * Updates the index under a lock (when the store supports it), pruning
     * expired entries.
     *
     * @param  callable(array<string, mixed>): array<string, mixed>  $mutate
     */
    private function updateIndex(callable $mutate): void
    {
        $this->cache->withLock('ip-index', function () use ($mutate): void {
            $now = Carbon::now()->getTimestamp();
            $index = array_filter(
                $mutate($this->index()),
                static fn (mixed $data): bool => ($state = IpState::fromArray($data)) !== null && $state->isActive($now),
            );

            if (\count($index) > self::INDEX_LIMIT) {
                $index = \array_slice($index, -self::INDEX_LIMIT, preserve_keys: true);
            }

            $this->cache->repository()->forever($this->cache->key('ip', 'index'), $index);
        });
    }

    /**
     * @return array<string, mixed>
     */
    private function index(): array
    {
        $index = $this->cache->repository()->get($this->cache->key('ip', 'index'), []);

        return \is_array($index) ? $index : [];
    }

    private function stateKey(string $ip): string
    {
        return $this->cache->key('ip', $ip);
    }

    /**
     * Ban subject for an IP (or an IPv6 range of the configured length);
     * null when the input is invalid.
     */
    public function subjectFor(string $ip): ?string
    {
        return IpMatcher::subject($ip, $this->settings->ipv6Prefix);
    }

    /**
     * @throws InvalidArgumentException
     */
    private function normalize(string $ip): string
    {
        return $this->subjectFor($ip) ?? throw new InvalidArgumentException("Invalid IP address [{$ip}].");
    }

    private function limiter(): RateLimiter
    {
        return $this->limiter ??= new RateLimiter($this->cache->repository());
    }
}
