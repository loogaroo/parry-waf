<?php

declare(strict_types=1);

namespace Loogaroo\Parry\RateLimit;

use Illuminate\Cache\RateLimiter;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\ParryCache;
use Loogaroo\Parry\Support\Wildcard;

/**
 * Flood protection based on Laravel's RateLimiter: limits per IP, global and
 * per path group (login, password…).
 *
 * Each applicable limit costs one cache write: by default, only sensitive
 * path groups are limited.
 */
final class FloodGuard
{
    /** @var list<array{name: string, paths: string, methods: array<string, true>, max: int, decay: int}> */
    private readonly array $groups;

    private ?RateLimiter $limiter = null;

    public function __construct(
        private readonly ParryCache $cache,
        private readonly Settings $settings,
    ) {
        $groups = [];
        foreach ($settings->floodGroups as $name => $group) {
            $pattern = Wildcard::compile($group['paths']);
            if ($pattern === null) {
                continue;
            }
            $groups[] = [
                'name' => $name,
                'paths' => $pattern,
                'methods' => array_fill_keys($group['methods'], true),
                'max' => $group['max'],
                'decay' => $group['decay'],
            ];
        }
        $this->groups = $groups;
    }

    /**
     * Whether a limit is configured.
     */
    public function enabled(): bool
    {
        return $this->settings->flood
            && ($this->settings->floodPerIpMax !== null || $this->settings->floodGlobalMax !== null || $this->groups !== []);
    }

    /**
     * Counts the request and tells whether a limit is exceeded.
     *
     * @param  string  $path  Path in Request::path() format.
     * @return array{limit: string, retry_after: int}|null The exceeded limit and the waiting time, or null.
     */
    public function hit(string $ip, string $method, string $path): ?array
    {
        if (! $this->enabled()) {
            return null;
        }

        // IPv6: counted per network, so that an attacker cannot bypass the limit by changing addresses.
        $ip = IpMatcher::subject($ip, $this->settings->ipv6Prefix) ?? $ip;

        foreach ($this->groups as $group) {
            if (($group['methods'] === [] || isset($group['methods'][$method])) && Wildcard::matches($group['paths'], $path)) {
                $exceeded = $this->attempt($this->cache->key('flood', $group['name'], $ip), $group['max'], $group['decay'], 'group:'.$group['name']);
                if ($exceeded !== null) {
                    return $exceeded;
                }
            }
        }

        if ($this->settings->floodPerIpMax !== null) {
            $exceeded = $this->attempt($this->cache->key('flood', 'ip', $ip), $this->settings->floodPerIpMax, $this->settings->floodPerIpDecay, 'ip');
            if ($exceeded !== null) {
                return $exceeded;
            }
        }

        if ($this->settings->floodGlobalMax !== null) {
            return $this->attempt($this->cache->key('flood', 'global'), $this->settings->floodGlobalMax, $this->settings->floodGlobalDecay, 'global');
        }

        return null;
    }

    /**
     * Resets the counters of an IP (or the global counter).
     */
    public function reset(string $ip): void
    {
        $ip = IpMatcher::subject($ip, $this->settings->ipv6Prefix) ?? $ip;
        $limiter = $this->limiter();

        foreach ($this->groups as $group) {
            $limiter->clear($this->cache->key('flood', $group['name'], $ip));
        }

        $limiter->clear($this->cache->key('flood', 'ip', $ip));
    }

    /**
     * @return array{limit: string, retry_after: int}|null
     */
    private function attempt(string $key, int $max, int $decay, string $limit): ?array
    {
        $limiter = $this->limiter();

        if ($limiter->hit($key, $decay) <= $max) {
            return null;
        }

        return ['limit' => $limit, 'retry_after' => max(1, $limiter->availableIn($key))];
    }

    private function limiter(): RateLimiter
    {
        return $this->limiter ??= new RateLimiter($this->cache->repository());
    }
}
