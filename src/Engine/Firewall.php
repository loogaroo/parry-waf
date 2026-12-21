<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Loogaroo\Parry\Engine\Exceptions\PcreFailure;
use Loogaroo\Parry\Ip\BanManager;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\RateLimit\FloodGuard;
use Loogaroo\Parry\Settings;
use Loogaroo\Parry\Support\Ulid;
use Loogaroo\Parry\Support\Wildcard;
use Throwable;

/**
 * Orchestrates the inspection of a request and returns a verdict.
 *
 * The firewall never logs and produces no statistics or events: those
 * effects (along with counting detections for automatic banning) are
 * triggered by the middleware, after the response has been sent and only
 * when there is an incident. Its only cache write is for flood protection
 * (configured limits).
 */
final class Firewall
{
    /** PCRE backtracking limit during inspection (ReDoS protection). */
    private const BACKTRACK_LIMIT = '100000';

    /** Characters of a "safe" value, skipped without normalization (ids, e-mails, numbers…). */
    private const SAFE_CHARACTERS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.@';

    /** "Incomplete inspection" signature. */
    private const TRUNCATED = 'PROTO-009';

    private readonly IpMatcher $allowlist;

    /** Paths where an incomplete inspection blocks immediately. */
    private readonly ?string $strictPaths;

    private readonly IpMatcher $blocklist;

    public function __construct(
        private readonly Settings $settings,
        private readonly RuleSet $rules,
        private readonly Normalizer $normalizer,
        private readonly Exclusions $exclusions,
        private readonly RequestContextFactory $contexts,
        private readonly BanManager $bans,
        private readonly FloodGuard $flood,
        private readonly Container $container,
    ) {
        $this->strictPaths = Wildcard::compile($settings->strictPaths);
        $this->allowlist = new IpMatcher($settings->allowlist);
        $this->blocklist = new IpMatcher($settings->blocklist);
    }

    /**
     * Processes a request end to end (steps 1 to 7 of the flow); null when
     * it escapes inspection entirely (mode off, excluded path, static file).
     *
     * The blocklist and bans (explicit decisions) apply in every mode; flood
     * protection only blocks in "block" mode (in "detect" mode it is only
     * reported).
     */
    public function process(Request $request): ?Verdict
    {
        if ($this->skips($request)) {
            return null;
        }

        $rawIp = (string) $request->ip();
        $ip = IpMatcher::normalize($rawIp);

        if ($this->allowlist->matches($ip)) {
            return new Verdict(Action::Allow, reason: 'allowlist');
        }

        $state = $ip !== null ? $this->bans->state($ip) : null;

        if ($state !== null && ! $state->isBan()) {
            return new Verdict(Action::Allow, reason: 'allowlist');
        }

        if ($this->blocklist->matches($ip)) {
            return new Verdict(Action::Block, incidentId: Ulid::generate(), reason: 'blocklist');
        }

        if ($state !== null) {
            return new Verdict(Action::Block, incidentId: Ulid::generate(), reason: 'banned', ban: $state);
        }

        $blocking = $this->settings->mode === Mode::Block;

        $flood = $this->flood->hit($ip ?? $rawIp, strtoupper($request->getMethod()), $request->path());
        if ($flood !== null) {
            return new Verdict(
                action: $blocking ? Action::RateLimit : Action::Log,
                incidentId: Ulid::generate(),
                retryAfter: $flood['retry_after'],
                reason: 'flood',
                limit: $flood['limit'],
            );
        }

        return $this->inspect($request);
    }

    /**
     * Effective settings.
     */
    public function settings(): Settings
    {
        return $this->settings;
    }

    /**
     * Whether the request escapes inspection entirely (mode off, excluded
     * path, static file).
     */
    public function skips(Request $request): bool
    {
        if ($this->settings->mode === Mode::Off) {
            return true;
        }

        $path = $request->path();

        // Admin served on a dedicated domain: excluded from inspection on that domain.
        $admin = $this->settings->adminPath;
        if ($this->settings->adminEnabled && $this->settings->adminDomain !== null
            && $request->getHost() === $this->settings->adminDomain
            && ($admin === '' || $path === $admin || str_starts_with($path, $admin.'/'))) {
            return true;
        }

        return $this->exclusions->excludesPath($path) || $this->exclusions->isStaticAsset($path);
    }

    /**
     * Inspects the request (steps 5 to 7 of the flow) and returns a verdict.
     */
    public function inspect(Request $request): Verdict
    {
        $routeName = $this->exclusions->needsRouteName() ? $this->resolveRouteName($request) : null;

        if ($this->exclusions->excludesRoute($routeName)) {
            return Verdict::allow();
        }

        $context = $this->contexts->make($request, $routeName);

        return $this->evaluate($context, $this->exclusions->forRequest($context->path, $routeName));
    }

    /**
     * Evaluates the rules on an already built context (anomaly scoring with
     * early exit as soon as the threshold is reached).
     */
    public function evaluate(RequestContext $context, ?ParameterExclusions $exclusions = null): Verdict
    {
        $threshold = $this->settings->blockThreshold;
        $score = 0;
        $critical = false;
        $detections = [];
        $errors = [];

        foreach ($this->rules->requestRules() as $rule) {
            foreach ($rule->inspect($context) as $detection) {
                if (! $this->rules->isEnabled($detection->ruleId)) {
                    continue;
                }
                $detections[] = $detection;
                $score += $detection->score;
                $critical = $critical || $detection->critical;
            }
        }

        // Incomplete inspection (total budget exhausted): some values were not seen at all.
        $truncation = $context->truncated ? $this->rules->enabledSignature(self::TRUNCATED) : null;
        $strict = $truncation !== null && Wildcard::matches($this->strictPaths, $context->path);
        $truncatedTargets = [];
        $incomplete = false;

        if ($truncation !== null && $context->budgetExceeded) {
            $detections[] = new Detection(self::TRUNCATED, Category::ProtocolAnomaly, $truncation->score, 'request', 'inspection budget exceeded', $strict);
            $score += $truncation->score;
            $critical = $critical || $strict;
            $incomplete = true;
        }

        if ($score < $threshold && ! $critical) {
            $previousLimit = ini_set('pcre.backtrack_limit', self::BACKTRACK_LIMIT);

            try {
                foreach ($context->targets as $target) {
                    $source = $target->source;

                    if ($source->allowsSafeValueShortcut() && strspn($target->value, self::SAFE_CHARACTERS) === \strlen($target->value)
                        && ! self::looksLikeToken($target->value)) {
                        continue;
                    }

                    $excluded = $exclusions?->for($target);
                    if ($excluded !== null && $excluded['all']) {
                        continue;
                    }

                    // Partially inspected value: reported once per target (unless excluded).
                    if ($truncation !== null && $target->truncated && ! isset($truncatedTargets[$target->name()])
                        && ! isset($excluded['categories'][Category::ProtocolAnomaly->value]) && ! isset($excluded['rules'][self::TRUNCATED])) {
                        $truncatedTargets[$target->name()] = true;
                        // Reported for each value, but scored once: several long fields are not worse than one.
                        $points = $incomplete ? 0 : $truncation->score;
                        $incomplete = true;
                        $detections[] = new Detection(self::TRUNCATED, Category::ProtocolAnomaly, $points, $target->name(), 'value partially inspected', $strict);
                        $score += $points;
                        $critical = $strict;

                        if ($critical || $score >= $threshold) {
                            break;
                        }
                    }

                    $normalized = null;
                    $decoded = null;
                    // Combined gates of the source: a value that triggers no rule is discarded in one call.
                    $open = [false => null, true => null];

                    foreach ($this->rules->forSource($source) as $compiled) {
                        $rule = $compiled->rule;

                        if ($excluded !== null && isset($excluded['categories'][$rule->category()->value])) {
                            continue;
                        }

                        $usesDecoded = $rule->usesDecodedSubject();
                        $subject = $usesDecoded
                            ? ($decoded ??= $this->normalizer->decode($target->value))
                            : ($normalized ??= $this->normalizer->normalize($target->value));

                        if ($open[$usesDecoded] === null) {
                            $gate = $this->rules->gate($source, $usesDecoded);
                            $open[$usesDecoded] = ! \is_string($gate) || preg_match($gate, $subject) === 1;
                        }

                        if (! $open[$usesDecoded]) {
                            continue;
                        }

                        if (! $rule->mayMatch($subject)) {
                            continue;
                        }

                        try {
                            $hit = $compiled->match($subject, $excluded['rules'] ?? []);
                        } catch (PcreFailure $e) {
                            $errors[] = $e->getMessage();
                            if ($this->settings->pcreFailOpen) {
                                continue;
                            }
                            $hit = null;
                            $detections[] = new Detection('PARRY-PCRE', $rule->category(), $threshold, $target->name(), '', true);
                            $critical = true;
                        }

                        if ($hit !== null) {
                            [$signature, $excerpt] = $hit;
                            $detections[] = new Detection(
                                $signature->id,
                                $rule->category(),
                                $signature->score,
                                $target->name(),
                                substr($excerpt, 0, 200),
                                $signature->critical,
                            );
                            $score += $signature->score;
                            $critical = $signature->critical;
                        }

                        if ($critical || $score >= $threshold) {
                            break 2;
                        }
                    }
                }
            } finally {
                if ($previousLimit !== false) {
                    ini_set('pcre.backtrack_limit', $previousLimit);
                }
            }
        }

        return $this->decide($score, $critical, $detections, $errors);
    }

    /**
     * Whether a value made of safe characters may be a JSON Web Token: its
     * header still has to be inspected (JWT-001).
     */
    private static function looksLikeToken(string $value): bool
    {
        return $value[0] === 'e' && (str_starts_with($value, 'ey') || str_starts_with($value, 'ew')) && str_contains($value, '.');
    }

    /**
     * Tests a value against every active signature, without early exit or
     * side effects (payload tester, parry:test command).
     *
     * @return list<Detection>
     */
    public function test(string $payload, TargetSource $source = TargetSource::Body, string $key = 'payload'): array
    {
        $target = new Target($source, $key, substr($payload, 0, $this->settings->maxValueLength));
        $detections = [];

        foreach ($this->rules->forSource($source) as $compiled) {
            $rule = $compiled->rule;
            $subject = $rule->usesDecodedSubject()
                ? $this->normalizer->decode($target->value)
                : $this->normalizer->normalize($target->value);

            try {
                $hits = $compiled->matchAll($subject);
            } catch (PcreFailure) {
                $detections[] = new Detection('PARRY-PCRE', $rule->category(), 0, $target->name(), '', false);

                continue;
            }

            foreach ($hits as [$signature, $excerpt]) {
                $detections[] = new Detection($signature->id, $rule->category(), $signature->score, $target->name(), substr($excerpt, 0, 200), $signature->critical);
            }
        }

        return $detections;
    }

    /**
     * Produces the final verdict from the mode and the threshold.
     *
     * @param  list<Detection>  $detections
     * @param  list<string>  $errors
     */
    private function decide(int $score, bool $critical, array $detections, array $errors): Verdict
    {
        if ($detections === []) {
            return $errors === [] ? Verdict::allow() : new Verdict(Action::Allow, errors: $errors);
        }

        $blocks = $this->settings->mode === Mode::Block && ($critical || $score >= $this->settings->blockThreshold);

        return new Verdict(
            action: $blocks ? Action::Block : Action::Log,
            score: $score,
            detections: $detections,
            incidentId: Ulid::generate(),
            errors: $errors,
            reason: 'rules',
        );
    }

    /**
     * Resolves the route name (the global middleware runs before routing).
     */
    private function resolveRouteName(Request $request): ?string
    {
        try {
            /** @var Router $router */
            $router = $this->container->make('router');

            return $router->getRoutes()->match($request)->getName();
        } catch (Throwable) {
            return null;
        }
    }
}
