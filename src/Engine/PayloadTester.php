<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Illuminate\Contracts\Container\Container;
use Loogaroo\Parry\Engine\Exceptions\PcreFailure;
use Loogaroo\Parry\Settings;

/**
 * Payload tester (admin, parry:test command): tells which signatures match
 * a value, with the normalization steps, without any side effect (no log,
 * no statistics, no ban).
 */
final class PayloadTester
{
    /** @var array<int, RuleSet> Rule sets per paranoia level. */
    private array $ruleSets = [];

    private readonly Normalizer $normalizer;

    public function __construct(
        private readonly Settings $settings,
        private readonly Container $container,
    ) {
        $this->normalizer = new Normalizer;
    }

    /**
     * Analyzes a value for a given source.
     *
     * @return array{score: int, threshold: int, blocked: bool, critical: bool, paranoia: int, steps: list<array{label: string, value: string}>, normalized: string, detections: list<array{rule: string, category: Category, description: string, score: int, critical: bool, excerpt: string}>, errors: list<string>}
     */
    public function analyze(string $payload, TargetSource $source = TargetSource::Query, ?int $paranoia = null): array
    {
        $paranoia = min(4, max(1, $paranoia ?? $this->settings->paranoiaLevel));
        $rules = $this->ruleSet($paranoia);
        $value = substr($payload, 0, $this->settings->maxValueLength);
        $target = new Target($source, $source === TargetSource::Path ? '' : 'payload', $value);

        $detections = [];
        $errors = [];

        foreach ($rules->forSource($source) as $compiled) {
            $rule = $compiled->rule;
            $subject = $rule->usesDecodedSubject() ? $this->normalizer->decode($value) : $this->normalizer->normalize($value);

            try {
                $hits = $compiled->matchAll($subject);
            } catch (PcreFailure $e) {
                $errors[] = $e->getMessage();

                continue;
            }

            foreach ($hits as [$signature, $excerpt]) {
                $detections[] = [
                    'rule' => $signature->id,
                    'category' => $rule->category(),
                    'description' => $signature->description,
                    'score' => $signature->score,
                    'critical' => $signature->critical,
                    'excerpt' => mb_substr($excerpt, 0, 200),
                ];
            }
        }

        // A header is also subject to request rules (scanner user agents).
        if ($source === TargetSource::Header) {
            $context = new RequestContext('127.0.0.1', 'GET', '', [$target], userAgent: $value);
            foreach ($rules->requestRules() as $rule) {
                if ($rule->category() !== Category::Scanner) {
                    continue;
                }
                foreach ($rule->inspect($context) as $detection) {
                    if ($rules->isEnabled($detection->ruleId)) {
                        $detections[] = [
                            'rule' => $detection->ruleId,
                            'category' => $detection->category,
                            'description' => $rules->describe($detection->ruleId),
                            'score' => $detection->score,
                            'critical' => $detection->critical,
                            'excerpt' => $detection->excerpt,
                        ];
                    }
                }
            }
        }

        $score = array_sum(array_column($detections, 'score'));
        $critical = \in_array(true, array_column($detections, 'critical'), true);

        return [
            'score' => $score,
            'threshold' => $this->settings->blockThreshold,
            'blocked' => $critical || $score >= $this->settings->blockThreshold,
            'critical' => $critical,
            'paranoia' => $paranoia,
            'steps' => $this->normalizer->trace($value),
            'normalized' => $this->normalizer->normalize($value),
            'detections' => $detections,
            'errors' => $errors,
        ];
    }

    private function ruleSet(int $paranoia): RuleSet
    {
        if ($paranoia === $this->settings->paranoiaLevel) {
            return $this->container->make(RuleSet::class);
        }

        return $this->ruleSets[$paranoia] ??= RuleSet::make(
            $this->settings,
            fn (string $class): object => $this->container->make($class),
            $paranoia,
        );
    }
}
