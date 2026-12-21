<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Result of a rule that matched a target.
 */
final readonly class Detection
{
    /**
     * @param  string  $ruleId  Stable rule id (e.g. "SQLI-001").
     * @param  string  $target  Target name (e.g. "query.q").
     * @param  string  $excerpt  Excerpt of the detected pattern (truncated, not redacted: redaction happens when logging).
     */
    public function __construct(
        public string $ruleId,
        public Category $category,
        public int $score,
        public string $target,
        public string $excerpt,
        public bool $critical = false,
    ) {}
}
