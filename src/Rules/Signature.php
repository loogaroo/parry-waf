<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

/**
 * Elementary signature of a rule: a pattern with its stable id, its score
 * and its paranoia level.
 */
final readonly class Signature
{
    /**
     * @param  string  $id  Stable id (e.g. "SQLI-001"), shown in logs and in the admin.
     * @param  string  $pattern  Regular expression fragment, without delimiters or modifiers.
     *                           It is applied to a normalized value (lowercase, compressed whitespace),
     *                           or to the decoded value when the rule asks for it.
     * @param  int  $score  Score added to the request score.
     * @param  int  $paranoia  Minimum paranoia level (1 to 4) for the signature to be active.
     * @param  bool  $critical  Blocks immediately, whatever the threshold.
     */
    public function __construct(
        public string $id,
        public string $pattern,
        public int $score,
        public int $paranoia = 1,
        public bool $critical = false,
        public string $description = '',
    ) {}
}
