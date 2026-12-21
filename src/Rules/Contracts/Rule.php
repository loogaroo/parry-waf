<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules\Contracts;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;
use Loogaroo\Parry\Rules\Signature;

/**
 * Rule applied to every inspected value (parameters, path, headers…).
 *
 * The signatures of a rule are combined by the engine into a single
 * regular expression (alternation), evaluated only when the "mayMatch()"
 * prefilter allows it.
 */
interface Rule
{
    /**
     * Attack category covered by the rule.
     */
    public function category(): Category;

    /**
     * Value sources the rule applies to.
     *
     * @return list<TargetSource>
     */
    public function sources(): array;

    /**
     * Signatures of the rule, all paranoia levels included.
     *
     * @return list<Signature>
     */
    public function signatures(): array;

    /**
     * Cheap prefilter (character or substring search): returns false when
     * no signature can match the value.
     */
    public function mayMatch(string $subject): bool;

    /**
     * Whether the rule must be applied to the merely decoded value (true:
     * line breaks and case kept, useful for CRLF) rather than to the fully
     * normalized value (false).
     */
    public function usesDecodedSubject(): bool;
}
