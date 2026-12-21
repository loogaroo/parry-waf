<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Loogaroo\Parry\Engine\Exceptions\PcreFailure;
use Loogaroo\Parry\Rules\Contracts\Rule;
use Loogaroo\Parry\Rules\Signature;

/**
 * Rule whose active signatures are combined into a single regular
 * expression. Each alternative carries a "(*MARK:ID)" marker, which tells
 * which signature matched with a single preg_match().
 */
final class CompiledRule
{
    /** Regex delimiter: a control character, which cannot appear in a pattern. */
    public const DELIMITER = "\x01";

    /** @var array<string, string> Individual expressions, compiled on demand. */
    private array $individual = [];

    /** Highest score among the active signatures. */
    private readonly int $maxScore;

    /** @var list<Signature> Signatures sorted by decreasing score (critical first). */
    private readonly array $byScore;

    /**
     * @param  array<string, Signature>  $signatures  Active signatures, indexed by id.
     */
    private function __construct(
        public readonly Rule $rule,
        public readonly string $regex,
        private readonly array $signatures,
    ) {
        $byScore = array_values($signatures);
        usort($byScore, static fn (Signature $a, Signature $b): int => [$b->critical, $b->score] <=> [$a->critical, $a->score]);

        $this->byScore = $byScore;
        $this->maxScore = $byScore === [] ? 0 : max(array_map(static fn (Signature $s): int => $s->score, $byScore));
    }

    /**
     * Compiles a rule with its active signatures; null if none is active.
     *
     * @param  list<Signature>  $signatures
     */
    public static function from(Rule $rule, array $signatures): ?self
    {
        if ($signatures === []) {
            return null;
        }

        $alternatives = [];
        $byId = [];
        foreach ($signatures as $signature) {
            $alternatives[] = '(?:'.$signature->pattern.')(*MARK:'.$signature->id.')';
            $byId[$signature->id] = $signature;
        }

        return new self($rule, self::DELIMITER.implode('|', $alternatives).self::DELIMITER, $byId);
    }

    /**
     * Looks for a signature matching the subject, ignoring excluded signatures.
     *
     * @param  array<string, true>  $excluded  Ids excluded for this target.
     * @return array{0: Signature, 1: string}|null Signature and matched excerpt.
     *
     * @throws PcreFailure
     */
    public function match(string $subject, array $excluded = []): ?array
    {
        $result = preg_match($this->regex, $subject, $matches);

        if ($result === false) {
            throw PcreFailure::last($this->rule->category()->value);
        }

        if ($result === 0) {
            return null;
        }

        $id = $matches['MARK'] ?? null;
        $signature = \is_string($id) ? ($this->signatures[$id] ?? null) : null;

        if ($signature !== null && ! isset($excluded[$signature->id])) {
            if ($signature->critical || $signature->score >= $this->maxScore) {
                return [$signature, $matches[0]];
            }

            // The combined regex keeps the leftmost match: a stronger
            // signature may match further right. Look for it (rare case:
            // only when there is already a detection).
            $stronger = $this->strongest($subject, $excluded, $signature);

            return $stronger ?? [$signature, $matches[0]];
        }

        // Signature excluded for this target (rare case): evaluate the others one by one.
        return $this->strongest($subject, $excluded, null);
    }

    /**
     * Evaluates every signature one by one (payload tester: no early exit).
     *
     * @return list<array{0: Signature, 1: string}>
     *
     * @throws PcreFailure
     */
    public function matchAll(string $subject): array
    {
        $found = [];

        foreach ($this->signatures as $signature) {
            $excerpt = $this->matchOne($signature, $subject);
            if ($excerpt !== null) {
                $found[] = [$signature, $excerpt];
            }
        }

        return $found;
    }

    /**
     * Active signatures of the rule.
     *
     * @return array<string, Signature>
     */
    public function signatures(): array
    {
        return $this->signatures;
    }

    /**
     * Looks for the strongest matching signature (critical first, then score),
     * stronger than $than when given.
     *
     * @param  array<string, true>  $excluded
     * @return array{0: Signature, 1: string}|null
     *
     * @throws PcreFailure
     */
    private function strongest(string $subject, array $excluded, ?Signature $than): ?array
    {
        foreach ($this->byScore as $candidate) {
            if ($than !== null && ! $candidate->critical && $candidate->score <= $than->score) {
                break;
            }

            if (isset($excluded[$candidate->id]) || $candidate === $than) {
                continue;
            }

            $found = $this->matchOne($candidate, $subject);
            if ($found !== null) {
                return [$candidate, $found];
            }
        }

        return null;
    }

    /**
     * @throws PcreFailure
     */
    private function matchOne(Signature $signature, string $subject): ?string
    {
        $regex = $this->individual[$signature->id] ??= self::wrap($signature->pattern);
        $result = preg_match($regex, $subject, $matches);

        if ($result === false) {
            throw PcreFailure::last($signature->id);
        }

        return $result === 1 ? $matches[0] : null;
    }

    /**
     * Wraps a pattern with the delimiter.
     */
    public static function wrap(string $pattern): string
    {
        return self::DELIMITER.$pattern.self::DELIMITER;
    }
}
