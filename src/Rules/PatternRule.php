<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\CompiledRule;
use Loogaroo\Parry\Engine\TargetSource;
use Loogaroo\Parry\Rules\Contracts\Rule;

/**
 * Base class of pattern rules, with a prefilter ("gate") compiled into a
 * single simple regular expression: trigger characters, keywords and a
 * context pattern. The (costly) signatures are only evaluated when the
 * gate opens.
 *
 * The engine also combines the gates of every rule of a source to discard,
 * in a single call, the values that trigger no rule.
 */
abstract class PatternRule implements Rule
{
    private ?string $gate = null;

    private bool $gateCompiled = false;

    /**
     * Characters whose presence is required for a signature to match
     * (empty string: none).
     */
    protected function triggerCharacters(): string
    {
        return '';
    }

    /**
     * Substrings (lowercase) whose presence is required for a signature
     * to match.
     *
     * @return list<string>
     */
    protected function triggerKeywords(): array
    {
        return [];
    }

    /**
     * Additional context pattern (regex fragment), or null.
     */
    protected function triggerPattern(): ?string
    {
        return null;
    }

    /**
     * {@inheritDoc}
     */
    public function sources(): array
    {
        return TargetSource::parameters();
    }

    /**
     * Regex fragment of the prefilter, or null when the rule has none
     * (every value is then evaluated).
     */
    public function gate(): ?string
    {
        if ($this->gateCompiled) {
            return $this->gate;
        }

        $parts = [];

        $characters = $this->triggerCharacters();
        if ($characters !== '') {
            $class = '';
            foreach (str_split($characters) as $char) {
                $class .= ctype_alnum($char) ? $char : '\\'.$char;
            }
            $parts[] = '['.$class.']';
        }

        foreach ($this->triggerKeywords() as $keyword) {
            $parts[] = preg_quote($keyword, CompiledRule::DELIMITER);
        }

        $pattern = $this->triggerPattern();
        if ($pattern !== null && $pattern !== '') {
            $parts[] = '(?:'.$pattern.')';
        }

        $this->gateCompiled = true;

        if ($parts === []) {
            return $this->gate = null;
        }

        // Decoded value: case is preserved, so the gate is case-insensitive.
        return $this->gate = ($this->usesDecodedSubject() ? '(?i)' : '').implode('|', $parts);
    }

    /**
     * {@inheritDoc}
     */
    public function mayMatch(string $subject): bool
    {
        $gate = $this->gate();

        return $gate === null || preg_match(CompiledRule::wrap($gate), $subject) === 1;
    }

    /**
     * {@inheritDoc}
     */
    public function usesDecodedSubject(): bool
    {
        return false;
    }
}
