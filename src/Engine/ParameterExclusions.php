<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Parameter exclusions that apply to a given request.
 */
final readonly class ParameterExclusions
{
    /**
     * @param  list<array{parameters: string, all: bool, categories: array<string, true>, rules: array<string, true>}>  $entries
     */
    public function __construct(
        private array $entries = [],
    ) {}

    /**
     * Whether there is no exclusion at all.
     */
    public function isEmpty(): bool
    {
        return $this->entries === [];
    }

    /**
     * Merged exclusion for a target, or null when it is not concerned.
     *
     * @return array{all: bool, categories: array<string, true>, rules: array<string, true>}|null
     */
    public function for(Target $target): ?array
    {
        if ($this->entries === []) {
            return null;
        }

        $result = null;
        $name = $target->name();

        foreach ($this->entries as $entry) {
            if (preg_match($entry['parameters'], $target->key) !== 1 && preg_match($entry['parameters'], $name) !== 1) {
                continue;
            }

            $result ??= ['all' => false, 'categories' => [], 'rules' => []];
            $result['all'] = $result['all'] || $entry['all'];
            $result['categories'] += $entry['categories'];
            $result['rules'] += $entry['rules'];
        }

        return $result;
    }
}
