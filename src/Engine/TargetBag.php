<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Target collector for a request, with a size budget.
 *
 * A value longer than the limit is inspected at the start and at the end
 * (two targets with the same name): a payload placed after padding stays
 * visible, and the target is flagged as incomplete.
 *
 * @internal
 */
final class TargetBag
{
    /** Share of the limit dedicated to the end of an overly long value. */
    private const TAIL_RATIO = 4;

    /** @var list<Target> */
    public array $targets = [];

    /** At least one value was not fully inspected. */
    public bool $truncated = false;

    /** The total budget was exhausted: some values were not inspected at all. */
    public bool $budgetExceeded = false;

    public function __construct(
        private int $budget,
        private readonly int $maxValueLength,
    ) {}

    /**
     * Adds a target within the size limits.
     */
    public function add(TargetSource $source, string $key, string $value, bool $truncated = false): void
    {
        if ($value === '') {
            return;
        }

        if ($this->budget <= 0) {
            $this->truncated = true;
            $this->budgetExceeded = true;

            return;
        }

        $length = \strlen($value);
        $limit = min($this->maxValueLength, $this->budget);

        if ($length <= $limit) {
            $this->budget -= $length;
            $this->targets[] = new Target($source, $key, $value, $truncated);
            $this->truncated = $this->truncated || $truncated;

            return;
        }

        // Overly long value: start and end.
        $tail = intdiv($limit, self::TAIL_RATIO);
        $head = $limit - $tail;

        $this->targets[] = new Target($source, $key, substr($value, 0, $head), true);
        if ($tail > 0) {
            $this->targets[] = new Target($source, $key, substr($value, -$tail), true);
        }

        $this->budget -= $limit;
        $this->truncated = true;
        if ($limit < $this->maxValueLength) {
            $this->budgetExceeded = true;
        }
    }
}
