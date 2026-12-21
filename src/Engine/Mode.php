<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * WAF operating mode.
 */
enum Mode: string
{
    /** WAF fully disabled. */
    case Off = 'off';

    /** Detection and logging, never blocking. */
    case Detect = 'detect';

    /** Blocks requests that exceed the threshold. */
    case Block = 'block';

    /**
     * Parses a configuration value (case-insensitive); any unknown value
     * falls back to "detect", the safest mode for availability that still
     * keeps visibility.
     */
    public static function fromConfig(mixed $value): self
    {
        return self::tryFrom(strtolower(\is_string($value) ? trim($value) : '')) ?? self::Detect;
    }
}
