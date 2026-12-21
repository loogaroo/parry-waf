<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine\Exceptions;

use RuntimeException;

/**
 * Regular expression evaluation failure (backtracking limit, invalid UTF-8…).
 */
final class PcreFailure extends RuntimeException
{
    /**
     * Builds the exception from the last PCRE error.
     */
    public static function last(string $ruleId): self
    {
        return new self(\sprintf('PCRE error in rule %s: %s', $ruleId, preg_last_error_msg()), preg_last_error());
    }
}
