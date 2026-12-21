<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Support;

/**
 * Compiles a list of wildcard patterns ("*", Str::is semantics) into a
 * single regular expression, once.
 */
final class Wildcard
{
    /**
     * Compiles the patterns; returns null when the list is empty.
     *
     * @param  iterable<mixed>  $patterns
     */
    public static function compile(iterable $patterns): ?string
    {
        $parts = [];

        foreach ($patterns as $pattern) {
            if (! \is_string($pattern) || trim($pattern) === '') {
                continue;
            }

            $pattern = trim($pattern);
            $pattern = $pattern === '/' ? '/' : trim($pattern, '/');
            $parts[] = str_replace('\*', '.*', preg_quote($pattern, '#'));
        }

        if ($parts === []) {
            return null;
        }

        return '#^(?:'.implode('|', array_unique($parts)).')$#su';
    }

    /**
     * Like compile(), but case-insensitive (host names).
     *
     * @param  iterable<mixed>  $patterns
     */
    public static function compileInsensitive(iterable $patterns): ?string
    {
        $regex = self::compile($patterns);

        return $regex === null ? null : $regex.'i';
    }

    /**
     * Tests a value against a compiled expression (null = never).
     */
    public static function matches(?string $compiled, string $value): bool
    {
        return $compiled !== null && preg_match($compiled, $value) === 1;
    }
}
