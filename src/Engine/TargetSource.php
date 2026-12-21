<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Origin of an inspected value.
 */
enum TargetSource: string
{
    case Path = 'path';
    case Query = 'query';
    case Body = 'body';
    case ParameterName = 'param';
    case Cookie = 'cookie';
    case Header = 'header';
    case File = 'file';

    /**
     * Sources holding data freely typed by the user (parameters and
     * cookies), as opposed to the path and headers.
     *
     * @return list<self>
     */
    public static function parameters(): array
    {
        return [self::Query, self::Body, self::ParameterName, self::Cookie, self::File];
    }

    /**
     * Every source.
     *
     * @return list<self>
     */
    public static function all(): array
    {
        return self::cases();
    }

    /**
     * Whether a "safe" value (plain alphanumeric) may be skipped without
     * normalization or rules. Never for the path, headers and file names, which
     * are inspected by specific rules (scanners, probes, extensions).
     */
    public function allowsSafeValueShortcut(): bool
    {
        return $this !== self::Path && $this !== self::Header && $this !== self::File;
    }
}
