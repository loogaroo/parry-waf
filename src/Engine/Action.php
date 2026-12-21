<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Final decision taken for a request.
 */
enum Action: string
{
    /** No detection: the request goes through. */
    case Allow = 'allow';

    /** Detection(s) below the threshold, or "detect" mode: the request goes through and the incident is logged. */
    case Log = 'log';

    /** The request is blocked (403). */
    case Block = 'block';

    /** The request is rate limited (429). */
    case RateLimit = 'ratelimit';

    /**
     * Whether the request must be interrupted.
     */
    public function interrupts(): bool
    {
        return $this === self::Block || $this === self::RateLimit;
    }
}
