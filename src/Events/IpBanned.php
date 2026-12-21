<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Events;

use Loogaroo\Parry\Ip\IpState;

/**
 * An IP address was banned: automatically ("by" = "auto"), from the admin
 * ("admin:…") or from the console ("console").
 */
final readonly class IpBanned
{
    public function __construct(
        public string $ip,
        public IpState $ban,
        public bool $automatic,
    ) {}
}
