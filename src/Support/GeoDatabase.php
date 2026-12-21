<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Support;

/**
 * GeoLite2 databases used by the admin (value: MaxMind edition).
 */
enum GeoDatabase: string
{
    case City = 'GeoLite2-City';
    case Asn = 'GeoLite2-ASN';

    /**
     * Configured path; by default, where "parry:update-geoip" downloads it.
     */
    public function path(): string
    {
        $path = config('parry.ip_origin.'.match ($this) {
            self::City => 'city_database',
            self::Asn => 'asn_database',
        });

        return \is_string($path) && $path !== '' ? $path : storage_path("app/parry/{$this->value}.mmdb");
    }
}
