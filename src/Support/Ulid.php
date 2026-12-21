<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Support;

/**
 * ULID generator (26 characters, Crockford base32, sortable by date),
 * without external dependencies.
 */
final class Ulid
{
    private const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

    /**
     * Generates a new ULID.
     */
    public static function generate(?int $timestampMs = null): string
    {
        $time = $timestampMs ?? (int) floor(microtime(true) * 1000);

        $timePart = '';
        for ($i = 0; $i < 10; $i++) {
            $timePart = self::ALPHABET[$time % 32].$timePart;
            $time = intdiv($time, 32);
        }

        $bytes = random_bytes(10);

        return $timePart.self::encode40(substr($bytes, 0, 5)).self::encode40(substr($bytes, 5, 5));
    }

    /**
     * Whether a string is a valid ULID.
     */
    public static function isValid(string $value): bool
    {
        return preg_match('/^[0-7][0-9A-HJKMNP-TV-Z]{25}$/', $value) === 1;
    }

    /**
     * Encodes 5 bytes (40 bits) into 8 base32 characters.
     */
    private static function encode40(string $bytes): string
    {
        $value = 0;
        for ($i = 0; $i < 5; $i++) {
            $value = ($value << 8) | \ord($bytes[$i]);
        }

        $out = '';
        for ($i = 0; $i < 8; $i++) {
            $out = self::ALPHABET[$value & 31].$out;
            $value >>= 5;
        }

        return $out;
    }
}
