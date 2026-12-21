<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Ip;

/**
 * Matches an IP (IPv4 or IPv6) against a list of addresses and CIDR
 * ranges, compiled once into a binary representation.
 *
 * IPv4-mapped IPv6 addresses ("::ffff:192.0.2.1") are treated as IPv4
 * addresses.
 */
final class IpMatcher
{
    /** @var array<string, true> Exact addresses (binary). */
    private array $exact = [];

    /** @var list<array{0: string, 1: int}> Ranges: binary network and prefix length. */
    private array $ranges = [];

    /** @var list<string> Entries ignored because invalid. */
    private array $invalid = [];

    /**
     * @param  iterable<mixed>  $entries
     */
    public function __construct(iterable $entries)
    {
        foreach ($entries as $entry) {
            if (! \is_string($entry) || trim($entry) === '') {
                continue;
            }

            $entry = trim($entry);
            $slash = strpos($entry, '/');
            $address = $slash === false ? $entry : substr($entry, 0, $slash);
            $prefix = $slash === false ? null : substr($entry, $slash + 1);
            $binary = self::toBinary($address);

            if ($binary === null) {
                $this->invalid[] = $entry;

                continue;
            }

            $bits = \strlen($binary) * 8;

            if ($prefix === null) {
                $this->exact[$binary] = true;

                continue;
            }

            // Mapped IPv4 ("::ffff:10.0.0.0/104"): prefix expressed over 128 bits, brought back to 32.
            $mapped = $bits === 32 && str_contains($address, ':');

            if (! ctype_digit($prefix) || (int) $prefix > ($mapped ? 128 : $bits)) {
                $this->invalid[] = $entry;

                continue;
            }

            $length = $mapped ? max(0, (int) $prefix - 96) : (int) $prefix;

            if ($length === $bits) {
                $this->exact[$binary] = true;

                continue;
            }

            $this->ranges[] = [self::mask($binary, $length), $length];
        }
    }

    /**
     * Whether the IP belongs to the list.
     */
    public function matches(?string $ip): bool
    {
        if ($ip === null || $ip === '' || ($this->exact === [] && $this->ranges === [])) {
            return false;
        }

        $binary = self::toBinary($ip);
        if ($binary === null) {
            return false;
        }

        if (isset($this->exact[$binary])) {
            return true;
        }

        foreach ($this->ranges as [$network, $length]) {
            if (\strlen($network) === \strlen($binary) && self::mask($binary, $length) === $network) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether the list is empty.
     */
    public function isEmpty(): bool
    {
        return $this->exact === [] && $this->ranges === [];
    }

    /**
     * Invalid entries ignored (reported by parry:status).
     *
     * @return list<string>
     */
    public function invalidEntries(): array
    {
        return $this->invalid;
    }

    /**
     * Normalizes an IP (canonical form, mapped IPv4 brought back to IPv4); null when invalid.
     */
    public static function normalize(string $ip): ?string
    {
        $binary = self::toBinary($ip);

        if ($binary === null) {
            return null;
        }

        $text = inet_ntop($binary);

        return $text === false ? null : $text;
    }

    /**
     * Subject of a ban or counter: the exact address for an IPv4, the
     * "prefix/length" network for an IPv6 (an attacker usually controls a
     * whole /64). Also accepts an IPv6 range whose length is exactly
     * $ipv6Prefix. Null when the input is invalid.
     */
    public static function subject(string $input, int $ipv6Prefix = 64): ?string
    {
        $input = trim($input);
        $length = null;

        if (str_contains($input, '/')) {
            [$input, $suffix] = explode('/', $input, 2);
            if (! ctype_digit($suffix)) {
                return null;
            }
            $length = (int) $suffix;
        }

        $binary = self::toBinary($input);
        if ($binary === null) {
            return null;
        }

        if (\strlen($binary) === 4) {
            // IPv4: no dynamic range (ranges belong in the blocklist).
            return $length === null || $length === 32 ? (string) inet_ntop($binary) : null;
        }

        if ($length !== null && $length !== $ipv6Prefix) {
            return null;
        }

        if ($ipv6Prefix >= 128) {
            return (string) inet_ntop($binary);
        }

        return inet_ntop(self::mask($binary, $ipv6Prefix)).'/'.$ipv6Prefix;
    }

    /**
     * Binary representation (4 or 16 bytes); null when the address is invalid.
     */
    private static function toBinary(string $ip): ?string
    {
        $ip = trim($ip, " \t[]");

        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $binary = inet_pton($ip);
        if ($binary === false) {
            return null;
        }

        // IPv4 mapped into IPv6: ::ffff:a.b.c.d
        if (\strlen($binary) === 16 && str_starts_with($binary, str_repeat("\0", 10)."\xff\xff")) {
            return substr($binary, 12);
        }

        return $binary;
    }

    /**
     * Applies a $length-bit mask to a binary address.
     */
    private static function mask(string $binary, int $length): string
    {
        $bytes = intdiv($length, 8);
        $bits = $length % 8;
        $result = substr($binary, 0, $bytes);

        if ($bits > 0) {
            $result .= \chr(\ord($binary[$bytes]) & (0xFF << (8 - $bits)) & 0xFF);
            $bytes++;
        }

        return str_pad($result, \strlen($binary), "\0");
    }
}
