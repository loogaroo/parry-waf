<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Logging;

/**
 * Redaction of sensitive data before logging: values whose key is
 * sensitive (password, token, secret…), payment card numbers (validated
 * with the Luhn algorithm), control characters.
 */
final class Redactor
{
    public const MASK = '[redacted]';

    /** @var list<string> */
    private readonly array $keys;

    /**
     * @param  list<string>  $keys  Sensitive key fragments (case-insensitive substring match).
     */
    public function __construct(array $keys)
    {
        $this->keys = array_values(array_filter(array_map(static fn (string $k): string => strtolower(trim($k)), $keys), static fn (string $k): bool => $k !== ''));
    }

    /**
     * Whether the target ("body.user.password", "header.authorization")
     * holds sensitive data.
     */
    public function isSensitive(string $target): bool
    {
        if ($this->keys === []) {
            return false;
        }

        foreach (explode('.', strtolower($target)) as $segment) {
            foreach ($this->keys as $key) {
                if (str_contains($segment, $key)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Redacts a value according to its target, truncates it and neutralizes card numbers.
     */
    public function excerpt(string $target, string $value, int $maxLength = 200): string
    {
        if ($value === '') {
            return '';
        }

        if ($this->isSensitive($target)) {
            return self::MASK;
        }

        return $this->clean($this->maskCards($value), $maxLength);
    }

    /**
     * Truncates a string (in characters) and replaces control characters
     * with their visible escaped form ("\n", "\x00").
     */
    public function clean(string $value, int $maxLength = 500): string
    {
        if (! mb_check_encoding($value, 'UTF-8')) {
            $value = mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        }

        if (mb_strlen($value) > $maxLength) {
            $value = mb_substr($value, 0, $maxLength).'…';
        }

        return (string) preg_replace_callback('/[\x00-\x1f\x7f]/', static fn (array $m): string => match ($m[0]) {
            "\n" => '\n',
            "\r" => '\r',
            "\t" => '\t',
            default => \sprintf('\x%02x', \ord($m[0])),
        }, $value);
    }

    /**
     * Replaces payment card numbers (13 to 19 digits, space or dash
     * separators, valid Luhn checksum).
     */
    public function maskCards(string $value): string
    {
        if (preg_match('/\d{4}/', $value) !== 1) {
            return $value;
        }

        return (string) preg_replace_callback('/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/', static function (array $m): string {
            $digits = (string) preg_replace('/\D/', '', $m[0]);

            return self::luhn($digits) ? '[card]' : $m[0];
        }, $value);
    }

    /**
     * Checks the Luhn checksum.
     */
    private static function luhn(string $digits): bool
    {
        $length = \strlen($digits);
        if ($length < 13 || $length > 19) {
            return false;
        }

        $sum = 0;
        for ($i = 0; $i < $length; $i++) {
            $digit = (int) $digits[$length - 1 - $i];
            if ($i % 2 === 1) {
                $digit *= 2;
                if ($digit > 9) {
                    $digit -= 9;
                }
            }
            $sum += $digit;
        }

        return $sum % 10 === 0;
    }
}
