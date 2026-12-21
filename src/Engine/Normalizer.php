<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use Normalizer as IntlNormalizer;

/**
 * Anti-evasion normalization of inspected values.
 *
 * Deux niveaux :
 *  - decode()    : bounded recursive URL-decode (3 passes) and removal of
 *                  null bytes, case and line breaks preserved;
 *  - normalize() : decode() + HTML entities, Unicode NFKC normalization (if
 *                  ext-intl), lowercase, SQL comments, whitespace
 *                  compression.
 *
 * Results are memoized (bounded memory): a given value is only
 * normalized once.
 */
final class Normalizer
{
    private const MAX_DECODE_PASSES = 3;

    private const MEMO_LIMIT = 2048;

    /** Only short values are memoized (only they repeat in practice). */
    private const MEMO_MAX_LENGTH = 512;

    /** @var array<string, string> */
    private array $decoded = [];

    /** @var array<string, string> */
    private array $normalized = [];

    private readonly bool $unicode;

    public function __construct(?bool $unicode = null)
    {
        $this->unicode = $unicode ?? class_exists(IntlNormalizer::class);
    }

    /**
     * Whether Unicode normalization (ext-intl) is active.
     */
    public function usesUnicodeNormalization(): bool
    {
        return $this->unicode;
    }

    /**
     * Decodes the value (bounded URL-decode, null bytes removed).
     */
    public function decode(string $value): string
    {
        if (isset($this->decoded[$value])) {
            return $this->decoded[$value];
        }

        $trace = [];
        $result = $this->runDecode($value, false, $trace);

        if (\strlen($value) > self::MEMO_MAX_LENGTH) {
            return $result;
        }

        if (\count($this->decoded) >= self::MEMO_LIMIT) {
            $this->decoded = [];
        }

        return $this->decoded[$value] = $result;
    }

    /**
     * Fully normalizes the value.
     */
    public function normalize(string $value): string
    {
        if (isset($this->normalized[$value])) {
            return $this->normalized[$value];
        }

        $trace = [];
        $result = $this->runNormalize($this->decode($value), false, $trace);

        if (\strlen($value) > self::MEMO_MAX_LENGTH) {
            return $result;
        }

        if (\count($this->normalized) >= self::MEMO_LIMIT) {
            $this->normalized = [];
        }

        return $this->normalized[$value] = $result;
    }

    /**
     * Normalization steps (payload tester): only the steps that change the
     * value are listed.
     *
     * @return list<array{label: string, value: string}>
     */
    public function trace(string $value): array
    {
        $trace = [];
        $this->runNormalize($this->runDecode($value, true, $trace), true, $trace);

        return $trace;
    }

    /**
     * @param  list<array{label: string, value: string}>  $trace  Steps recorded when $record is true.
     */
    private function runDecode(string $value, bool $record, array &$trace): string
    {
        $result = $value;

        for ($pass = 0; $pass < self::MAX_DECODE_PASSES && str_contains($result, '%'); $pass++) {
            $next = urldecode($result);
            if ($next === $result) {
                break;
            }
            $result = $next;
            if ($record) {
                $trace[] = ['label' => 'URL decoding (pass '.($pass + 1).')', 'value' => $result];
            }
        }

        if (str_contains($result, "\0")) {
            $result = str_replace("\0", '', $result);
            if ($record) {
                $trace[] = ['label' => 'Null bytes removed', 'value' => $result];
            }
        }

        return $result;
    }

    /**
     * @param  list<array{label: string, value: string}>  $trace  Steps recorded when $record is true.
     */
    private function runNormalize(string $result, bool $record, array &$trace): string
    {
        if (str_contains($result, '&')) {
            $before = $result;
            // Numeric entities without a semicolon ("j&#X41vascript"): decoded by browsers, not by PHP.
            if (str_contains($result, '&#')) {
                $result = (string) preg_replace_callback('/&#x([0-9a-f]{1,6})(?![0-9a-f;])|&#(\d{1,7})(?![\d;])/i', static function (array $m): string {
                    $code = $m[2] !== null ? (int) $m[2] : (int) hexdec((string) $m[1]);

                    return $code > 0 && $code <= 0x10FFFF ? (string) mb_chr($code, 'UTF-8') : '';
                }, $result, -1, $count, PREG_UNMATCHED_AS_NULL);
            }
            $result = html_entity_decode($result, ENT_QUOTES | ENT_HTML5 | ENT_SUBSTITUTE, 'UTF-8');
            // A double-encoded value ("&amp;lt;") is decoded a second time.
            if (str_contains($result, '&')) {
                $result = html_entity_decode($result, ENT_QUOTES | ENT_HTML5 | ENT_SUBSTITUTE, 'UTF-8');
            }
            // Decoding may reveal new null bytes ("&#0;").
            $result = str_replace("\0", '', $result);
            if ($record && $result !== $before) {
                $trace[] = ['label' => 'HTML entities decoded', 'value' => $result];
            }
        }

        if ($this->unicode && preg_match('/[^\x00-\x7F]/', $result) === 1) {
            $nfkc = IntlNormalizer::normalize($result, IntlNormalizer::FORM_KC);
            if (\is_string($nfkc)) {
                if ($record && $nfkc !== $result) {
                    $trace[] = ['label' => 'Normalisation Unicode (NFKC)', 'value' => $nfkc];
                }
                $result = $nfkc;
            }
        }

        $lower = strtolower($result);
        if ($record && $lower !== $result) {
            $trace[] = ['label' => 'Lowercase', 'value' => $lower];
        }
        $result = $lower;

        $before = $result;

        if (str_contains($result, '/*') && str_contains($result, '*/')) {
            // MySQL executable comments "/*!50000union*/": the content is kept.
            $result = (string) preg_replace('~/\*!\d{0,6}(.{0,500}?)\*/~s', ' $1 ', $result);
            // Inline SQL comments "union/*x*/select": removed. An unclosed
            // "/*" ("glob://*.php") is left intact.
            $result = (string) preg_replace('~/\*.{0,500}?\*/~s', ' ', $result);
        }

        if (str_contains($result, '--') || str_contains($result, '#')) {
            // End-of-line comments followed by more content ("union--x\nselect"):
            // they are used to split keywords. A trailing comment
            // ("admin'--") is kept, it is a signal in itself.
            $result = (string) preg_replace('~(?:--|#)[^\n]{0,200}\n~', ' ', $result);
        }

        if ($record && $result !== $before) {
            $trace[] = ['label' => 'SQL comments removed', 'value' => $result];
        }

        $before = $result;

        // Whitespace compression, only when needed (most values do not need it).
        if (strpbrk($result, "\t\n\r\x0B\f") !== false || str_contains($result, '  ')) {
            $result = (string) preg_replace('/[\s\x0B]+/', ' ', $result);
        }

        if ($result !== '' && ($result[0] === ' ' || $result[-1] === ' ')) {
            $result = trim($result);
        }

        if ($record && $result !== $before) {
            $trace[] = ['label' => 'Whitespace compressed', 'value' => $result];
        }

        return $result;
    }

    /**
     * Clears memoized results.
     */
    public function flush(): void
    {
        $this->decoded = [];
        $this->normalized = [];
    }
}
