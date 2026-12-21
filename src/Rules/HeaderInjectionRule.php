<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * CRLF / header injection (HTTP response splitting): line break followed
 * by an HTTP header or a status line.
 *
 * Applied to the decoded value. Ordinary multi-line text (textarea)
 * triggers nothing at level 1.
 */
final class HeaderInjectionRule extends PatternRule
{
    /** Line break, including the Unicode variants "嘊" / "嘍" interpreted by some servers. */
    private const NEWLINE = '(?:\r\n?|\n|\xe5\x98[\x8a\x8d])';

    public function category(): Category
    {
        return Category::HeaderInjection;
    }

    public function sources(): array
    {
        return TargetSource::all();
    }

    public function signatures(): array
    {
        $nl = self::NEWLINE;

        return [
            new Signature('CRLF-001', "(?i){$nl}{1,8}+[ \\t]*(?:set-cookie|content-(?:type|length|disposition|security-policy|encoding)|access-control-allow-[a-z-]+|cache-control|x-(?:xss-protection|frame-options|content-type-options|forwarded-[a-z]+|powered-by)|strict-transport-security|transfer-encoding|www-authenticate|proxy-authenticate)[ \\t]*:|{$nl}{1,8}+[ \\t]*(?:location[ \\t]*:[ \\t]*(?:/|[a-z][a-z0-9+.-]*:)|refresh[ \\t]*:[ \\t]*\\d|link[ \\t]*:[ \\t]*<|host[ \\t]*:[ \\t]*[\\w-]+(?:\\.[\\w-]+)+[ \\t]*(?:[:\\r\\n]|$))", 5, description: 'Injected HTTP header'),
            new Signature('CRLF-002', "(?i){$nl}{1,8}+[ \\t]*http/\\d(?:\\.\\d)?[ \\t]+\\d{3}\\b", 5, description: 'Injected HTTP status line'),
            new Signature('CRLF-003', "(?i){$nl}{2,8}+[ \\t]*<(?:html|script|body|svg|img|iframe)\\b", 5, description: 'Injected response body'),
            new Signature('CRLF-005', "(?i){$nl}{1,8}+[ \\t]*(?:rcpt\\s+to\\s*:|mail\\s+from\\s*:|(?:helo|ehlo)\\s+\\S|[a-z]\\d{1,4}\\s+(?:capability|fetch|login|logout|select|examine|uid|store|list)\\b|quit\\s*(?:\\r?\\n|$))", 5, description: 'Injected SMTP / IMAP command'),
            new Signature('CRLF-004', "(?i){$nl}{1,8}+[ \\t]*(?:bcc|cc|to|from|reply-to|subject|mime-version|content-transfer-encoding)[ \\t]*:", 3, paranoia: 2, description: 'Injected e-mail header'),
        ];
    }

    protected function triggerCharacters(): string
    {
        return "\r\n\xe5";
    }

    public function usesDecodedSubject(): bool
    {
        return true;
    }
}
