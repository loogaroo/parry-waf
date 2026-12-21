<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Path traversal and local file inclusion (LFI): "../" sequences
 * (including encoded or overlong UTF-8 ones), sensitive system files, PHP
 * reading wrappers.
 *
 * A single "../" (relative Markdown link) triggers nothing at
 * level 1.
 */
final class PathTraversalRule extends PatternRule
{
    /** Dot, including overlong UTF-8 (%c0%ae). */
    private const DOT = '(?:\.|\xc0\xae)';

    /** Path separator: "/", "\" or their overlong UTF-8 form. */
    private const SEP = '(?:[\\\\/]|\xc0\xaf|\xc1\x9c)';

    public function category(): Category
    {
        return Category::PathTraversal;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        $dot = self::DOT;
        $sep = self::SEP;

        return [
            new Signature('LFI-001', "(?:{$dot}{2,}{$sep}+){2,}", 5, description: 'Multiple directory traversals'),
            new Signature('LFI-002', "(?:^|{$sep}|[=:'\"\\s]|{$dot}{2})(?:etc{$sep}(?:passwd|shadow|group|hosts|issue|crontab|sudoers|apache2|nginx|httpd|mysql)\\b|proc{$sep}(?:self|\\d+){$sep}(?:environ|cmdline|fd|maps|status|mem)\\b|(?:boot|win|system)\\.ini\\b|windows{$sep}(?:system32|win\\.ini)|\\.ssh{$sep}(?:id_[a-z0-9]+|authorized_keys|known_hosts)|var{$sep}log{$sep}|\\.htpasswd\\b|wp-config\\.php\\b)", 5, description: 'Sensitive system file'),
            new Signature('LFI-003', 'php://(?:filter|input|fd|memory|temp|stdin)\b', 5, description: 'php:// wrapper'),
            new Signature('LFI-004', "(?:^|{$sep})(?:\\.env|\\.git{$sep}(?:config|head)|storage{$sep}logs{$sep}[\\w.-]+\\.log)\\b", 5, description: 'Sensitive application file'),
            new Signature('LFI-006', '\\\\\\\\[\w.:\[\]-]+\\\\[a-z]\$\\\\|\bntuser\.dat\b|\\\\windows\\\\(?:system32|win\.ini)|\bc\$\\\\', 5, description: 'Windows administrative share / UNC'),
            new Signature('LFI-007', 'boot\.ini\b|etc\S{1,12}?passwd\b|windows\S{1,12}?system32\b', 5, description: 'System file behind a disguised separator'),
            new Signature('LFI-005', "(?:^|{$sep}|[=\\s]){$dot}{2}{$sep}", 2, paranoia: 2, description: 'Single directory traversal'),
        ];
    }

    protected function triggerCharacters(): string
    {
        return "/\\\xc0\xc1";
    }

    /**
     * A lone "." (every sentence has one) is not enough.
     */
    protected function triggerKeywords(): array
    {
        return ['..', '.env', '.git', '.htpasswd', '.ini', 'passwd', 'system32', 'ntuser', '$\\'];
    }
}
