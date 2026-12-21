<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Remote file inclusion (RFI): remote script URL ending with "?", PHP
 * execution wrappers, UNC paths, known shells.
 *
 * An ordinary URL (https://example.com/page) triggers nothing.
 */
final class RemoteFileInclusionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::RemoteFileInclusion;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Header];
    }

    public function signatures(): array
    {
        return [
            new Signature('RFI-001', '^(?:https?|ftps?)://[^\s?]+\.(?:php\d?|phtml|txt|inc|sh|pl|py|cgi|asp|jsp)\?+$', 5, description: 'Remote script followed by "?"'),
            new Signature('RFI-009', '^(?:https?|ftps?)://[^\s?]+\.(?:gif|jpe?g|png)\?+$', 3, description: 'Remote image followed by "?"'),
            new Signature('RFI-002', '^(?:https?|ftps?)://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/[^\s]*\.(?:php\d?|phtml|txt|inc|sh|pl|py|cgi)\b', 5, description: 'Remote script on an IP address'),
            new Signature('RFI-003', '\b(?:data|expect|phar|zip|ogg|rar|glob|ssh2(?:\.\w+)?)://', 5, description: 'PHP inclusion wrapper'),
            new Signature('RFI-004', '(?:https?|ftps?)://\S*\b(?:c99|r57|c100|wso|b374k|webshell|phpshell|shell)\.(?:php\d?|txt)\b', 5, description: 'Known PHP shell'),
            new Signature('RFI-005', '^ftps?://\S+\.(?:php\d?|phtml|txt|inc)\b', 5, description: 'Remote script over FTP'),
            new Signature('RFI-006', '^\\\\\\\\[a-z0-9.-]+\\\\[^\s]+', 5, description: 'UNC path'),
            new Signature('RFI-007', '(?:pastebin\.com/raw|raw\.githubusercontent\.com|gist\.githubusercontent\.com|transfer\.sh)/', 3, description: 'Raw remote code'),
            new Signature('RFI-008', '^(?:https?|ftps?)://[^\s?#]+\.(?:txt|inc)$', 3, paranoia: 2, description: 'Remote text file'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['://', '\\\\'];
    }
}
