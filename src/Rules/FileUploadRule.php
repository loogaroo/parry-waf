<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Upload of a file that the server could execute, or that changes its
 * configuration. Only the original name is inspected, never the content.
 */
final class FileUploadRule extends PatternRule
{
    private const SCRIPTS = 'php\d?|phtml?|pht|phar|aspx?|ashx|asmx|jspx?|cfm';

    public function category(): Category
    {
        return Category::FileUpload;
    }

    public function sources(): array
    {
        return [TargetSource::File];
    }

    public function signatures(): array
    {
        return [
            new Signature('UPLOAD-001', '\.(?:'.self::SCRIPTS.'|phps|shtml|cgi|fcgi)[\s.]*(?:::\$data)?$', 5, description: 'Executable file'),
            new Signature('UPLOAD-002', '\.(?:'.self::SCRIPTS.')[\s;:]*\.[a-z0-9]{1,10}$', 5, description: 'Executable file with a double extension'),
            new Signature('UPLOAD-003', '^(?:\.htaccess|\.htpasswd|\.user\.ini|php\.ini|web\.config)$', 5, description: 'Server configuration file'),
        ];
    }

    protected function triggerCharacters(): string
    {
        return '.';
    }
}
