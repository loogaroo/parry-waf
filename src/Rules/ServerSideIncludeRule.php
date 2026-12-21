<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Server-side includes: "<!--#exec", "<!--#include"… directives
 * interpreted by some web servers (Apache mod_include, nginx ssi).
 */
final class ServerSideIncludeRule extends PatternRule
{
    public function category(): Category
    {
        return Category::ServerSideInclude;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        return [
            new Signature('SSI-001', '<!--\s*#\s*(?:exec|include|echo|config|set|printenv|fsize|flastmod|if|elif)\b', 5, description: 'SSI directive'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['<!--'];
    }
}
