<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;

final class FakeXssRule extends PatternRule
{
    public function category(): Category
    {
        return Category::Xss;
    }

    public function signatures(): array
    {
        return [
            new Signature('TEST-XSS', '<script', 3),
            new Signature('TEST-CRIT', 'javascript:', 1, critical: true),
        ];
    }

    protected function triggerCharacters(): string
    {
        return '<:';
    }
}
