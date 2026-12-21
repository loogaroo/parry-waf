<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;
use RuntimeException;

final class ThrowingRule extends PatternRule
{
    public function category(): Category
    {
        return Category::PhpInjection;
    }

    public function signatures(): array
    {
        return [new Signature('TEST-BOOM', 'boom', 1)];
    }

    public function mayMatch(string $subject): bool
    {
        if (str_contains($subject, 'boom')) {
            throw new RuntimeException('Internal WAF failure');
        }

        return false;
    }
}
