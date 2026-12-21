<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;

final class FakeSqlRule extends PatternRule
{
    public function category(): Category
    {
        return Category::SqlInjection;
    }

    public function signatures(): array
    {
        return [
            new Signature('TEST-001', 'union\s+select', 5),
            new Signature('TEST-002', 'sleep\(\d+\)', 3, paranoia: 2),
            new Signature('TEST-003', 'or\s+1=1', 3),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['union', 'sleep', 'or '];
    }
}
