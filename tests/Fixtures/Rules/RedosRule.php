<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;

/** Rule deliberately vulnerable to ReDoS, to test PCRE error handling. */
final class RedosRule extends PatternRule
{
    public function category(): Category
    {
        return Category::CommandInjection;
    }

    public function signatures(): array
    {
        return [new Signature('TEST-REDOS', '^(a+)+$', 1)];
    }

    protected function triggerKeywords(): array
    {
        return ['aaaa'];
    }
}
