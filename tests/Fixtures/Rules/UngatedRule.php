<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;

/** Rule without any prefilter: every value must be evaluated. */
final class UngatedRule extends PatternRule
{
    public function category(): Category
    {
        return Category::PhpInjection;
    }

    public function signatures(): array
    {
        return [new Signature('TEST-UNGATED', 'zorglub', 5)];
    }
}
