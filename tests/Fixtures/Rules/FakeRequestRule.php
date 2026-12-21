<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\Detection;
use Loogaroo\Parry\Engine\RequestContext;
use Loogaroo\Parry\Rules\Contracts\RequestRule;
use Loogaroo\Parry\Rules\Signature;

final class FakeRequestRule implements RequestRule
{
    public function category(): Category
    {
        return Category::ProtocolAnomaly;
    }

    public function signatures(): array
    {
        return [new Signature('TEST-PROTO', '', 5)];
    }

    public function inspect(RequestContext $context): array
    {
        return $context->method === 'TRACE'
            ? [new Detection('TEST-PROTO', Category::ProtocolAnomaly, 5, 'method', 'TRACE')]
            : [];
    }
}
