<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules\Contracts;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\Detection;
use Loogaroo\Parry\Engine\RequestContext;
use Loogaroo\Parry\Rules\Signature;

/**
 * Rule applied once to the whole request (method, sizes, number of
 * parameters…), before the value rules.
 */
interface RequestRule
{
    /**
     * Attack category covered by the rule.
     */
    public function category(): Category;

    /**
     * Signatures of the rule (the pattern may be empty: the logic lives in inspect()).
     *
     * @return list<Signature>
     */
    public function signatures(): array;

    /**
     * Inspects the request. Only detections whose id is active (paranoia,
     * disabled rules) are kept by the engine.
     *
     * @return list<Detection>
     */
    public function inspect(RequestContext $context): array;
}
