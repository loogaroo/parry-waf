<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\Signature;

final class FakeCrlfRule extends PatternRule
{
    public function category(): Category
    {
        return Category::HeaderInjection;
    }

    public function sources(): array
    {
        return TargetSource::all();
    }

    public function signatures(): array
    {
        return [new Signature('TEST-CRLF', '(?i)\r\n[a-z-]+:', 5)];
    }

    protected function triggerCharacters(): string
    {
        return "\r\n";
    }

    public function usesDecodedSubject(): bool
    {
        return true;
    }
}
