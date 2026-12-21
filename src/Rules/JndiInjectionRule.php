<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * JNDI injection (Log4Shell, CVE-2021-44228) and Log4j lookups, including
 * obfuscated ones ("${${lower:j}ndi:"). Harmless for a PHP application, but
 * a sure sign of a scanner: blocked to cut the scan short.
 */
final class JndiInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::JndiInjection;
    }

    public function sources(): array
    {
        return TargetSource::all();
    }

    public function signatures(): array
    {
        return [
            new Signature('JNDI-001', '\$\{\s*jndi\s*:', 5, critical: true, description: 'JNDI lookup'),
            new Signature('JNDI-002', '\$\{[^}]{0,40}\$\{\s*(?:lower|upper|env|sys|date|::-|[a-z]{0,10}:-)|\$\{\s*(?:lower|upper)\s*:\s*[jndi]\s*\}|\$\{\s*::-\s*[jndi]\s*\}', 5, critical: true, description: 'Obfuscated Log4j lookup'),
            new Signature('JNDI-003', '\$\{\s*(?:env|sys|java|ctx|main|bundle|docker|k8s|spring|log4j)\s*:\s*[\w.:-]{1,60}\}', 3, description: 'Log4j lookup'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['${'];
    }
}
