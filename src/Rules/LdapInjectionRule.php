<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * LDAP injection: filter operators "(|(", "(&(", ")(|", directory
 * attributes, matching rules by OID.
 */
final class LdapInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::LdapInjection;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Header];
    }

    public function signatures(): array
    {
        $attributes = 'objectclass|objectcategory|userpassword|unicodepwd|samaccountname|userprincipalname|uid|cn|ou|dc|sn|mail|memberof|givenname|homedirectory|loginshell|gidnumber|uidnumber';

        return [
            new Signature('LDAP-001', '\(\s*[|&!]\s*\(', 5, description: 'LDAP filter operator'),
            new Signature('LDAP-002', '\)\s*\(\s*[|&!]|\*\s*\)\s*\(', 5, description: 'Filter closed and reopened'),
            new Signature('LDAP-003', '\(\s*(?:'.$attributes.')\s*[~<>]?=', 4, description: 'Directory attribute in a filter'),
            new Signature('LDAP-004', '\b(?:'.$attributes.')\s*:\s*(?:\d+(?:\.\d+){3,}|dn)\s*:\s*=', 5, description: 'LDAP matching rule (OID)'),
            new Signature('LDAP-005', '\b(?:'.$attributes.')\s*=\s*\*', 5, description: 'Wildcard filter'),
        ];
    }

    protected function triggerPattern(): string
    {
        return '\(\s*[|&!(]|\)\s*\(|\(\s*\w+\s*[~<>]?=|:\s*=|=\s*\*';
    }
}
