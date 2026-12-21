<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Spreadsheet formula injection (CSV injection): a value that Excel or
 * LibreOffice would run when an export of the application is opened.
 *
 * Only formulas that start a program or call a remote address: "+33 6…",
 * "-5 %", "@name" and "=SUM(A1:A3)" trigger nothing.
 */
final class FormulaInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::FormulaInjection;
    }

    public function sources(): array
    {
        return [TargetSource::Query, TargetSource::Body];
    }

    public function signatures(): array
    {
        return [
            new Signature('CSV-001', '^[\'";,\s]{0,5}[=+@-][^|\n]{0,100}\b(?:cmd|msexcel|powershell|mshta|rundll32|regsvr32|certutil|wscript|cscript)(?:\.exe)?[\'"]?\s*\|\s*[\'"/]', 5, description: 'Formula starting a program (DDE)'),
            new Signature('CSV-002', '^[\'";,\s]{0,5}[=+@-][^|\n]{0,100}?\b(?:hyperlink|webservice|importxml|importdata|importhtml|importfeed|importrange)\s*\(', 5, description: 'Formula calling a remote address'),
        ];
    }

    protected function triggerPattern(): string
    {
        return '^[\'";,\s]{0,5}[=+@-]';
    }
}
