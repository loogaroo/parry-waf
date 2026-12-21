<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * XML External Entity: external or parameter entities, external DTDs,
 * entity expansion (billion laughs), XInclude, XSLT.
 */
final class XxeRule extends PatternRule
{
    public function category(): Category
    {
        return Category::Xxe;
    }

    public function sources(): array
    {
        return [TargetSource::Body, TargetSource::Query, TargetSource::Cookie, TargetSource::Header];
    }

    public function signatures(): array
    {
        return [
            new Signature('XXE-001', '<!entity\s+(?:%\s*)?[\w.:-]+\s+(?:system|public)\b', 5, description: 'External entity'),
            new Signature('XXE-002', '<!entity\s+%', 5, description: 'Parameter entity'),
            new Signature('XXE-003', '<!doctype\s+[\w:.-]+\s+(?:system|public)\s+[\'"]', 5, description: 'External DTD'),
            new Signature('XXE-004', '<!entity\s+[\w.:-]+\s+[\'"](?:[^\'"]{0,20}&[\w.:-]+;){2,}', 5, description: 'Entity expansion (billion laughs)'),
            new Signature('XXE-005', '<xi:include\b|xmlns:xi\s*=\s*[\'"]https?://www\.w3\.org/2001/xinclude', 5, description: 'XInclude'),
            new Signature('XXE-006', '<xsl:[a-z-]+\b[^>]{0,200}(?:document\s*\(|system-property\s*\(|unparsed-text|php:function)', 5, description: 'XSLT injection'),
            new Signature('XXE-008', '<\?xml[^>]{0,100}encoding\s*=\s*[\'"]utf-7|\+adwaiq-', 5, description: 'UTF-7 encoded XML'),
            new Signature('XXE-009', '<\w+:(?:include|import|redefine)\b[^>]{0,200}(?:schemalocation|namespace)\s*=|\bxsi:schemalocation\s*=\s*[\'"][^\'"]{0,200}https?://', 5, description: 'External XML schema inclusion'),
            new Signature('XXE-007', '<!doctype\s+[\w:.-]+\s*\[[^\]]{0,500}<!(?:entity|element|attlist)', 3, description: 'Internal DTD'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['<!', 'xinclude', '<xi:', '<xsl:', 'utf-7', '+adwaiq-', 'schemalocation', ':include', ':import'];
    }
}
