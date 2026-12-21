<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Server-side template injection (SSTI): expressions evaluated by Twig,
 * Jinja, FreeMarker, Velocity, Thymeleaf, ERB… A plain variable "{{ name }}"
 * (Markdown, Vue) triggers nothing: an operation, an access to an internal
 * object or a directive is required.
 */
final class TemplateInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::TemplateInjection;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        $operand = '[\w.\'"()\[\]]{1,30}';

        return [
            new Signature('SSTI-001', '\{\{\s*'.$operand.'\s*[*+\-/%]\s*'.$operand.'\s*\}\}', 5, description: 'Arithmetic expression {{ … }}'),
            new Signature('SSTI-002', '[$#*@]\{\s*'.$operand.'\s*[*+\-/%]\s*'.$operand.'\s*\}', 5, description: 'Arithmetic expression ${ … } / #{ … }'),
            new Signature('SSTI-003', '<%=?\s*'.$operand.'\s*[*+\-/%]\s*'.$operand.'\s*%>', 5, description: 'ERB / JSP expression'),
            new Signature('SSTI-004', '__(?:class|mro|subclasses|globals|builtins|init|import)__|\b(?:lipsum|cycler|joiner|namespace|self|config|request)\s*\.\s*__|\|\s*attr\s*\(', 5, description: 'Python / Jinja internal object'),
            new Signature('SSTI-005', 'freemarker\.template\.utility|<#assign\b|\?new\s*\(\s*\)|\$\{\s*(?:t\s*\(|java\.lang|runtime\b|""\s*\.getclass)|#set\s*\(\s*\$\w+\s*=|\$class\.inspect|_self\.env\.|\{%\s*(?:import|include|set|macro)\b', 5, description: 'Template engine directive'),
            new Signature('SSTI-006', '\|\s*(?:filter|map|sort|reduce)\s*\(\s*[\'"](?:system|exec|passthru|shell_exec|popen|proc_open)\b|\{\{[^}]{0,60}\|\s*(?:system|exec|passthru)\b', 5, description: 'Twig filter calling a system function'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['{{', '${', '#{', '*{', '@{', '<%', '<#', '__', '{%', '#set', 'freemarker', '$class', '|'];
    }
}
