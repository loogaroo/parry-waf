<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Cross-site scripting: script tags, event handlers, javascript:/data:
 * URIs, dangerous tags, JavaScript sinks.
 *
 * Legitimate HTML content (rich text editor) must go through a parameter
 * exclusion on the "xss" category.
 */
final class XssRule extends PatternRule
{
    public function category(): Category
    {
        return Category::Xss;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        return [
            new Signature('XSS-001', '<\s*/?\s*script\b', 5, description: 'Script tag'),
            new Signature('XSS-002', '<[a-z][^>]{0,200}?[\s/"\'`]on[a-z]{3,25}\s*=', 5, description: 'Event handler in a tag'),
            new Signature('XSS-003', '(?:^|[^a-z])(?:j\s?a\s?v\s?a|v\s?b|l\s?i\s?v\s?e)\s?s\s?c\s?r\s?i\s?p\s?t:(?!\s*(?:void\s*\(\s*(?:0|null)?\s*\)|\(void\)|(?=;))\s*;?\s*(?:$|["\'}\]\\\\]|&(?:amp;)?[\w.]+=))(?!\d+\.\d)[^\n]{0,100}?[(=.`\'"\[;]', 5, description: 'javascript: / vbscript: URI'),
            new Signature('XSS-004', '<\s*(?:iframe|frame|frameset|object|embed|applet|meta|base|link|form|svg|math|isindex|xml|import|style)\b', 3, description: 'Dangerous tag'),
            new Signature('XSS-005', '\b(?:alert|prompt|confirm|eval)\s*(?:\(|`)|\bdocument\s*\.\s*(?:cookie|domain|write|location)\b|\bwindow\s*\.\s*location\b|\.innerhtml\s*=|\bstring\s*\.\s*fromcharcode\b|\bconstructor\s*\.\s*constructor\b|\bsettimeout\s*\(\s*[\'"`]', 3, description: 'JavaScript sink'),
            new Signature('XSS-006', '\bdata:\s*(?:text/html|text/javascript|application/(?:x-)?javascript|image/svg\+xml)\s*[;,]', 5, description: 'Executable data: URI'),
            new Signature('XSS-007', '[\'"`]\s*>\s*<\s*[a-z/!]', 3, description: 'HTML attribute breakout'),
            new Signature('XSS-008', '<[a-z][^>]{0,200}?\s(?:srcdoc|formaction)\s*=', 5, description: 'srcdoc / formaction attribute'),
            new Signature('XSS-009', '<[a-z][^>]{0,200}?\sstyle\s*=[^>]{0,200}?(?:expression\s*\(|javascript:|-moz-binding|behavior\s*:)', 5, description: 'Executable CSS'),
            new Signature('XSS-010', '\{\{[^}]{0,100}(?:constructor|\$on|\$eval|_c\.|\$emit)', 5, description: 'Client-side template injection'),
            new Signature('XSS-013', '[\'"`][\s/+]*on[a-z]{3,25}\s*=\s*\S', 5, description: 'Injected event attribute'),
            new Signature('XSS-014', '[\'"`]\s*\)*\s*[-+*/;|&,^]\s*(?:alert|prompt|confirm|eval|print)\s*(?:\?\.)?\s*[(`]|\b(?:alert|prompt|confirm|eval)\s*(?:\?\.)?\s*\.\s*(?:call|apply|bind)\s*\(|\b(?:alert|prompt|confirm)\s*\?\.\s*\(|\bdocument\s*(?:\?\.\s*|\.\s*|\[\s*[\'"`])(?:cookie|domain)\b|\(\s*(?:alert|prompt|confirm|eval)\s*\)\s*[(`]|\b_c\s*\.\s*constructor\b|\bconstructor\s*\(\s*[\'"`]', 5, description: 'JavaScript execution (string breakout, indirect call, cookie)'),
            new Signature('XSS-015', '(?:^|[\s/+])on[a-z]{3,25}\s*=\s*[\'"`]?\s*[\w$.\[\]]{1,40}\s*(?:\?\.)?\s*[(`]', 5, description: 'Event handler calling a function'),
            new Signature('XSS-011', '<\s*[a-z]+[^>]{0,200}?\s(?:href|src|action|data|xlink:href)\s*=\s*[\'"`]?\s*(?:data|vbscript):', 4, paranoia: 2, description: 'Suspicious URL attribute'),
            new Signature('XSS-012', '\bexpression\s*\(|\burl\s*\(\s*[\'"`]?\s*javascript:', 3, paranoia: 2, description: 'CSS expression'),
        ];
    }

    protected function triggerCharacters(): string
    {
        return '<{';
    }

    /**
     * "t:" covers javascript:, vbscript: and livescript:, including when
     * spaced letter by letter ("j a v a s c r i p t:").
     */
    protected function triggerKeywords(): array
    {
        return ['t:', 'data:', 'alert', 'prompt', 'confirm', 'eval', 'print', 'document', 'window', 'fromcharcode', 'expression', 'constructor', 'on'];
    }
}
