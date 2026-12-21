<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * PHP code and serialized object injection (gadget chains): PHP tags,
 * "O:n:" objects, execution functions, superglobals.
 */
final class PhpInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::PhpInjection;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Header];
    }

    private const EXEC = 'eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function|call_user_func(?:_array)?|file_put_contents|fsockopen|pfsockopen|unserialize|include(?:_once)?|require(?:_once)?';

    private const FUNCTIONS = 'base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode|phpinfo|getenv|get_defined_vars|ini_set|set_time_limit|ignore_user_abort|chr|preg_replace';

    public function signatures(): array
    {
        $exec = self::EXEC;

        return [
            new Signature('PHP-001', '<\?(?:php\b|=|\s)', 5, description: 'PHP tag'),
            new Signature('PHP-002', '(?:^|[;{}(\s])[oc]:[+]?\d+:"[a-z0-9_\\\\]+":\d+:\{', 5, critical: true, description: 'Serialized PHP object'),
            new Signature('PHP-003', "\\b(?:{$exec})(?:\\((?!\\s*if\\s*:)|\\s+\\(\\s*['\"\$])", 5, description: 'PHP execution function'),
            new Signature('PHP-004', '\$_(?:get|post|request|cookie|server|files|env|session)\s*\[|\$\{\s*@?\s*(?:eval|system|assert|print|echo|exec|passthru|shell_exec|phpinfo|md5|base64_decode|file_get_contents|file_put_contents|include|require)\s*\(', 5, description: 'PHP superglobal or expression'),
            new Signature('PHP-005', '\b(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(', 3, description: 'PHP deobfuscation'),
            new Signature('PHP-006', '\b(?:phpinfo|getenv|get_defined_vars|ini_set|set_time_limit|ignore_user_abort|chr)\s*\(\s*\)|\bphpinfo\s*\(', 3, description: 'Sensitive PHP function'),
            new Signature('PHP-007', '\bpreg_replace\s*\(\s*[\'"](?<delim>.).{0,100}\k<delim>[a-z]*e[a-z]*[\'"]', 5, description: 'preg_replace with /e modifier'),
            new Signature('PHP-009', '!!(?:python/(?:object|name|module)|javax\.script|java\.|ruby/(?:object|hash))|tag:yaml\.org,2002:(?:python|java|ruby)', 5, description: 'YAML deserialization'),
            new Signature('PHP-008', '(?:^|[;{(\s])a:\d+:\{(?:[is]:\d+(?::"[^"]{0,100}")?;){1,4}', 3, paranoia: 2, description: 'Serialized PHP array'),
        ];
    }

    /**
     * PHP tag, superglobal, serialized object or array, call to a sensitive
     * function. A lone ":" or "(" is not enough.
     */
    protected function triggerPattern(): string
    {
        return '<\\?|!!|yaml\\.org|\\$[_{]|[oca]:[+]?\\d+:|\\b(?:'.self::EXEC.'|'.self::FUNCTIONS.')\\s*\\(';
    }
}
