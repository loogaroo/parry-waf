<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * System command injection: shell separator followed by a characteristic
 * command, command substitution, reverse shells, Shellshock.
 *
 * Applied to the decoded value (line breaks kept: "%0a" is a command
 * separator). A ";", "&" or "|" in ordinary text triggers nothing.
 */
final class CommandInjectionRule extends PatternRule
{
    private const COMMANDS = 'cat\s+[/~.$]|ls(?:\s+-[a-z]+|\s+/|\s*$)|id\s*(?:$|[;|#`)]|&(?![a-z]))|dir\s+[a-z]:\\\\|whoami\b|uname\s+-[a-z]|wget\s|curl\s|nc\s+-|ncat\b|netcat\b|bash\s+-[ic]|(?:ba|z|da|k)?sh\s+-c\b|python[23]?\s+-c\b|perl\s+-e\b|ruby\s+-e\b|php\s+-r\b|nslookup\s|ping\s+-[nc]\b|telnet\s|chmod\s+[+0-7]|rm\s+-[rf]|ifconfig\b|ipconfig\b|netstat\b|net\s+(?:user|localgroup)\b|cmd(?:\.exe)?\s+/c\b|powershell\b|certutil\b|bitsadmin\b|base64\s+-d\b|sleep\s+\d+\s*(?:$|[;&|#`])|printenv\b|systeminfo\b|tasklist\b|busybox\b|getent\b|set\s+/a\b|nslookup\b|dig\s|host\s+-|whoami|net\s+view\b|reg\s+query\b|wmic\b|/(?:usr/)?s?bin/\w+';

    public function category(): Category
    {
        return Category::CommandInjection;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        $commands = self::COMMANDS;

        return [
            new Signature('CMD-001', "(?i)(?:[;&|`\\n\\r]|\\$\\()\\s*(?:{$commands})", 5, description: 'Shell separator followed by a command'),
            new Signature('CMD-002', '(?i)\$\(\s*(?:cat|ls|id|whoami|uname|wget|curl|sleep|nc|bash|sh|echo|printf|base64|ping)\b|`\s*(?:cat|ls|id|whoami|uname|wget|curl|sleep|nc|bash|sh|ping)\b[^`]{0,100}`|[(.]\s*`\s*(?:echo|printf|type|dir)\b', 5, description: 'Command substitution'),
            new Signature('CMD-003', '(?i)\$\{?ifs\b|\{\s*(?:cat|ls|wget|curl|nc|ping),', 5, description: '$IFS / brace expansion evasion'),
            new Signature('CMD-004', '(?i)/dev/(?:tcp|udp)/|\bmkfifo\s|\bbash\s+-i\s*>&|\bnc\s+(?:-[a-z]+\s+)*(?:\d{1,3}\.){3}\d{1,3}\s+\d+', 5, description: 'Reverse shell'),
            new Signature('CMD-005', '\(\s*\)\s*\{\s*[^}]{0,20};\s*\}\s*;|^\s*\(\)\s*\{', 5, critical: true, description: 'Shellshock'),
            new Signature('CMD-006', '(?i)(?:^|[\s\'"`(])(?:/bin/(?:ba|z|da|k|c)?sh|/usr/bin/(?:env|perl|python[23]?))\b', 5, description: 'System interpreter'),
            new Signature('CMD-007', '(?i)\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand|nop|noprofile|w|windowstyle|c|command|ep|exec)\b', 5, description: 'PowerShell'),
            new Signature('CMD-009', '(?i)--(?:exec|upload-pack|receive-pack|output|config)\s*=\s*(?:`|\$\(|[\'"]?[/\w])', 5, description: 'Command option injection'),
            new Signature('CMD-008', '(?i)[;&|`]\s*[a-z]{2,10}(?:\s|$)', 2, paranoia: 3, description: 'Shell separator followed by a word'),
        ];
    }

    protected function triggerCharacters(): string
    {
        return ";&|`\$\n\r";
    }

    protected function triggerKeywords(): array
    {
        return ['/bin/', '/usr/bin/', '/dev/', 'mkfifo', 'bash', 'powershell', 'nc ', '() {', '(){', '--exec'];
    }

    public function usesDecodedSubject(): bool
    {
        return true;
    }
}
