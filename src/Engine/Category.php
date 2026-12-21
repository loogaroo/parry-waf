<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Attack categories detected by the rules.
 */
enum Category: string
{
    case SqlInjection = 'sqli';
    case Xss = 'xss';
    case PathTraversal = 'path_traversal';
    case RemoteFileInclusion = 'rfi';
    case CommandInjection = 'command_injection';
    case PhpInjection = 'php_injection';
    case Ssrf = 'ssrf';
    case Xxe = 'xxe';
    case HeaderInjection = 'header_injection';
    case Scanner = 'scanner';
    case SensitivePathProbe = 'sensitive_path';
    case ProtocolAnomaly = 'protocol';
    case TemplateInjection = 'ssti';
    case ServerSideInclude = 'ssi';
    case LdapInjection = 'ldap';
    case NoSqlInjection = 'nosql';
    case JndiInjection = 'jndi';
    case FileUpload = 'file_upload';
    case FormulaInjection = 'formula';
    case TokenForgery = 'token';

    /**
     * Human-readable label (admin, commands).
     */
    public function label(): string
    {
        return match ($this) {
            self::SqlInjection => 'SQL injection',
            self::Xss => 'XSS',
            self::PathTraversal => 'Path traversal / LFI',
            self::RemoteFileInclusion => 'Remote file inclusion',
            self::CommandInjection => 'Command injection',
            self::PhpInjection => 'PHP injection / serialized objects',
            self::Ssrf => 'SSRF',
            self::Xxe => 'XXE',
            self::HeaderInjection => 'CRLF / header injection',
            self::Scanner => 'Vulnerability scanner',
            self::SensitivePathProbe => 'Sensitive file probe',
            self::ProtocolAnomaly => 'Protocol anomaly',
            self::TemplateInjection => 'Template injection (SSTI)',
            self::ServerSideInclude => 'Server-side include (SSI)',
            self::LdapInjection => 'LDAP injection',
            self::NoSqlInjection => 'NoSQL injection',
            self::JndiInjection => 'JNDI injection (Log4Shell)',
            self::FileUpload => 'Dangerous file upload',
            self::FormulaInjection => 'Spreadsheet formula injection',
            self::TokenForgery => 'Forged token (JWT)',
        };
    }
}
