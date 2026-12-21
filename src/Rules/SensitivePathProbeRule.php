<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * Sensitive file probes: hidden files (.env, .git…), administration tools
 * (phpMyAdmin, Adminer), CMSs absent from a Laravel application
 * (WordPress…), backups and dumps, dependency files, known exploit entry
 * points.
 *
 * Only applies to the request path.
 */
final class SensitivePathProbeRule extends PatternRule
{
    /**
     * Laravel debugging and monitoring tools: package class → its own
     * addresses. A tool that is installed is never reported.
     */
    private const DEBUG_TOOLS = [
        'Laravel\\Telescope\\Telescope' => 'telescope/(?:telescope-api|requests|exceptions|queries|logs)',
        'Laravel\\Horizon\\Horizon' => 'horizon/(?:api|dashboard)',
        'Barryvdh\\Debugbar\\ServiceProvider' => '_debugbar',
        'Fruitcake\\LaravelDebugbar\\ServiceProvider' => '_debugbar',
        'Clockwork\\Support\\Laravel\\ClockworkServiceProvider' => '__clockwork|clockwork/app',
        'Spatie\\LaravelIgnition\\IgnitionServiceProvider' => '_ignition/(?:health-check|update-config|share-report|scripts|styles)',
    ];

    private readonly string $debugTools;

    /**
     * @param  (\Closure(string): bool)|null  $installed  Tells whether a class exists (defaults to class_exists()).
     */
    public function __construct(?\Closure $installed = null)
    {
        $installed ??= static fn (string $class): bool => class_exists($class);
        $present = array_intersect_key(self::DEBUG_TOOLS, array_filter(array_combine(array_keys(self::DEBUG_TOOLS), array_map($installed, array_keys(self::DEBUG_TOOLS)))));

        $this->debugTools = implode('|', array_unique(array_diff(self::DEBUG_TOOLS, $present)));
    }

    public function category(): Category
    {
        return Category::SensitivePathProbe;
    }

    public function sources(): array
    {
        return [TargetSource::Path];
    }

    public function signatures(): array
    {
        return [
            // Never matches when every tool is installed: the id stays in the catalog.
            new Signature('PROBE-010', $this->debugTools === '' ? '(?!)' : '^/(?:'.$this->debugTools.')(?:/|$)', 5, description: 'Laravel debugging tool that is not installed'),
            new Signature('PROBE-001', '/\.(?:env(?:\.[\w-]+)?|git|svn|hg|bzr|cvs|ds_store|htaccess|htpasswd|npmrc|yarnrc|aws|ssh|docker|dockerenv|idea|vscode|bash_history|zsh_history|mysql_history|composer|config|kube|terraform|travis\.yml|gitlab-ci\.yml|user\.ini)(?:/|$)', 5, description: 'Hidden file or directory'),
            new Signature('PROBE-002', '/(?:wp-(?:admin|login\.php|content|includes|config\.php|json|cron\.php)|xmlrpc\.php|wordpress/|administrator/(?:index\.php|manifests)|joomla|drupal|magento|typo3|umbraco)(?:/|$|\.|\?)', 5, description: 'CMS probe'),
            new Signature('PROBE-003', '/(?:phpmyadmin|myadmin|phpminiadmin|mysqladmin|adminer|dbadmin|sqladmin|sqlbuddy|websql|pgadmin)[\w.-]*(?:/|$)', 5, description: 'Database administration tool'),
            new Signature('PROBE-004', '\.(?:sql|bak|bkp|old|orig|save|swp|swo|sav|dump|tmp)(?:\.(?:gz|zip|bz2|tar))?$|~$|/(?:backup|backups|dump|db|database|site|www|htdocs|public_html|wwwroot|web)\.(?:zip|tar|tar\.gz|tgz|rar|7z|gz|bz2)$', 5, description: 'Backup or dump'),
            new Signature('PROBE-005', '/(?:composer\.(?:json|lock)|package(?:-lock)?\.json|yarn\.lock|pnpm-lock\.yaml|artisan|phpunit\.xml(?:\.dist)?|web\.config|docker-compose\.ya?ml|dockerfile|makefile|\.?env\.example)$', 5, description: 'Project file'),
            new Signature('PROBE-006', '/(?:_ignition/execute-solution|vendor/phpunit/.*eval-stdin\.php|storage/logs/[\w.-]+\.log|server-(?:status|info)|phpinfo\.php|info\.php|php_info\.php|test\.php|shell\.php|cmd\.php|c99\.php|r57\.php|config\.inc\.php|configuration\.php|setup\.php|install\.php)(?:/|$)', 5, description: 'Known exploit entry point'),
            new Signature('PROBE-007', '/(?:cgi-bin/|actuator(?:/|$)|jmx-console|manager/html|solr/admin|hudson(?:/|$)|jenkins/script|boaform|hnap1|_profiler|elmah\.axd|trace\.axd|\.well-known/(?:\.\.|%2e))', 5, description: 'Third-party console or entry point'),
            new Signature('PROBE-008', '\.(?:aspx?|jsp|jspx|cfm|cgi|pl|axd)$', 3, description: 'Extension foreign to Laravel'),
            new Signature('PROBE-009', '/(?!index\.php)[\w-]+\.php$', 3, paranoia: 2, description: 'Direct PHP script'),
        ];
    }

    protected function triggerCharacters(): string
    {
        return '.~_';
    }

    protected function triggerKeywords(): array
    {
        return ['wp-', 'admin', 'artisan', 'dockerfile', 'makefile', 'cgi-bin', 'actuator', 'console', 'hudson', 'jenkins', 'boaform', 'hnap1', 'joomla', 'drupal', 'magento', 'typo3', 'umbraco', 'server-', 'telescope/', 'horizon/', 'clockwork'];
    }
}
