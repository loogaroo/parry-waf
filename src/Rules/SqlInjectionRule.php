<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * SQL injection: UNION, tautologies, stacked queries, time-based and
 * boolean-based injections, system functions and tables.
 *
 * The signatures require a SQL context (quote followed by an operator,
 * keyword followed by a column list…): the words "select", "union", "or"
 * or "drop" in an ordinary sentence trigger nothing.
 */
final class SqlInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::SqlInjection;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        $q = '[\'"`]';

        return [
            new Signature('SQLI-001', '\bunion(?:[\s+]+(?:all|distinct))?[\s+]*\(?\s*select[\s+]*(?:null\b|\d|@@|\*|\(|0x|[\'"`]|(?:concat|char|group_concat|version|database|user|load_file)\s*\(|[\w.`]+\s*(?:,|\|\||\+|\bfrom\b))', 5, description: 'UNION SELECT'),
            new Signature('SQLI-002', $q.'\s*\)?\s*(?:or|and|xor|\|\||&&)\s*\(?\s*(?:'.$q.'[^\'"`]{0,20}'.$q.'|[\w.]{1,20})\s*(?:=|<>|!=|<=?|>=?|\blike\b|\bis\b|\brlike\b|\bregexp\b)', 5, description: 'Tautology after a quote'),
            new Signature('SQLI-003', '\w'.$q.'\s*\)?\s*(?:--|#|;)\s*-?\s*$', 5, description: 'Trailing comment after a quote'),
            new Signature('SQLI-004', ';\s*(?:drop\s+(?:table|database|schema|view|user)\b|truncate\s+table\b|alter\s+table\b|create\s+(?:table|user|database)\b|insert\s+into\b|delete\s+from\b|update\s+[\w.`"]+\s+set\b|exec(?:ute)?\s*(?:master\b|xp_|sp_|\()|declare\s+@|shutdown\b|grant\s+all\b)', 5, description: 'Stacked queries'),
            new Signature('SQLI-005', '\b(?:sleep|pg_sleep)\s*\(\s*\d+(?:\.\d+)?\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+(?:delay|time)\s+[\'"]|\bdbms_(?:pipe\.receive_message|lock\.sleep)\b', 5, description: 'Time-based injection'),
            new Signature('SQLI-006', '\binformation_schema\b|\bmysql\.(?:user|db)\b|\bsys\.(?:objects|tables|columns|databases)\b|\bsysobjects\b|\bsyscolumns\b|\bpg_(?:catalog|shadow|user|tables|database)\b|\bsqlite_master\b|\bsysibm\.|\bsyscat\.|\ball_tab(?:les|_columns)\b', 5, description: 'System tables'),
            new Signature('SQLI-007', '\b(?:load_file|updatexml|extractvalue|utl_http\.request|utl_inaddr\.get_host_name|lo_import|make_set|geometrycollection|json_keys|json_extract|json_depth|json_value|json_query|xmltype|ctxsys\.\w+|sys\.fn_\w+|dbms_\w+\.\w+)\s*\(|\binto\s+(?:out|dump)file\b|\bxp_cmdshell\b|\bsp_(?:executesql|oacreate|makewebtask)\b', 5, description: 'Dangerous SQL functions'),
            new Signature('SQLI-008', $q.'\s*\)*\s*(?:and|or|xor|&&|\|\|)\s*\(*\s*(?:select|sleep|benchmark|exists|ascii|substr(?:ing)?|length|char|ord|mid|if|case|extractvalue|updatexml|pg_sleep|json_\w+|elt|make_set|regexp_substring|row)\s*\(', 5, description: 'Boolean-based (blind) injection'),
            new Signature('SQLI-009', '(?:^|[\'"`)\d])\s*(?:order|group)\s+by\s+\d+\s*(?:--|#|;|,|\)|$)', 5, description: 'Numeric ORDER BY / GROUP BY'),
            new Signature('SQLI-010', '@@(?:version|datadir|hostname|basedir|servername|tmpdir)\b', 5, description: 'System variables'),
            new Signature('SQLI-011', '(?:^|[\s(])\d+[\'"`]?\)*\s+(?:and|or|xor)\s+[\'"`]?\d+[\'"`]?\s*(?:=|<>|!=|<|>)\s*[\'"`]?\d+', 5, description: 'Numeric tautology'),
            new Signature('SQLI-018', '^(?:and|or|xor|having|where)\s+\(?[\'"`]?(\w{1,20})[\'"`]?\s*=\s*[\'"`]?\g{-1}\b|^(?:and|or|xor|having|where)\s+\(?\d+\s*=\s*\d+|[\'"`]\s*\)*\s*or\s+true\s*(?:--|#|;|/\*)|^select\s+\*\s+from\s+[\w.]+|\b(?:and|or)\b[\s\d=]{0,12}\(+\s*select\b[^;]{1,120}?\bfrom\b', 5, description: 'Bare condition or query'),
            new Signature('SQLI-012', $q.'\s*;?\s*\)?\s*select\b[^;]{1,80}?\bfrom\b', 5, description: 'SELECT … FROM after a quote'),
            new Signature('SQLI-013', '\b(?:version|database|current_user|session_user|system_user|schema)\s*\(\s*\)', 3, description: 'Information functions'),
            new Signature('SQLI-014', '\b(?:char|chr|nchar)\s*\(\s*\d+\s*(?:,\s*\d+\s*){2,}\)|\bconcat(?:_ws)?\s*\(\s*0x[0-9a-f]+', 3, description: 'Character concatenation'),
            new Signature('SQLI-015', $q.'\s*(?:\)\s*)*(?:or|and)\s+[\'"`]?\w+[\'"`]?\s*(?:--|#)', 4, paranoia: 2, description: 'Boolean operator followed by a comment'),
            new Signature('SQLI-016', '\b(?:select|insert|update|delete|drop|union)\b.{1,100}?\b(?:from|into|table|where)\b', 3, paranoia: 2, description: 'Chained SQL keywords'),
            new Signature('SQLI-017', '\b0x[0-9a-f]{8,}\b', 2, paranoia: 3, description: 'Long hexadecimal literal'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return [
            'union', 'select', 'insert', 'update', 'delete', 'drop', 'sleep', 'benchmark', 'waitfor', 'dbms_',
            'information_schema', 'mysql.', 'sys.', 'sysobjects', 'sysibm.', 'syscat.', 'syscolumns', 'pg_', 'sqlite_', 'all_tab',
            'load_file', 'updatexml', 'extractvalue', 'utl_', 'lo_import', 'make_set', 'geometrycollection',
            'json_', 'xmltype', 'ctxsys', 'outfile', 'dumpfile', 'xp_', 'sp_', 'order by', 'group by', '@@', 'concat', 'char(',
            'chr(', 'version(', 'database(', 'user(', 'schema(', '0x',
        ];
    }

    /**
     * Injection context without keyword: quote followed by an operator or a
     * comment, number followed by a boolean operator, ";" followed by a SQL
     * statement. An apostrophe in ordinary text ("l'équipe") or a ";" in a
     * user agent is not enough.
     */
    protected function triggerPattern(): string
    {
        return '^(?:and|or|xor|having|where)\s|[\'"`]\s*\)*\s*(?:or|and|xor|\|\||&&|--|#|;|\))|\d\s+(?:or|and|xor)\s|;\s*(?:truncate|alter|create|exec|declare|shutdown|grant)';
    }
}
