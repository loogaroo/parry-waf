<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * NoSQL injection (MongoDB): "$where", "$ne"… operators in values or
 * parameter names (user[$ne]=1), shell methods "db.collection.insert()",
 * server-side JavaScript injection.
 */
final class NoSqlInjectionRule extends PatternRule
{
    public function category(): Category
    {
        return Category::NoSqlInjection;
    }

    public function sources(): array
    {
        return [...TargetSource::parameters(), TargetSource::Path, TargetSource::Header];
    }

    public function signatures(): array
    {
        return [
            new Signature('NOSQL-001', '(?:^|[\[{"\',.&?\s])\$(?:where|ne|gt|gte|lt|lte|regex|exists|in|nin|or|and|not|nor|expr|function|accumulator|lookup|elemmatch|eq|type|mod|text|jsonschema|size|all)\b["\'\]\s]*(?:$|[:=](?!\s*\[?(?:string|int|float|boolean|id|\w+(?:type|input|enum|filter|\]?!))))', 5, description: 'MongoDB operator'),
            new Signature('NOSQL-002', '\bdb\s*\.\s*(?:[a-z_]\w*\s*\.\s*)?(?:insert|insertone|insertmany|find|findone|update|updateone|updatemany|remove|deleteone|deletemany|drop|dropdatabase|aggregate|mapreduce|getcollection|getcollectionnames|eval|runcommand|createcollection)\s*\(', 5, description: 'MongoDB shell method'),
            new Signature('NOSQL-004', '\bnew\s+date\s*\(\s*\)\s*;?\s*do\s*\{|\bwhile\s*\(\s*\w+\s*-\s*\w+\s*<\s*\d{3,}\s*\)', 5, description: 'JavaScript busy-wait loop (time-based injection)'),
            new Signature('NOSQL-003', '[\'"]\s*;\s*return\s+(?:true|false|1|0|this\b)|\bthis\s*\.\s*\w+\s*(?:==|!=|\.match\s*\()|\bsleep\s*\(\s*\d+\s*\)\s*;?\s*(?:return|\|\|)', 5, description: 'Server-side JavaScript (MongoDB)'),
        ];
    }

    protected function triggerKeywords(): array
    {
        return ['$', 'db.', 'db ', 'return', 'this.', 'this ', 'new date', 'while'];
    }
}
