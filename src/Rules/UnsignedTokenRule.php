<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Rules;

use Loogaroo\Parry\Engine\Category;
use Loogaroo\Parry\Engine\TargetSource;

/**
 * JSON Web Token that announces "alg": "none", hoping that the application
 * accepts it without checking any signature.
 *
 * Only the header of the token is matched (and thus logged), never its
 * content. The Authorization header is reduced to that part before it is
 * inspected (RequestContextFactory).
 */
final class UnsignedTokenRule extends PatternRule
{
    /**
     * "alg":"none" in Base64, for the three possible alignments, with and
     * without a space after the colon, in any case (NONE, nOnE…).
     */
    private const ALG_NONE = [
        'ImFsZyI6I(?:k5PTkUi|k5PTmUi|k5PbkUi|k5PbmUi|k5vTkUi|k5vTmUi|k5vbkUi|k5vbmUi|m5PTkUi|m5PTmUi|m5PbkUi|m5PbmUi|m5vTkUi|m5vTmUi|m5vbkUi|m5vbmUi)',
        'JhbGciOiJ(?:OT05FI|OT05lI|OT25FI|OT25lI|Ob05FI|Ob05lI|Ob25FI|Ob25lI|uT05FI|uT05lI|uT25FI|uT25lI|ub05FI|ub05lI|ub25FI|ub25lI)',
        'iYWxnIjoi(?:Tk9ORS|Tk9OZS|Tk9uRS|Tk9uZS|Tm9ORS|Tm9OZS|Tm9uRS|Tm9uZS|bk9ORS|bk9OZS|bk9uRS|bk9uZS|bm9ORS|bm9OZS|bm9uRS|bm9uZS)',
        'ImFsZyI6ICJ(?:OT05FI|OT05lI|OT25FI|OT25lI|Ob05FI|Ob05lI|Ob25FI|Ob25lI|uT05FI|uT05lI|uT25FI|uT25lI|ub05FI|ub05lI|ub25FI|ub25lI)',
        'JhbGciOiAi(?:Tk9ORS|Tk9OZS|Tk9uRS|Tk9uZS|Tm9ORS|Tm9OZS|Tm9uRS|Tm9uZS|bk9ORS|bk9OZS|bk9uRS|bk9uZS|bm9ORS|bm9OZS|bm9uRS|bm9uZS)',
        'iYWxnIjogI(?:k5PTkUi|k5PTmUi|k5PbkUi|k5PbmUi|k5vTkUi|k5vTmUi|k5vbkUi|k5vbmUi|m5PTkUi|m5PTmUi|m5PbkUi|m5PbmUi|m5vTkUi|m5vTmUi|m5vbkUi|m5vbmUi)',
    ];

    public function category(): Category
    {
        return Category::TokenForgery;
    }

    public function sources(): array
    {
        return [TargetSource::Query, TargetSource::Body, TargetSource::Cookie, TargetSource::Header];
    }

    public function signatures(): array
    {
        return [
            new Signature('JWT-001', '\b(?=eyJ|eyA|ewo)[\w-]{0,300}?(?:'.implode('|', self::ALG_NONE).')[\w-]{0,300}(?=\.)', 5, description: 'Unsigned token (alg: none)'),
        ];
    }

    /**
     * Base64 is case-sensitive.
     */
    public function usesDecodedSubject(): bool
    {
        return true;
    }

    protected function triggerPattern(): string
    {
        return '\b(?:eyJ|eyA|ewo)[\w-]+\.';
    }
}
