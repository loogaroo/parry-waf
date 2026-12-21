<?php

declare(strict_types=1);

use Loogaroo\Parry\Engine\Normalizer;

beforeEach(function (): void {
    $this->normalizer = new Normalizer;
});

it('URL-decodes up to three passes', function (): void {
    expect($this->normalizer->normalize('%27%20OR%201%3D1'))->toBe("' or 1=1")
        ->and($this->normalizer->normalize('%2527'))->toBe("'")
        ->and($this->normalizer->normalize('%252527'))->toBe("'");
});

it('caps decoding at three passes', function (): void {
    // Four encoding levels: a "%27" remains after three passes.
    expect($this->normalizer->normalize('%25252527'))->toBe('%27');
});

it('removes null bytes, raw or encoded', function (): void {
    expect($this->normalizer->normalize("../../etc/passwd\0.png"))->toBe('../../etc/passwd.png')
        ->and($this->normalizer->normalize('shell.php%00.jpg'))->toBe('shell.php.jpg');
});

it('decodes HTML entities, including double-encoded ones', function (): void {
    expect($this->normalizer->normalize('&lt;script&gt;'))->toBe('<script>')
        ->and($this->normalizer->normalize('&#x3C;svg onload&#61;1&#x3E;'))->toBe('<svg onload=1>')
        ->and($this->normalizer->normalize('&amp;lt;img&amp;gt;'))->toBe('<img>');
});

it('lowercases and compresses whitespace', function (): void {
    expect($this->normalizer->normalize("  UNION\t\n  SeLeCt  "))->toBe('union select');
});

it('removes inline SQL comments', function (): void {
    expect($this->normalizer->normalize('UNION/**/SELECT'))->toBe('union select')
        ->and($this->normalizer->normalize('/*!50000UNION*/ /*!SELECT*/'))->toBe('union select');
});

it('removes end-of-line comments that split keywords', function (): void {
    expect($this->normalizer->normalize("UNION--x\nSELECT"))->toBe('union select')
        ->and($this->normalizer->normalize("UNION#x\nSELECT"))->toBe('union select');
});

it('keeps a trailing comment, an injection signal', function (): void {
    expect($this->normalizer->normalize("admin'--"))->toBe("admin'--");
});

it('normalizes Unicode (NFKC) when ext-intl is available', function (): void {
    expect($this->normalizer->normalize('＜ｓｃｒｉｐｔ＞'))->toBe('<script>');
})->skip(! extension_loaded('intl'), 'ext-intl absente');

it('works without ext-intl', function (): void {
    $normalizer = new Normalizer(unicode: false);

    expect($normalizer->usesUnicodeNormalization())->toBeFalse()
        ->and($normalizer->normalize('L\'ÉQUIPE %27'))->toBe("l'Équipe '");
});

it('does not alter ordinary French text beyond case', function (): void {
    expect($this->normalizer->normalize("Aujourd'hui, l'équipe sélectionne 3 offres."))
        ->toBe("aujourd'hui, l'équipe sélectionne 3 offres.");
});

it('decode() keeps case and line breaks', function (): void {
    expect($this->normalizer->decode('X%0D%0ASet-Cookie: a=1'))->toBe("X\r\nSet-Cookie: a=1");
});

it('memoizes results', function (): void {
    $value = 'UNION%20SELECT';

    expect($this->normalizer->normalize($value))->toBe($this->normalizer->normalize($value));

    $this->normalizer->flush();

    expect($this->normalizer->normalize($value))->toBe('union select');
});

it('decodes numeric entities without a semicolon, like browsers do', function (): void {
    expect($this->normalizer->normalize('j&#X41vascript:alert(1)'))->toBe('javascript:alert(1)')
        ->and($this->normalizer->normalize('&#106avascript:'))->toBe('javascript:')
        ->and($this->normalizer->normalize('&#x6A;avascript:'))->toBe('javascript:')
        ->and($this->normalizer->normalize('Prix : 5 &euro; &#8211; promo'))->toBe('prix : 5 € – promo');
});
