<?php

declare(strict_types=1);

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Loogaroo\Parry\Engine\Action;
use Loogaroo\Parry\Engine\Firewall;
use Loogaroo\Parry\Engine\Verdict;
use Loogaroo\Parry\Rules\SensitivePathProbeRule;

beforeEach(function (): void {
    $this->parry(['mode' => 'block', 'paranoia_level' => 1]);
});

function uploadVerdict(string $name): Verdict
{
    return app(Firewall::class)->inspect(Request::create('/documents', 'POST', [], [], ['file' => UploadedFile::fake()->create($name, 1)]));
}

/**
 * @param  array<string, mixed>  $header
 */
function token(array $header, string $signature = ''): string
{
    $encode = static fn (string $value): string => rtrim(strtr(base64_encode($value), '+/', '-_'), '=');

    return $encode((string) json_encode($header)).'.'.$encode('{"sub":"admin"}').'.'.$signature;
}

it('blocks the upload of an executable or configuration file', function (string $name, string $rule): void {
    $verdict = uploadVerdict($name);

    expect($verdict->ruleIds())->toBe([$rule])
        ->and($verdict->action)->toBe(Action::Block);
})->with([
    ['shell.php', 'UPLOAD-001'],
    ['SHELL.PHP', 'UPLOAD-001'],
    ['shell.php.', 'UPLOAD-001'],
    ['avatar.phtml', 'UPLOAD-001'],
    ['x.phar', 'UPLOAD-001'],
    ['x.php7', 'UPLOAD-001'],
    ['shell.php::$DATA', 'UPLOAD-001'],
    ['shell.aspx', 'UPLOAD-001'],
    ['photo.php.jpg', 'UPLOAD-002'],
    ['photo.php%00.jpg', 'UPLOAD-002'],
    ['photo.asp;.jpg', 'UPLOAD-002'],
    ['.htaccess', 'UPLOAD-003'],
    ['.user.ini', 'UPLOAD-003'],
    ['web.config', 'UPLOAD-003'],
]);

it('accepts ordinary file names', function (string $name): void {
    expect(uploadVerdict($name)->hasDetections())->toBeFalse($name);
})->with([
    'photo.jpg', 'Facture n°12 (juillet).pdf', "Contrat d'embauche v2.1.docx", 'archive.tar.gz', 'logo.svg',
    'export.2026.12.21.csv', 'guide-php.pdf', 'certificat.cer', 'signature.png', 'README', 'asp.net-cours.pdf',
]);

it('detects an unsigned token wherever it is sent', function (): void {
    $forged = token(['alg' => 'none', 'typ' => 'JWT']);
    $requests = [
        Request::create('/api/me', 'GET', [], [], [], ['HTTP_AUTHORIZATION' => 'Bearer '.$forged]),
        Request::create('/api/me', 'GET', [], [], [], ['HTTP_X_API_TOKEN' => $forged]),
        Request::create('/api/me', 'GET', [], ['token' => $forged]),
        Request::create('/api/me?token='.$forged),
        Request::create('/api/me', 'POST', ['token' => $forged]),
    ];

    foreach ($requests as $request) {
        $verdict = app(Firewall::class)->inspect($request);
        expect($verdict->ruleIds())->toBe(['JWT-001'])
            ->and($verdict->action)->toBe(Action::Block)
            // The content of the token never reaches the log.
            ->and($verdict->detections[0]->excerpt)->toBe(explode('.', $forged)[0]);
    }
});

it('detects every way of writing alg: none', function (string $header): void {
    $value = rtrim(strtr(base64_encode($header), '+/', '-_'), '=').'.e30.';

    expect(app(Firewall::class)->inspect(Request::create('/api/me?t='.$value))->ruleIds())->toBe(['JWT-001']);
})->with([
    '{"alg":"none"}', '{"alg":"None"}', '{"alg":"NONE"}', '{"alg":"nOnE","typ":"JWT"}', '{"typ":"JWT","alg":"none"}',
    '{"alg": "none", "typ": "JWT"}', '{"typ": "JWT", "alg": "none"}', '{"kid":"1","alg":"none"}', '{"kid":"12","alg":"none"}', '{"kid":"123","alg": "NONE"}',
]);

it('accepts signed tokens', function (string $alg): void {
    $token = token(['typ' => 'JWT', 'alg' => $alg], 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U');

    foreach ([Request::create('/api/me?t='.$token), Request::create('/', 'GET', [], [], [], ['HTTP_AUTHORIZATION' => 'Bearer '.$token])] as $request) {
        expect(app(Firewall::class)->inspect($request)->hasDetections())->toBeFalse();
    }
})->with(['HS256', 'RS256', 'ES256', 'EdDSA']);

it('reports a debugging tool only when it is not installed', function (): void {
    $pattern = static fn (Closure $installed): string => '#'.(new SensitivePathProbeRule($installed))->signatures()[0]->pattern.'#';

    $none = $pattern(static fn (): bool => false);
    foreach (['/telescope/requests', '/horizon/dashboard', '/_debugbar/open', '/__clockwork/latest', '/_ignition/health-check'] as $path) {
        expect(preg_match($none, $path))->toBe(1, $path);
    }

    // Product pages are not probes.
    foreach (['/telescope', '/telescope/celestron-130', '/horizon', '/clockwork-orange'] as $path) {
        expect(preg_match($none, $path))->toBe(0, $path);
    }

    $telescope = $pattern(static fn (string $class): bool => $class === 'Laravel\Telescope\Telescope');
    expect(preg_match($telescope, '/telescope/requests'))->toBe(0)
        ->and(preg_match($telescope, '/horizon/dashboard'))->toBe(1);

    // Either package name of Debugbar is enough.
    expect(preg_match($pattern(static fn (string $class): bool => $class === 'Fruitcake\LaravelDebugbar\ServiceProvider'), '/_debugbar/open'))->toBe(0)
        ->and(preg_match($pattern(static fn (): bool => true), '/_debugbar/open'))->toBe(0);
});

it('scores an incomplete inspection once, however many values are long', function (): void {
    $long = str_repeat("Aujourd'hui, l'équipe avance bien. ", 400);
    $verdict = app(Firewall::class)->inspect(Request::create('/inscription', 'POST', ['a' => $long, 'b' => $long, 'c' => $long, 'd' => $long]));

    expect($verdict->ruleIds())->toBe(['PROTO-009'])
        ->and(array_column(array_map(static fn ($d): array => ['t' => $d->target], $verdict->detections), 't'))->toBe(['body.a', 'body.b', 'body.c', 'body.d'])
        ->and($verdict->score)->toBe(2)
        ->and($verdict->action)->toBe(Action::Log);

    // It still adds up with another rule.
    $verdict = app(Firewall::class)->inspect(Request::create('/inscription', 'POST', ['a' => $long, 'b' => $long, 'c' => 'x <iframe']));
    expect($verdict->score)->toBe(5)
        ->and($verdict->action)->toBe(Action::Block);
});
