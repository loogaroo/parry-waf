@php($tooMany = ($status ?? 403) === 429)
<!DOCTYPE html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>{{ __($tooMany ? 'parry::block.too_many_title' : 'parry::block.forbidden_title') }}</title>
    <style>
        :root { color-scheme: light dark; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 16px; box-sizing: border-box;
               font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #F4F5F7; color: #1f2937; }
        main { max-width: 32rem; text-align: center; }
        h1 { font-size: 1.5rem; margin: 0 0 .75rem; }
        p { margin: 0 0 .75rem; line-height: 1.5; color: #4b5563; }
        code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .95em; }
        @media (prefers-color-scheme: dark) {
            body { background: #111827; color: #f3f4f6; }
            p { color: #9ca3af; }
        }
    </style>
</head>
<body>
<main>
    <h1>{{ __($tooMany ? 'parry::block.too_many_title' : 'parry::block.forbidden_title') }}</h1>
    <p>{{ __($tooMany ? 'parry::block.too_many_message' : 'parry::block.forbidden_message') }}</p>
    <p>{{ __('parry::block.reference') }}</p>
    <p><code>{{ $incidentId }}</code></p>
</main>
</body>
</html>
