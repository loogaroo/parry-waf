@php
    $nav = [
        'dashboard' => ['parry.dashboard', 'Dashboard', 'M4 4h6v9H4zM14 11h6v9h-6zM4 17h6v3H4zM14 4h6v3h-6z'],
        'incidents' => ['parry.incidents', 'Incidents', 'M12 3 2 20h20L12 3zM12 10v4M12 17v.5'],
        'top' => ['parry.top', 'Top', 'M5 20V10M12 20V4M19 20v-7'],
        'ip' => ['parry.ip', 'IPs and bans', 'M5.6 5.6l12.8 12.8'],
        'logs' => ['parry.logs', 'Logs', 'M5 6h14M5 10h14M5 14h10M5 18h7'],
        'config' => ['parry.config', 'Configuration', 'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4'],
        'tester' => ['parry.tester', 'Payload tester', 'M9 3h6M10 3v6l-5 9a2 2 0 0 0 1.7 3h10.6a2 2 0 0 0 1.7-3l-5-9V3'],
    ];
    $asset = static fn (string $file): string => route('parry.asset', ['file' => $file, 'v' => \Loogaroo\Parry\Admin\Http\Controllers\AssetController::hash($file)]);
@endphp
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{{ $title }} · Parry</title>
<link rel="icon" href="{{ $asset('favicon.svg') }}" type="image/svg+xml">
<link rel="stylesheet" href="{{ $asset('parry.css') }}">
</head>
<body data-page="{{ $page }}" data-api-base="{{ url(rtrim(route('parry.dashboard', [], false), '/').'/api') }}" data-polling="{{ $polling }}">
<a class="skip-link" href="#content">Skip to content</a>
<div class="app">
  <header class="sidebar">
    <div class="sidebar__top">
      <a class="brand" href="{{ route('parry.dashboard') }}"><svg width="32" height="32" viewBox="0 0 64 64" aria-hidden="true"><path d="M32 5 L55 13 V30 C55 44 45 54 32 59 C19 54 9 44 9 30 V13 Z" fill="#FFFFFF"/><rect x="19" y="20" width="26" height="5" rx="2.5" fill="#13203A"/><rect x="19" y="29.5" width="10" height="5" rx="2.5" fill="#13203A"/><rect x="33" y="28.5" width="7" height="7" rx="1.5" fill="#E8553A"/><rect x="19" y="39" width="26" height="5" rx="2.5" fill="#13203A"/></svg><span class="brand__name">Parry WAF</span><span class="sr-only"> — admin home</span></a>
      <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="parry-nav"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h16"/></svg><span class="sr-only">Menu</span></button>
    </div>
    <nav id="parry-nav" class="sidebar__nav" aria-label="Parry navigation">
      @foreach ($nav as $key => [$routeName, $label, $icon])
        <a class="nav-link" href="{{ route($routeName) }}" @if ($page === $key) aria-current="page" @endif><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">@if ($key === 'ip')<circle cx="12" cy="12" r="9"/>@endif<path d="{{ $icon }}"/></svg>{{ $label }}</a>
      @endforeach
    </nav>
    <div class="sidebar__foot">
      <p>Parry {{ $version }} · Laravel {{ $laravel }}</p>
      <p>Cache: {{ $cacheStore }} · Log: {{ $logChannel }}</p>
    </div>
  </header>
  <main id="content" class="main">
    @yield('content')
    <div id="parry-status" class="sr-only" role="status" aria-live="polite"></div>
  </main>
</div>
@stack('data')
<script src="{{ $asset('parry.js') }}" nonce="{{ $parryNonce ?? '' }}"></script>
</body>
</html>
