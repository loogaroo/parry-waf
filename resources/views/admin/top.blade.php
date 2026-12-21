@extends('parry::admin.layout')

@section('content')
    <div class="page-head">
      <div>
        <h1>Top</h1>
        <p class="page-head__sub">Most targeted IPs, rules and paths · {{ $period->label() }} · top {{ $limit }}</p>
      </div>
      <div class="page-head__actions">
        @include('parry::admin.partials.periods', ['route' => 'parry.top'])
      </div>
    </div>

    <div class="grid-3">
      <section class="card" aria-labelledby="top-ip-title">
        <div class="card__head"><h2 id="top-ip-title" class="card__title">IPs</h2><a href="{{ route('parry.ip') }}">Manage IPs</a></div>
        <ol class="rank">
          @forelse ($topIps as $item)
            <li><a class="mono" href="{{ route('parry.incidents', ['q' => $item['ip']]) }}">{{ $item['ip'] }}</a><span class="rank__end">@if ($item['banned'])<span class="badge badge--banned badge--sm">Banned</span>@endif<span class="num">{{ $item['value'] }}</span></span></li>
          @empty
            <li class="muted small">No IP over the period.</li>
          @endforelse
        </ol>
      </section>
      <section class="card" aria-labelledby="top-rule-title">
        <div class="card__head"><h2 id="top-rule-title" class="card__title">Rules</h2><a href="{{ route('parry.config') }}#rules">Catalog</a></div>
        <ol class="rank">
          @forelse ($topRules as $item)
            <li><span><a class="mono num" href="{{ route('parry.incidents', ['q' => $item['id']]) }}">{{ $item['id'] }}</a><span class="rank__sub">{{ $item['name'] }}</span></span><span class="num">{{ $item['value'] }}</span></li>
          @empty
            <li class="muted small">No rule triggered over the period.</li>
          @endforelse
        </ol>
      </section>
      <section class="card" aria-labelledby="top-path-title">
        <div class="card__head"><h2 id="top-path-title" class="card__title">Paths</h2></div>
        <ol class="rank">
          @forelse ($topPaths as $item)
            <li><a class="mono break" href="{{ route('parry.incidents', ['q' => $item['path']]) }}">{{ $item['path'] }}</a><span class="num">{{ $item['value'] }}</span></li>
          @empty
            <li class="muted small">No path over the period.</li>
          @endforelse
        </ol>
      </section>
    </div>
    <p class="small muted">
      Top lists are capped at {{ $settings->topSize }} items per hourly and daily slot.
      @if ($generic)
        With the generic strategy ({{ $cacheStore }} store), counters are exact but an item may be missing from the list under heavy concurrency.
      @endif
    </p>
@endsection
