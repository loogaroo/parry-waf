@extends('parry::admin.layout')

@section('content')
    <div class="page-head">
      <div>
        <h1>Dashboard</h1>
        <p class="page-head__sub">Activity over the <span data-kpi="label">{{ $stats['label'] }}</span> · {{ request()->getHost() }} · {{ app()->environment() }}</p>
      </div>
      <div class="page-head__actions">
        @include('parry::admin.partials.periods', ['route' => 'parry.dashboard'])
        @if ($polling > 0)
          <label class="toggle"><input type="checkbox" id="auto-refresh"> Auto-refresh ({{ $polling }}s)</label>
        @endif
        @include('parry::admin.partials.mode')
      </div>
    </div>

    <div class="kpis">
      <div class="card kpi">
        <p class="kpi__label">Analyzed requests</p>
        <p class="kpi__value" data-kpi="requests">{{ $stats['requests'] }}</p>
        <p class="kpi__note"><span data-kpi="reqDelta">{{ $stats['reqDelta'] }}</span> vs previous period · {{ rtrim(rtrim(number_format($settings->sampleRate * 100, 2, '.', ''), '0'), '.') }}% sample</p>
      </div>
      <div class="card kpi">
        <p class="kpi__label">Detections</p>
        <p class="kpi__value" data-kpi="detTotal">{{ $stats['detTotal'] }}</p>
        <p class="kpi__note"><span data-kpi="detDelta">{{ $stats['detDelta'] }}</span> vs previous period</p>
      </div>
      <div class="card kpi">
        <p class="kpi__label"><span class="dot dot--accent" aria-hidden="true"></span>Blocked requests</p>
        <p class="kpi__value kpi__value--blocked" data-kpi="blkTotal">{{ $stats['blkTotal'] }}</p>
        <p class="kpi__note"><span data-kpi="blkDelta">{{ $stats['blkDelta'] }}</span> vs previous period · <span data-kpi="blkRate">{{ $stats['blkRate'] }}</span> of detections</p>
      </div>
      <div class="card kpi">
        <p class="kpi__label">Bans issued</p>
        <p class="kpi__value" data-kpi="bans">{{ $stats['bans'] }}</p>
        <p class="kpi__note"><span data-kpi="activeBans">{{ $stats['activeBans'] }}</span> active right now · <span data-kpi="recidivists">{{ $stats['recidivists'] }}</span> repeat offenders</p>
      </div>
    </div>

    <section class="card" aria-labelledby="chart-title">
      <div class="card__head">
        <h2 id="chart-title" class="card__title">Detections <span data-kpi="unit">{{ $stats['unit'] }}</span></h2>
        <ul class="legend">
          <li><span class="swatch swatch--blk" aria-hidden="true"></span>Blocked</li>
          <li><span class="swatch swatch--logged" aria-hidden="true"></span>Logged only</li>
        </ul>
      </div>
      <div class="chart-scroll">
        <div class="chart" data-chart><svg class="chart__svg" viewBox="0 0 {{ count($stats['bars']) * 10 }} 180" preserveAspectRatio="none" role="img" aria-label="Detections {{ $stats['unit'] }}: {{ $stats['detTotal'] }} in total, {{ $stats['blkTotal'] }} blocked">@foreach ($geometry as $bar)<rect class="bar bar--logged" x="{{ $bar['x'] }}" y="{{ $bar['logged']['y'] }}" width="7" height="{{ $bar['logged']['height'] }}"/><rect class="bar bar--blk" x="{{ $bar['x'] }}" y="{{ $bar['blocked']['y'] }}" width="7" height="{{ $bar['blocked']['height'] }}"/>@endforeach</svg><div class="chart__labels" aria-hidden="true">@foreach ($stats['bars'] as $bar)<span>{{ $bar['label'] }}</span>@endforeach</div></div>
      </div>
    </section>

    <div class="grid-3">
      <section class="card" aria-labelledby="cat-title">
        <div class="card__head"><h2 id="cat-title" class="card__title">By category</h2></div>
        <ul class="bars-list" data-list="categories">
          @forelse ($stats['categories'] as $category)
            <li><div class="bars-list__row"><a href="{{ $category['url'] }}">{{ $category['name'] }}</a><span class="num">{{ $category['value'] }}</span></div><svg class="bars-list__bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="track" width="100" height="6"/><rect class="fill" width="{{ $category['pct'] }}" height="6"/></svg></li>
          @empty
            <li class="muted small">No detection over the period.</li>
          @endforelse
        </ul>
      </section>
      <section class="card" aria-labelledby="ip-title">
        <div class="card__head"><h2 id="ip-title" class="card__title">Top IPs</h2><a href="{{ route('parry.ip') }}">Manage IPs</a></div>
        <ul class="rank" data-list="topIps">
          @forelse ($stats['topIps'] as $item)
            <li><a class="mono" href="{{ $item['url'] }}">{{ $item['ip'] }}</a><span class="rank__end">@if ($item['banned'])<span class="badge badge--banned badge--sm">Banned</span>@endif<span class="num">{{ $item['value'] }}</span></span></li>
          @empty
            <li class="muted small">No IP over the period.</li>
          @endforelse
        </ul>
      </section>
      <section class="card" aria-labelledby="rule-title">
        <div class="card__head"><h2 id="rule-title" class="card__title">Top rules</h2><a href="{{ route('parry.top', ['period' => $period->value]) }}">All top lists</a></div>
        <ul class="rank" data-list="topRules">
          @forelse ($stats['topRules'] as $item)
            <li><span><a class="mono num" href="{{ $item['url'] }}">{{ $item['id'] }}</a><span class="rank__sub">{{ $item['name'] }}</span></span><span class="num">{{ $item['value'] }}</span></li>
          @empty
            <li class="muted small">No rule triggered over the period.</li>
          @endforelse
        </ul>
      </section>
    </div>

    <section class="card" aria-labelledby="recent-title">
      <div class="card__head"><h2 id="recent-title" class="card__title">Latest incidents</h2><a href="{{ route('parry.incidents') }}">All incidents</a></div>
      <div class="table-scroll">
        <table class="table table--wide">
          <thead>
            <tr><th scope="col">Time</th><th scope="col">IP</th><th scope="col">Request</th><th scope="col">Rules</th><th scope="col" class="r">Score</th><th scope="col">Action</th></tr>
          </thead>
          <tbody>
            @forelse ($recent as $incident)
              <tr>
                <td class="muted nowrap num"><a href="{{ route('parry.incidents', ['id' => $incident['id']]) }}">{{ $incident['time'] }}</a></td>
                <td class="mono nowrap">@if ($incident['ip'] !== '—')<a href="{{ route('parry.incidents', ['q' => $incident['ip']]) }}">{{ $incident['ip'] }}</a>@else{{ $incident['ip'] }}@endif</td>
                <td class="mono cell-trunc">@include('parry::admin.partials.request', ['incident' => $incident])</td>
                <td class="mono nowrap">@forelse ($incident['ruleIds'] as $rule)<a href="{{ route('parry.incidents', ['q' => $rule]) }}">{{ $rule }}</a>{{ $loop->last ? '' : ', ' }}@empty{{ $incident['rules'] }}@endforelse</td>
                <td class="r num">{{ $incident['score'] }}</td>
                <td><span class="badge {{ $incident['badge'] }}">{{ $incident['label'] }}</span></td>
              </tr>
            @empty
              <tr><td colspan="6" class="muted">No recent incident.</td></tr>
            @endforelse
          </tbody>
        </table>
      </div>
    </section>
@endsection
