@extends('parry::admin.layout')

@section('content')
    <div class="page-head">
      <div>
        <h1>IPs and bans</h1>
        <p class="page-head__sub">Bans and temporary allowances stored in the cache, static lists in config/parry.php</p>
      </div>
    </div>

    <div class="kpis">
      <div class="card kpi"><p class="kpi__label">Active bans</p><p class="kpi__value kpi__value--sm" data-count="active">{{ $activeCount }}</p></div>
      <div class="card kpi"><p class="kpi__label">Repeat offenders</p><p class="kpi__value kpi__value--sm">{{ $recidivists }}</p></div>
      <div class="card kpi"><p class="kpi__label">Allowlist</p><p class="kpi__value kpi__value--sm">{{ count($allowlist) + count($allows) }}</p></div>
      <div class="card kpi"><p class="kpi__label">Blocklist</p><p class="kpi__value kpi__value--sm">{{ count($blocklist) }}</p></div>
    </div>

    @include('parry::admin.partials.flash')
    @if ($invalid !== [])
      <p class="status field-error" role="alert">Invalid entries ignored in config/parry.php: <span class="mono">{{ implode(', ', $invalid) }}</span></p>
    @endif

    <div class="split">
      <section class="card split__main stack" aria-labelledby="bans-title">
        <div class="card__head">
          <h2 id="bans-title" class="card__title">Active bans</h2>
          <form method="get" action="{{ route('parry.ip') }}" role="search" class="inline-form">
            <label class="field">Search<input class="input" type="search" name="q" value="{{ $q }}" placeholder="IP"></label>
          </form>
        </div>
        <div class="table-scroll">
          <table class="table table--wide">
            <thead>
              <tr><th scope="col">IP</th><th scope="col">Reason</th><th scope="col">Level</th><th scope="col">Since</th><th scope="col">Expires in</th><th scope="col" class="r"><span class="sr-only">Actions</span></th></tr>
            </thead>
            <tbody>
              @forelse ($bans as $ban)
                <tr data-ban-row>
                  <td class="mono nowrap">{{ $ban['ip'] }}</td>
                  <td><span class="cell-stack"><strong>{{ $ban['by'] }}</strong>@if ($ban['reason'] !== '')<span class="muted">{{ $ban['reason'] }}</span>@endif</span></td>
                  <td class="nowrap">{{ $ban['level'] }}</td>
                  <td class="muted nowrap">{{ $ban['since'] }}</td>
                  <td class="nowrap"><strong>{{ $ban['remaining'] }}</strong></td>
                  <td class="r">
                    <form class="inline-form" method="post" action="{{ route('parry.ip.unban') }}" data-mock-unban>
                      @csrf
                      <input type="hidden" name="ip" value="{{ $ban['ip'] }}">
                      <button class="btn btn--sm" type="submit" aria-label="Unban {{ $ban['ip'] }}">Unban</button>
                    </form>
                  </td>
                </tr>
              @empty
                <tr><td colspan="6" class="muted">{{ $q === '' ? 'No active ban.' : 'No ban matches "'.$q.'".' }}</td></tr>
              @endforelse
            </tbody>
          </table>
        </div>
        <p class="status" data-ip-status role="status"></p>
        <p class="small muted"><span data-count="shown">{{ count($bans) }}</span> shown of <span data-count="active-inline">{{ $activeCount }}</span> · policy: {{ $policy }}</p>
      </section>

      <div class="split__side">
        <form class="card form-stack" method="post" action="{{ route('parry.ip.ban') }}" aria-labelledby="ban-title" data-ban-form novalidate>
          @csrf
          <h2 id="ban-title" class="card__title">Ban an IP</h2>
          <label class="field field--strong">IP address
            <input class="input input--mono" type="text" name="ip" placeholder="203.0.113.10 or 2001:db8::7" autocomplete="off" spellcheck="false" aria-describedby="ban-ip-error" required>
          </label>
          <p class="field-error" id="ban-ip-error"></p>
          <label class="field field--strong">Duration
            <select class="select" name="duration">@foreach ($durations as $value => $label)<option value="{{ $value }}" @selected($value === '24h')>{{ $label }}</option>@endforeach</select>
          </label>
          <label class="field field--strong">Reason
            <input class="input" type="text" name="reason" placeholder="E.g. repeated scans of /admin" maxlength="200">
          </label>
          <button class="btn btn--primary" type="submit">Ban</button>
        </form>

        <form class="card form-stack" method="post" action="{{ route('parry.ip.allow') }}" aria-labelledby="allow-form-title" data-ban-form novalidate>
          @csrf
          <h2 id="allow-form-title" class="card__title">Allow temporarily</h2>
          <p class="small muted">The IP is neither inspected nor blocked for the chosen duration (contractor, authorized penetration test…).</p>
          <label class="field field--strong">IP address
            <input class="input input--mono" type="text" name="ip" placeholder="198.51.100.5" autocomplete="off" spellcheck="false" aria-describedby="allow-ip-error" required>
          </label>
          <p class="field-error" id="allow-ip-error"></p>
          <label class="field field--strong">Duration
            <select class="select" name="duration">@foreach ($durations as $value => $label)<option value="{{ $value }}">{{ $label }}</option>@endforeach</select>
          </label>
          <label class="field field--strong">Reason
            <input class="input" type="text" name="reason" placeholder="E.g. security audit" maxlength="200">
          </label>
          <button class="btn" type="submit">Allow</button>
        </form>

        <section class="card" aria-labelledby="allow-title">
          <div class="card__head"><h2 id="allow-title" class="card__title">Allowlist</h2></div>
          <ul class="rank">
            @foreach ($allowlist as $entry)
              <li><span class="mono">{{ $entry }}</span><span class="rank__note">config</span></li>
            @endforeach
            @foreach ($allows as $allow)
              <li>
                <span class="mono">{{ $allow['ip'] }}</span>
                <span class="rank__end">
                  <span class="rank__note rank__note--ok">temporary · {{ $allow['remaining'] }} left</span>
                  <form class="inline-form" method="post" action="{{ route('parry.ip.unban') }}">
                    @csrf
                    <input type="hidden" name="ip" value="{{ $allow['ip'] }}">
                    <button class="btn btn--sm" type="submit" aria-label="Revoke the allowance of {{ $allow['ip'] }}">Revoke</button>
                  </form>
                </span>
              </li>
            @endforeach
            @if ($allowlist === [] && $allows === [])
              <li class="muted small">No allowed IP.</li>
            @endif
          </ul>
        </section>

        <section class="card" aria-labelledby="block-title">
          <div class="card__head"><h2 id="block-title" class="card__title">Blocklist</h2></div>
          <ul class="rank">
            @forelse ($blocklist as $entry)
              <li><span class="mono">{{ $entry }}</span><span class="rank__note">config</span></li>
            @empty
              <li class="muted small">No blocklisted IP.</li>
            @endforelse
          </ul>
          <p class="small muted">Static lists (IPs and CIDR ranges) are edited in config/parry.php.</p>
        </section>
      </div>
    </div>
@endsection
