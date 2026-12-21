@extends('parry::admin.layout')

@php
    $yes = static fn (bool $v): string => $v ? 'yes' : 'no';
    $list = static fn (array $items): string => $items === [] ? '—' : implode(', ', $items);
    $s = $settings;
@endphp

@section('content')
    <div class="page-head">
      <div>
        <h1>Configuration</h1>
        <p class="page-head__sub">Effective configuration, read-only · edited in config/parry.php and the PARRY_* variables</p>
      </div>
      <div class="page-head__actions">@include('parry::admin.partials.mode')</div>
    </div>

    @if ($invalidIps !== [])
      <p class="status field-error" role="alert">Invalid IP entries ignored: <span class="mono">{{ implode(', ', $invalidIps) }}</span></p>
    @endif
    @if ($cacheDriver === 'database')
      <p class="status" role="note">"database" cache store: checking bans costs one SQL query per HTTP request. Redis is recommended (PARRY_CACHE_STORE).</p>
    @endif

    <div class="grid-3">
      <section class="card" aria-labelledby="cfg-engine">
        <div class="card__head"><h2 id="cfg-engine" class="card__title">Engine</h2></div>
        <dl class="props">
          <dt>Mode</dt><dd>{{ $s->mode->value }}</dd>
          <dt>Block threshold</dt><dd>{{ $s->blockThreshold }}</dd>
          <dt>Paranoia</dt><dd>{{ $s->paranoiaLevel }}</dd>
          <dt>Fail open</dt><dd>{{ $yes($s->failOpen) }} (PCRE: {{ $yes($s->pcreFailOpen) }})</dd>
          <dt>Auto middleware</dt><dd>{{ $yes($middlewareRegistered) }}</dd>
          <dt>Active rules</dt><dd>{{ $enabledCount }} / {{ count($catalog) }}</dd>
          <dt>Disabled rules</dt><dd class="mono">{{ $list($s->disabledRules) }}</dd>
          <dt>Custom rules</dt><dd class="mono break">{{ $list($s->customRules) }}</dd>
        </dl>
      </section>

      <section class="card" aria-labelledby="cfg-inspection">
        <div class="card__head"><h2 id="cfg-inspection" class="card__title">Inspection</h2></div>
        <dl class="props">
          <dt>Targets</dt><dd>{{ $list(array_keys(array_filter(['path' => $s->inspectPath, 'query' => $s->inspectQuery, 'body' => $s->inspectBody, 'parameter names' => $s->inspectParameterNames, 'cookies' => $s->inspectCookies, 'file names' => $s->inspectFiles]))) }}</dd>
          <dt>Headers</dt><dd class="mono">{{ $list($s->headers) }}</dd>
          <dt>Excluded headers</dt><dd class="mono break">{{ $list($s->headerExclusions) }}</dd>
          <dt>Size per value</dt><dd>{{ \Loogaroo\Parry\Admin\Support\Format::bytes($s->maxValueLength) }}</dd>
          <dt>Total size</dt><dd>{{ \Loogaroo\Parry\Admin\Support\Format::bytes($s->maxTotalLength) }}</dd>
          <dt>Depth</dt><dd>{{ $s->maxDepth }}</dd>
          <dt>Strict paths</dt><dd class="mono break">{{ $list($s->strictPaths) }}</dd>
          <dt>Methods</dt><dd class="mono">{{ $list($s->allowedMethods) }}</dd>
          <dt>Max body</dt><dd>{{ \Loogaroo\Parry\Admin\Support\Format::bytes($s->maxBodySize) }}</dd>
          <dt>Max parameters</dt><dd>{{ $s->maxParameters }}</dd>
          <dt>Allowed hosts</dt><dd class="mono break">{{ $s->allowedHosts === [] ? 'not checked' : implode(', ', $s->allowedHosts) }}</dd>
        </dl>
      </section>

      <section class="card" aria-labelledby="cfg-exclusions">
        <div class="card__head"><h2 id="cfg-exclusions" class="card__title">Exclusions</h2></div>
        <dl class="props">
          <dt>Paths</dt><dd class="mono break">{{ $list($s->excludedPaths) }}</dd>
          <dt>Routes</dt><dd class="mono break">{{ $list($s->excludedRoutes) }}</dd>
          <dt>Admin</dt><dd class="mono">{{ $s->adminDomain !== null ? $s->adminDomain.'/' : '' }}{{ $s->adminPath }}/*</dd>
          <dt>Extensions</dt><dd class="mono break">{{ $list($s->staticExtensions) }}</dd>
        </dl>
        @if ($s->parameterExclusions !== [])
          <h3 class="eyebrow">Parameters</h3>
          <ul class="rank">
            @foreach ($s->parameterExclusions as $entry)
              <li><span class="small">
                <span class="mono">{{ implode(', ', array_filter((array) ($entry['parameters'] ?? []), 'is_string')) }}</span>
                · {{ isset($entry['paths']) ? 'paths '.implode(', ', array_filter((array) $entry['paths'], 'is_string')) : 'everywhere' }}
                · {{ isset($entry['categories']) || isset($entry['rules']) ? implode(', ', array_filter([...(array) ($entry['categories'] ?? []), ...(array) ($entry['rules'] ?? [])], 'is_string')) : 'all rules' }}
              </span></li>
            @endforeach
          </ul>
        @endif
      </section>

      <section class="card" aria-labelledby="cfg-ip">
        <div class="card__head"><h2 id="cfg-ip" class="card__title">IPs, bans and flood</h2></div>
        <dl class="props">
          <dt>Allowlist</dt><dd class="mono break">{{ $list($s->allowlist) }}</dd>
          <dt>Blocklist</dt><dd class="mono break">{{ $list($s->blocklist) }}</dd>
          <dt>IPv6 prefix</dt><dd>/{{ $s->ipv6Prefix }}</dd>
          <dt>Auto-ban</dt><dd>{{ $s->autoBan ? $s->autoBanThreshold.' blocked requests / '.$s->autoBanWindowMinutes.' min → '.$s->banMinutes.' min, ×'.$s->banMultiplier.' per repeat offense, '.$s->maxBanMinutes.' min max.' : 'disabled' }}</dd>
          <dt>Repeat offenses</dt><dd>remembered {{ $s->offenseMemoryDays }} days</dd>
          <dt>Brute force</dt><dd>{{ $s->bruteForce ? $s->bruteForceIpAttempts.' failures per IP, '.$s->bruteForceAccountAttempts.' per account / '.$s->bruteForceDecayMinutes.' min' : 'disabled' }}</dd>
          <dt>404 scanning</dt><dd>{{ $s->notFoundScan ? $s->notFoundMax.' responses / '.$s->notFoundDecaySeconds.' s' : 'disabled' }}</dd>
          <dt>Flood</dt><dd>{{ $s->flood ? 'enabled' : 'disabled' }}</dd>
          <dt>Per IP</dt><dd>{{ $s->floodPerIpMax === null ? '—' : $s->floodPerIpMax.' / '.$s->floodPerIpDecay.' s' }}</dd>
          <dt>Global</dt><dd>{{ $s->floodGlobalMax === null ? '—' : $s->floodGlobalMax.' / '.$s->floodGlobalDecay.' s' }}</dd>
          @foreach ($s->floodGroups as $name => $group)
            <dt>Group {{ $name }}</dt><dd><span class="mono">{{ implode(', ', $group['paths']) }}</span> · {{ $group['methods'] === [] ? 'all methods' : implode(', ', $group['methods']) }} · {{ $group['max'] }} / {{ $group['decay'] }} s</dd>
          @endforeach
        </dl>
      </section>

      <section class="card" aria-labelledby="cfg-log">
        <div class="card__head"><h2 id="cfg-log" class="card__title">Logging</h2></div>
        <dl class="props">
          <dt>Channel</dt><dd class="mono">{{ $s->logChannel }}</dd>
          <dt>File</dt><dd class="mono break">{{ $logPath ?? '—' }}</dd>
          <dt>Levels</dt><dd class="mono break">{{ $s->logLevels === [] ? 'default' : collect($s->logLevels)->map(fn ($l, $a) => $a.'='.$l)->implode(', ') }}</dd>
          <dt>Redaction</dt><dd class="mono break">{{ $list($s->redact) }}</dd>
          <dt>Excerpts</dt><dd>{{ $s->maxExcerptLength }} characters</dd>
          <dt>Banned IPs</dt><dd>{{ $s->logBannedRequests ? 'logged' : 'counted only' }}</dd>
        </dl>
      </section>

      <section class="card" aria-labelledby="cfg-stats">
        <div class="card__head"><h2 id="cfg-stats" class="card__title">Cache and statistics</h2></div>
        <dl class="props">
          <dt>Store</dt><dd class="mono">{{ $cacheStore }} ({{ $cacheDriver }})</dd>
          <dt>Prefix</dt><dd class="mono">{{ $s->cachePrefix }}</dd>
          <dt>Statistics</dt><dd>{{ $s->statsEnabled ? $statsStrategy : 'disabled' }}</dd>
          <dt>Sample</dt><dd>{{ rtrim(rtrim(number_format($s->sampleRate * 100, 2, '.', ''), '0'), '.') }}% of requests</dd>
          <dt>Top lists</dt><dd>{{ $s->topSize }} items</dd>
          <dt>Recent incidents</dt><dd>{{ $s->recentSize }}</dd>
          <dt>Retention</dt><dd>{{ $s->statsRetention['minute'] }} min · {{ $s->statsRetention['hour'] }} h · {{ $s->statsRetention['day'] }} d</dd>
        </dl>
      </section>
    </div>

    <section class="card" aria-labelledby="rules">
      <div class="card__head"><h2 id="rules" class="card__title">Rules ({{ $enabledCount }} active at level {{ $s->paranoiaLevel }})</h2><span class="small muted">Select a rule for its explanation and an example</span></div>
      <div class="table-scroll">
        <table class="table table--wide">
          <thead>
            <tr><th scope="col">Id</th><th scope="col">Category</th><th scope="col">Description</th><th scope="col" class="r">Score</th><th scope="col" class="r">Paranoia</th><th scope="col">Status</th></tr>
          </thead>
          <tbody>
            @foreach ($catalog as $i => $entry)
              <tr>
                <td class="nowrap"><a class="link-btn" href="{{ route('parry.config', ['rule' => $entry['signature']->id]) }}" data-rule="{{ $i }}" aria-label="Explain rule {{ $entry['signature']->id }}">{{ $entry['signature']->id }}</a></td>
                <td class="nowrap">{{ $entry['category']->label() }}</td>
                <td>{{ $entry['signature']->description }}@if ($entry['signature']->critical) <span class="badge badge--sm badge--error">critical</span>@endif</td>
                <td class="r num">{{ $entry['signature']->score }}</td>
                <td class="r num">{{ $entry['signature']->paranoia }}</td>
                <td><span class="badge badge--sm {{ $entry['enabled'] ? 'badge--logged' : '' }}">{{ $entry['enabled'] ? 'active' : (in_array($entry['signature']->id, $s->disabledRules, true) ? 'disabled' : 'level '.$entry['signature']->paranoia) }}</span></td>
              </tr>
            @endforeach
          </tbody>
        </table>
      </div>
    </section>

    @if ($guide !== [])
      @include('parry::admin.partials.rule', ['rule' => $guide[$selected ?? 0], 'open' => $selected !== null])
    @endif
@endsection

@push('data')
<script type="application/json" id="parry-rules">@json($guide)</script>
@endpush
