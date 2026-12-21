@extends('parry::admin.layout')

@php
    $filters = array_filter(['file' => $current, 'level' => $level, 'q' => $q]);
    $link = static fn (array $segment): string => route('parry.logs', $segment['type'] === 'incident'
        ? array_filter($filters + ['before' => $before, 'id' => $segment['text']])
        : ['q' => $segment['text']] + $filters);
@endphp

@section('content')
    <div class="page-head">
      <div>
        <h1>Logs</h1>
        <p class="page-head__sub">
          @if ($current !== null)
            Reading {{ $current }} from the end · one JSON line per event
          @elseif ($path === null)
            The "{{ $settings->logChannel }}" channel does not write to a file: no log to show.
          @else
            No log file yet ({{ $path }}).
          @endif
        </p>
      </div>
    </div>

    <form class="card filters" method="get" action="{{ route('parry.logs') }}" aria-label="Log filters">
      <label class="field">File
        <select class="select" name="file">
          @forelse ($files as $file)
            <option value="{{ $file['name'] }}" @selected($file['name'] === $current)>{{ $file['label'] }}</option>
          @empty
            <option value="">—</option>
          @endforelse
        </select>
      </label>
      <label class="field">Level
        <select class="select" name="level">
          <option value="">All</option>
          @foreach ($levels as $value)
            <option value="{{ $value }}" @selected($level === $value)>{{ $value }}</option>
          @endforeach
        </select>
      </label>
      <label class="field field--grow">Search
        <input class="input" type="search" name="q" value="{{ $q }}" placeholder="IP, rule, incident_id…">
      </label>
      <button class="btn btn--primary" type="submit">Filter</button>
      @if ($current !== null)
        <a class="btn" href="{{ route('parry.logs.download', ['file' => $current]) }}">Download</a>
      @endif
    </form>

    <section class="card card--flush" aria-label="Log lines">
      <ul class="log">
        @forelse ($lines as $i => $line)
          <li @class(['is-selected' => $selected !== null && $line['incident'] === $selected]) @if ($line['incident'] !== null) data-row="{{ $line['incident'] }}" @endif>
            <details class="log__item" @if ($selected === null ? $i === 0 : $line['incident'] === $selected) open @endif>
              <summary>
                <span class="log__time">{{ $line['time'] }}</span>
                <span class="log__level"><span class="badge badge--sm {{ $line['badge'] }}">{{ $line['level'] }}</span></span>
                <span class="log__action">{{ $line['action'] }}</span>
                <span class="log__raw">{{ $line['raw'] }}</span>
              </summary>
              <pre class="log__pre">@foreach ($line['segments'] as $segment)@if ($segment['type'] === 'text' || ($segment['type'] === 'incident' && $line['incident'] === null)){{ $segment['text'] }}@elseif ($segment['type'] === 'incident')<a href="{{ $link($segment) }}" data-incident="{{ $line['incident'] }}" title="Show the incident details">{{ $segment['text'] }}</a>@else<a href="{{ $link($segment) }}" title="Filter the log on this value">{{ $segment['text'] }}</a>@endif
@endforeach</pre>
            </details>
          </li>
        @empty
          <li class="log-foot muted">{{ $q !== '' || $level !== '' ? 'No line matches the filters' : 'No line' }}.</li>
        @endforelse
      </ul>
      <div class="log-foot">
        <span>{{ count($lines) }} line(s) shown, most recent first · sensitive values are redacted when written</span>
        @if ($next !== null)
          <a class="btn btn--sm" href="{{ route('parry.logs', $filters + ['before' => $next]) }}">Older lines</a>
        @endif
      </div>
    </section>

    @if ($incidents !== [])
      @include('parry::admin.partials.incident', ['current' => $incidents[$selected ?? 0], 'open' => $selected !== null])
    @endif
@endsection

@push('data')
<script type="application/json" id="parry-incidents">@json($incidents)</script>
@endpush
