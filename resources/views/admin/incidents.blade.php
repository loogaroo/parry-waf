@extends('parry::admin.layout')

@php($current = $incidents[$selected] ?? null)

@section('content')
    <div class="page-head">
      <div>
        <h1>Incidents</h1>
        <p class="page-head__sub">Last {{ \Loogaroo\Parry\Admin\Support\Format::number($settings->recentSize) }} incidents kept in the cache · {{ \Loogaroo\Parry\Admin\Support\Format::number($total) }} matching the filters</p>
      </div>
      <div class="page-head__actions">
        <a class="btn" href="{{ route('parry.api.incidents', array_filter($filters)) }}">Export as JSON</a>
      </div>
    </div>

    <form class="card filters" method="get" action="{{ route('parry.incidents') }}" aria-label="Filters">
      <label class="field">Period
        <select class="select" name="period">
          <option value="">Whole buffer</option>
          @foreach (['1h' => 'Last hour', '24h' => 'Last 24 hours', '7d' => 'Last 7 days', '30d' => 'Last 30 days'] as $value => $label)
            <option value="{{ $value }}" @selected($filters['period'] === $value)>{{ $label }}</option>
          @endforeach
        </select>
      </label>
      <label class="field">Action
        <select class="select" name="action">
          <option value="">All</option>
          @foreach ($actions as $value => $label)
            <option value="{{ $value }}" @selected($filters['action'] === $value)>{{ $label }}</option>
          @endforeach
        </select>
      </label>
      <label class="field">Category
        <select class="select" name="category">
          <option value="">All</option>
          @foreach ($categories as $value => $label)
            <option value="{{ $value }}" @selected($filters['category'] === $value)>{{ $label }}</option>
          @endforeach
        </select>
      </label>
      <label class="field field--grow">IP, path, rule or incident
        <input class="input" type="search" name="q" value="{{ $filters['q'] }}" placeholder="203.0.113.47, /login, SQLI-001…">
      </label>
      <button class="btn btn--primary" type="submit">Filter</button>
    </form>

    <section class="card" aria-label="Incident list">
      <div class="table-scroll">
        <table class="table table--incidents">
          <thead>
            <tr><th scope="col">Time</th><th scope="col">Incident</th><th scope="col">IP</th><th scope="col">Request</th><th scope="col" class="r">Score</th><th scope="col">Action</th></tr>
          </thead>
          <tbody>
            @forelse ($incidents as $i => $incident)
              <tr @class(['is-selected' => $open && $i === $selected]) data-row="{{ $i }}">
                <td class="muted nowrap num">{{ $incident['time'] }}</td>
                <td><a class="link-btn" href="{{ route('parry.incidents', array_filter($filters + ['page' => $pageNumber, 'id' => $incident['id']])) }}" data-incident="{{ $i }}" aria-label="Show the details of incident {{ $incident['id'] }}">{{ $incident['short'] }}</a></td>
                <td class="mono nowrap">{{ $incident['ip'] }}</td>
                <td class="mono cell-trunc cell-trunc--narrow">@include('parry::admin.partials.request', ['incident' => $incident])</td>
                <td class="r num">{{ $incident['score'] }}</td>
                <td><span class="badge {{ $incident['badge'] }}">{{ $incident['label'] }}</span></td>
              </tr>
            @empty
              <tr><td colspan="6" class="muted">No incident matches the filters.</td></tr>
            @endforelse
          </tbody>
        </table>
      </div>
      <div class="pager">
        <span>{{ $total === 0 ? '0' : (($pageNumber - 1) * $perPage + 1).'–'.min($total, $pageNumber * $perPage) }} of {{ \Loogaroo\Parry\Admin\Support\Format::number($total) }}</span>
        <div class="pager__btns">
          @if ($pageNumber > 1)
            <a class="btn btn--sm" href="{{ route('parry.incidents', array_filter($filters + ['page' => $pageNumber - 1])) }}">Previous</a>
          @else
            <button class="btn btn--sm" type="button" disabled>Previous</button>
          @endif
          @if ($pageNumber < $pages)
            <a class="btn btn--sm" href="{{ route('parry.incidents', array_filter($filters + ['page' => $pageNumber + 1])) }}">Next</a>
          @else
            <button class="btn btn--sm" type="button" disabled>Next</button>
          @endif
        </div>
      </div>
    </section>

    @if ($current !== null)
      @include('parry::admin.partials.incident', ['current' => $current, 'open' => $open])
    @endif
@endsection

@push('data')
<script type="application/json" id="parry-incidents">@json($incidents)</script>
@endpush
