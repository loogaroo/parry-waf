@extends('parry::admin.layout')

@section('content')
    <div class="page-head">
      <div>
        <h1>Payload tester</h1>
        <p class="page-head__sub">Checks which rules react to a value. Nothing is logged or counted in the statistics.</p>
      </div>
    </div>

    <div class="split">
      <form class="card form-stack split__half" method="post" action="{{ route('parry.tester.run') }}" aria-labelledby="input-title" data-tester-form>
        @csrf
        <h2 id="input-title" class="card__title">Value to analyze</h2>
        <div class="stack">
          <span class="field">Examples</span>
          <div class="chips" role="group" aria-label="Examples">
            @foreach ($presets as $i => $preset)
              <button class="chip" type="button" data-preset="{{ $i }}" aria-pressed="{{ $selectedPreset === $i ? 'true' : 'false' }}">{{ $preset['label'] }}</button>
            @endforeach
          </div>
        </div>
        <label class="field field--strong">Raw payload
          <textarea class="textarea" name="payload" rows="5" spellcheck="false" maxlength="{{ $settings->maxValueLength }}" data-payload>{{ $input['payload'] }}</textarea>
        </label>
        <div class="row-fields">
          <label class="field field--strong">Target
            <select class="select" name="target" data-target>
              @foreach ($targets as $value => $label)
                <option value="{{ $value }}" @selected($input['target'] === $value)>{{ $label }}</option>
              @endforeach
            </select>
          </label>
          <label class="field field--strong">Paranoia
            <select class="select" name="paranoia">
              @foreach ([1, 2, 3, 4] as $level)
                <option value="{{ $level }}" @selected($input['paranoia'] === $level)>{{ $level }}{{ $level === $settings->paranoiaLevel ? ' (configured)' : '' }}</option>
              @endforeach
            </select>
          </label>
        </div>
        <div><button class="btn btn--primary" type="submit">Analyze</button></div>
      </form>

      <section class="card stack split__half" aria-labelledby="result-title" aria-live="polite" data-result>
        <h2 id="result-title" class="card__title">Result</h2>
        <div class="verdict {{ $result['verdict'] === 'blocked' ? 'verdict--blocked' : 'verdict--allowed' }}" data-r="verdict">
          <span class="verdict__title" data-r="title">{{ $result['title'] }}</span>
          <span class="verdict__score">Score <span data-r="score">{{ $result['score'] }}</span> / threshold {{ $result['threshold'] }}</span>
        </div>
        <div class="stack" data-r="details">
          <h3 class="eyebrow">Normalization</h3>
          <ol class="steps" data-r="steps">
            @foreach ($result['steps'] as $step)
              <li><span class="small muted">{{ $step['label'] }}</span><code class="code-block">{{ $step['value'] }}</code></li>
            @endforeach
          </ol>
          <h3 class="eyebrow">Triggered rules</h3>
          <div class="matches" data-r="matches">
            @forelse ($result['matches'] as $match)
              <div class="match">
                <div class="match__head"><span><span class="mono num">{{ $match['rule'] }}</span> · {{ $match['name'] }}</span><span class="num">{{ $match['score'] }}</span></div>
                <code class="mono small break">{{ $match['fragment'] }}</code>
              </div>
            @empty
              <p class="muted">No rule triggered at paranoia level {{ $result['paranoia'] }}.</p>
            @endforelse
          </div>
        </div>
      </section>
    </div>
@endsection

@push('data')
<script type="application/json" id="parry-presets">@json($presets)</script>
@endpush
