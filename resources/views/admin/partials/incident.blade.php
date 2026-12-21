    <dialog class="modal" aria-labelledby="detail-title" data-detail data-ban-url="{{ route('parry.ip.ban') }}" data-unban-url="{{ route('parry.ip.unban') }}" @if ($open) open @endif>
      <div class="detail">
        <div class="detail__head">
          <h2 id="detail-title" class="card__title">Incident details</h2>
          <span class="badge {{ $current['badge'] }}" data-d="badge">{{ $current['label'] }}</span>
          <form class="inline-form detail__close" method="dialog"><button class="btn btn--sm" type="submit">Close</button></form>
        </div>
        <p class="mono small muted break" data-d="id">{{ $current['id'] }}</p>
        <div class="detail__cols">
          <section aria-labelledby="detail-request">
            <h3 id="detail-request" class="eyebrow">Request</h3>
            <dl class="props">
              <dt>Date</dt><dd data-d="date">{{ $current['date'] }}</dd>
              <dt>Request</dt><dd class="mono break"><strong data-d="method">{{ $current['method'] }}</strong> <span data-d="uri">{{ $current['uri'] }}</span></dd>
              <dt>Route</dt><dd class="mono" data-d="route">{{ $current['route'] }}</dd>
              <dt>User agent</dt><dd class="break" data-d="ua">{{ $current['ua'] }}</dd>
              <dt>User</dt><dd data-d="user">{{ $current['user'] }}</dd>
              <dt>Score</dt><dd><strong data-d="score">{{ $current['score'] }}</strong> <span class="muted">/ threshold {{ $current['threshold'] !== '' ? $current['threshold'] : $settings->blockThreshold }}</span></dd>
            </dl>
          </section>
          <section aria-labelledby="detail-origin">
            <h3 id="detail-origin" class="eyebrow">IP origin</h3>
            <dl class="props">
              <dt>IP</dt><dd class="mono" data-d="ip">{{ $current['ip'] }}</dd>
            </dl>
            <dl class="props" data-d="origin"></dl>
            <p class="small muted" data-d="origin-note">Enable JavaScript to look up this address.</p>
          </section>
        </div>
        <h3 class="eyebrow">Triggered rules</h3>
        <div class="matches" data-d="matches">
          @forelse ($current['matches'] as $match)
            <div class="match">
              <div class="match__head"><span><span class="mono num">{{ $match['rule'] }}</span> · {{ $match['cat'] }}</span><span class="num">{{ $match['score'] }}</span></div>
              <p class="match__target">Target: <span class="mono">{{ $match['target'] }}</span></p>
              <code class="code-block">{{ $match['excerpt'] }}</code>
            </div>
          @empty
            <p class="muted small">{{ $current['summary'] !== '' ? $current['summary'] : 'No rule (incident unrelated to inspection).' }}</p>
          @endforelse
        </div>
        <div class="actions">
          <form class="inline-form" method="post" action="{{ $current['kind'] === 'banned' ? route('parry.ip.unban') : route('parry.ip.ban') }}" data-d="ban-form">
            @csrf
            <input type="hidden" name="ip" value="{{ $current['ip'] }}" data-d="ban-ip">
            <input type="hidden" name="duration" value="24h">
            <input type="hidden" name="reason" value="From incident {{ $current['id'] }}" data-d="ban-reason">
            <button class="btn btn--primary" type="submit" data-d="ban-label">{{ $current['kind'] === 'banned' ? 'Unban IP' : 'Ban IP for 24h' }}</button>
          </form>
          <a class="btn" href="{{ route('parry.tester') }}">Test a payload</a>
          <button class="btn" type="button" data-copy-incident>Copy JSON</button>
        </div>
      </div>
    </dialog>
