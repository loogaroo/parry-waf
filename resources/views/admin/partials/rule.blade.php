    <dialog class="modal" aria-labelledby="rule-title" data-rule-dialog @if ($open) open @endif>
      <div class="detail">
        <div class="detail__head">
          <h2 id="rule-title" class="card__title"><span class="mono" data-r="id">{{ $rule['id'] }}</span> · <span data-r="title">{{ $rule['title'] }}</span></h2>
          <form class="inline-form detail__close" method="dialog"><button class="btn btn--sm" type="submit">Close</button></form>
        </div>
        <section>
          <h3 class="eyebrow">What it detects</h3>
          <p data-r="detects">{{ $rule['detects'] }}</p>
        </section>
        <section data-r-section="example" @if ($rule['example'] === '') hidden @endif>
          <h3 class="eyebrow">Example</h3>
          <code class="code-block" data-r="example">{{ $rule['example'] }}</code>
        </section>
        <section>
          <h3 class="eyebrow">Possible consequences</h3>
          <p data-r="risk">{{ $rule['risk'] }}</p>
        </section>
        <section>
          <h3 class="eyebrow">What Parry does</h3>
          <p data-r="effect">{{ $rule['effect'] }}</p>
        </section>
        <section>
          <h3 class="eyebrow">About this attack: <span data-r="category">{{ $rule['category'] }}</span></h3>
          <p data-r="attack">{{ $rule['attack'] }}</p>
        </section>
        <section>
          <h3 class="eyebrow">Possible false positives</h3>
          <p data-r="legitimate">{{ $rule['legitimate'] }}</p>
        </section>
        <div class="actions">
          <a class="btn" href="{{ $rule['incidents'] }}" data-r-link="incidents">Matching incidents</a>
          <a class="btn" href="{{ route('parry.tester') }}">Test a payload</a>
        </div>
      </div>
    </dialog>
