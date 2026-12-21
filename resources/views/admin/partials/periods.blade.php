@php
    $periods = ['1h' => '1h', '24h' => '24h', '7d' => '7d', '30d' => '30d'];
@endphp
<nav class="pills" aria-label="Period">
  @foreach ($periods as $value => $label)
    <a class="pill" href="{{ route($route, ['period' => $value]) }}" data-period="{{ $value }}" @if (\Loogaroo\Parry\Stats\Period::fromInput($value) === $period) aria-current="true" @endif>{{ $label }}</a>
  @endforeach
</nav>
