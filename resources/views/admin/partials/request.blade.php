@if ($incident['summary'] !== '')<strong>—</strong> {{ $incident['summary'] }}@else<strong>{{ $incident['method'] }}</strong> {{ $incident['uri'] }}@endif
