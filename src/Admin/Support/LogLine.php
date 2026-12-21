<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Support;

/**
 * Splits a logged event, pretty-printed as JSON, into plain and linkable
 * pieces (incident id, IP, rules). Values stay plain text: escaping is done
 * by Blade.
 */
final class LogLine
{
    /**
     * Linkable values, recognized by their place in the document: JSON
     * escapes line breaks, so a logged value cannot forge a line.
     */
    private const LINKABLE = '/^(?: {4}"(?<key>incident_id|ip)": | {12}"rule": | {8}(?="))"\K[^"\\\\\n]+(?=",?$)/m';

    /**
     * @param  array<mixed>  $event
     * @return list<array{text: string, type: 'text'|'incident'|'ip'|'rule'}>
     */
    public static function segments(array $event): array
    {
        $json = (string) json_encode($event, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $rules = \is_array($event['rules'] ?? null) ? $event['rules'] : [];
        $segments = [];
        $position = 0;

        preg_match_all(self::LINKABLE, $json, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);

        foreach ($matches as $match) {
            [$value, $offset] = $match[0];
            $type = match ($match['key'][0] ?? '') {
                'incident_id' => 'incident',
                'ip' => 'ip',
                default => 'rule',
            };

            // Lists other than "rules" (categories) are left as is.
            if ($type === 'rule' && ! \in_array($value, $rules, true)) {
                continue;
            }

            $segments[] = ['text' => substr($json, $position, $offset - $position), 'type' => 'text'];
            $segments[] = ['text' => $value, 'type' => $type];
            $position = $offset + \strlen($value);
        }

        $segments[] = ['text' => substr($json, $position), 'type' => 'text'];

        return $segments;
    }
}
