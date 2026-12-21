<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Logging;

use Monolog\Formatter\FormatterInterface;
use Monolog\LogRecord;

/**
 * Monolog formatter: one JSON line per event (the record context, which
 * holds the full event).
 *
 * JSON encoding escapes line breaks and control characters: no line can be
 * injected into the file.
 */
final class JsonLineFormatter implements FormatterInterface
{
    private const FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR;

    public function format(LogRecord $record): string
    {
        $event = $record->context;

        if (! isset($event['action'])) {
            // Non-Parry message written to this channel: kept in a minimal form.
            $event = [
                'timestamp' => $record->datetime->format('Y-m-d\TH:i:s.vP'),
                'action' => 'message',
                'level' => strtolower($record->level->getName()),
                'message' => $record->message,
            ] + $event;
        }

        return json_encode($event, self::FLAGS)."\n";
    }

    /**
     * @param  array<LogRecord>  $records
     */
    public function formatBatch(array $records): string
    {
        return implode('', array_map($this->format(...), $records));
    }
}
