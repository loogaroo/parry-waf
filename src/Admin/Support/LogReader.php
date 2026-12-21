<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Support;

/**
 * Reads Parry log files from the end, in chunks, without ever loading the
 * whole file into memory.
 */
final class LogReader
{
    private const CHUNK = 65536;

    /** Maximum number of bytes scanned per page (bounds the cost of a search). */
    private const MAX_SCAN = 8 * 1024 * 1024;

    /**
     * @param  string  $path  Configured channel path ("storage/logs/parry.log"): the daily files
     *                        "parry-YYYY-MM-DD.log" are found from it.
     */
    public function __construct(
        private readonly string $path,
    ) {}

    /**
     * Available files, most recent first.
     *
     * @return list<array{name: string, size: int, modified: int}>
     */
    public function files(): array
    {
        $directory = \dirname($this->path);
        $stem = pathinfo($this->path, PATHINFO_FILENAME);
        $extension = pathinfo($this->path, PATHINFO_EXTENSION);
        $pattern = $directory.'/'.$stem.'*'.($extension !== '' ? '.'.$extension : '');

        $files = [];
        foreach (glob($pattern) ?: [] as $file) {
            $name = basename($file);
            if (! is_file($file) || preg_match('/^'.preg_quote($stem, '/').'(?:-\d{4}-\d{2}-\d{2})?'.preg_quote($extension !== '' ? '.'.$extension : '', '/').'$/', $name) !== 1) {
                continue;
            }
            $files[] = ['name' => $name, 'size' => (int) filesize($file), 'modified' => (int) filemtime($file)];
        }

        usort($files, static fn (array $a, array $b): int => [$b['modified'], $b['name']] <=> [$a['modified'], $a['name']]);

        return $files;
    }

    /**
     * Absolute path of a listed file (allowlist); null when unknown.
     */
    public function resolve(?string $name): ?string
    {
        foreach ($this->files() as $file) {
            if ($name === null || $file['name'] === $name) {
                return \dirname($this->path).'/'.$file['name'];
            }
        }

        return null;
    }

    /**
     * Lines of a file, most recent first.
     *
     * @param  int|null  $before  Position (bytes) before which to read: pagination towards the past.
     * @param  callable(string): bool|null  $filter
     * @return array{lines: list<string>, next: int|null, scanned: int}
     */
    public function tail(string $file, int $limit = 50, ?int $before = null, ?callable $filter = null): array
    {
        $handle = @fopen($file, 'rb');
        if ($handle === false) {
            return ['lines' => [], 'next' => null, 'scanned' => 0];
        }

        try {
            $stat = fstat($handle);
            $size = $stat === false ? 0 : $stat['size'];
            $position = $before === null ? $size : max(0, min($before, $size));
            $buffer = '';
            $lines = [];
            $scanned = 0;
            // Start position of the oldest fully read line.
            $cursor = $position;

            while ($position > 0 && \count($lines) < $limit && $scanned < self::MAX_SCAN) {
                $read = min(self::CHUNK, $position);
                $position -= $read;
                fseek($handle, $position);
                $buffer = (string) fread($handle, $read).$buffer;
                $scanned += $read;

                // Every complete line of the buffer, except the first one (possibly truncated).
                $parts = explode("\n", $buffer);
                $buffer = (string) array_shift($parts);
                $offset = $position + \strlen($buffer) + 1;
                $offsets = [];
                foreach ($parts as $part) {
                    $offsets[] = $offset;
                    $offset += \strlen($part) + 1;
                }

                for ($i = \count($parts) - 1; $i >= 0 && \count($lines) < $limit; $i--) {
                    $cursor = $offsets[$i];
                    $line = rtrim($parts[$i], "\r");
                    if ($line !== '' && ($filter === null || $filter($line))) {
                        $lines[] = $line;
                    }
                }

                if (\count($lines) >= $limit) {
                    break;
                }
            }

            // Start of the file reached: the first line is complete.
            if ($position === 0 && \count($lines) < $limit && $buffer !== '') {
                $cursor = 0;
                $line = rtrim($buffer, "\r");
                if ($line !== '' && ($filter === null || $filter($line))) {
                    $lines[] = $line;
                }
            }

            return ['lines' => $lines, 'next' => $cursor > 0 ? $cursor : null, 'scanned' => $scanned];
        } finally {
            fclose($handle);
        }
    }
}
