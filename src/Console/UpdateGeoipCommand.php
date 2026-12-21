<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Console;

use Illuminate\Console\Command;
use Illuminate\Http\Client\Factory as HttpClient;
use Loogaroo\Parry\Support\GeoDatabase;
use MaxMind\Db\Reader;
use RuntimeException;
use Throwable;

/**
 * Downloads the GeoLite2 databases (location and operator of IP addresses in
 * the admin) with the MaxMind account of the application.
 */
final class UpdateGeoipCommand extends Command
{
    private const URL = 'https://download.maxmind.com/geoip/databases/%s/download?suffix=tar.gz';

    /** MaxMind limits the number of downloads per day. */
    private const FRESH_SECONDS = 86400;

    protected $signature = 'parry:update-geoip {--force : Download even if the databases are less than a day old}';

    protected $description = 'Downloads the GeoLite2 databases from MaxMind.';

    public function handle(HttpClient $http): int
    {
        if (! class_exists(Reader::class)) {
            $this->components->error('The database reader is missing: composer require maxmind-db/reader');

            return self::FAILURE;
        }

        $account = config('parry.ip_origin.maxmind_account_id');
        $key = config('parry.ip_origin.maxmind_license_key');
        if (! \is_scalar($account) || ! \is_scalar($key) || (string) $account === '' || (string) $key === '') {
            $this->components->error('Set MAXMIND_ACCOUNT_ID and MAXMIND_LICENSE_KEY in .env.');

            return self::FAILURE;
        }

        $status = self::SUCCESS;

        foreach (GeoDatabase::cases() as $database) {
            $path = $database->path();

            if (! $this->option('force') && is_file($path) && time() - (int) filemtime($path) < self::FRESH_SECONDS) {
                $this->components->info("{$database->value}: already up to date.");

                continue;
            }

            try {
                $this->download($http, $database, $path, (string) $account, (string) $key);
                $this->components->info("{$database->value}: downloaded to {$path}");
            } catch (RuntimeException $e) {
                $this->components->error("{$database->value}: {$e->getMessage()}");
                $status = self::FAILURE;
            }
        }

        return $status;
    }

    /**
     * Replaces the database only once the new one has been checked.
     */
    private function download(HttpClient $http, GeoDatabase $database, string $path, string $account, string $key): void
    {
        $directory = \dirname($path);
        if ((! is_dir($directory) && ! @mkdir($directory, 0755, true) && ! is_dir($directory)) || ! is_writable($directory)) {
            throw new RuntimeException("{$directory} is not writable.");
        }

        $archive = $path.'.tar.gz';
        $temporary = $path.'.tmp';

        try {
            try {
                $status = $http
                    ->withBasicAuth($account, $key)
                    ->connectTimeout(10)
                    ->timeout(300)
                    ->withOptions(['allow_redirects' => ['max' => 3, 'protocols' => ['https']]])
                    ->sink($archive)
                    ->get(\sprintf(self::URL, $database->value))
                    ->status();
            } catch (Throwable) {
                // The original message may contain a signed download URL.
                throw new RuntimeException('the download failed (network error).');
            }

            if ($status !== 200) {
                throw new RuntimeException(match ($status) {
                    401, 403 => 'MaxMind refused the account ID or the license key.',
                    429 => 'the daily download limit of the MaxMind account is reached.',
                    default => "MaxMind answered with status {$status}.",
                });
            }

            self::extract($archive, $database->value.'.mmdb', $temporary);
            self::check($temporary, $database);

            if (! @rename($temporary, $path)) {
                throw new RuntimeException("{$path} could not be replaced.");
            }
        } finally {
            @unlink($archive);
            @unlink($temporary);
        }
    }

    /**
     * Copies a single file out of a .tar.gz archive. Paths stored in the
     * archive are never used.
     */
    private static function extract(string $archive, string $file, string $target): void
    {
        $input = @gzopen($archive, 'rb');
        $output = @fopen($target, 'wb');

        try {
            if ($input === false || $output === false) {
                throw new RuntimeException('the archive could not be opened.');
            }

            while (\strlen($header = (string) gzread($input, 512)) === 512 && $header[0] !== "\0") {
                $size = (int) octdec(trim(substr($header, 124, 12), "\0 "));

                if (basename(rtrim(substr($header, 0, 100), "\0")) !== $file) {
                    gzseek($input, (int) (ceil($size / 512) * 512), SEEK_CUR);

                    continue;
                }

                while ($size > 0 && ($chunk = (string) gzread($input, min($size, 1048576))) !== '') {
                    if (fwrite($output, $chunk) !== \strlen($chunk)) {
                        throw new RuntimeException('the disk is full.');
                    }
                    $size -= \strlen($chunk);
                }

                if ($size === 0) {
                    return;
                }
                break;
            }

            throw new RuntimeException('the archive is incomplete.');
        } finally {
            if ($input !== false) {
                gzclose($input);
            }
            if ($output !== false) {
                fclose($output);
            }
        }
    }

    private static function check(string $file, GeoDatabase $database): void
    {
        try {
            $reader = new Reader($file);
            $type = $reader->metadata()->databaseType;
            $reader->close();
        } catch (Throwable) {
            $type = null;
        }

        if ($type !== $database->value) {
            throw new RuntimeException('the downloaded database is invalid.');
        }
    }
}
