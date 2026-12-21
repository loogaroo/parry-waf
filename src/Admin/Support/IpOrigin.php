<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Admin\Support;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Client\Factory as HttpClient;
use Loogaroo\Parry\Ip\IpMatcher;
use Loogaroo\Parry\Support\GeoDatabase;
use Loogaroo\Parry\Support\ParryCache;
use MaxMind\Db\Reader;
use Throwable;

/**
 * Origin of an IP address, for the incident details: location and operator
 * (local GeoLite2 databases, optional), then owner of the network (RDAP, the
 * public service of the Internet registries).
 *
 * Only called when an administrator opens an incident, never while a request
 * is being inspected.
 */
final class IpOrigin
{
    /** Redirects to the registry in charge of the address (RIPE, APNIC…). */
    private const RDAP = 'https://rdap.arin.net/registry/ip/';

    private const CACHE_SECONDS = 604800;

    /** An unreachable registry is not asked again right away. */
    private const FAILURE_SECONDS = 600;

    public function __construct(
        private readonly Config $config,
        private readonly HttpClient $http,
        private readonly ParryCache $cache,
    ) {}

    /**
     * Labelled values ready to display; null when the IP is invalid.
     *
     * @return array{ip: string, rows: list<array{label: string, value: string}>, note: string}|null
     */
    public function lookup(string $input): ?array
    {
        // IPv6 bans are recorded as a network ("2001:db8::/64").
        $ip = IpMatcher::normalize(explode('/', $input, 2)[0]);
        if ($ip === null) {
            return null;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE) === false) {
            return ['ip' => $ip, 'rows' => [], 'note' => 'Private or reserved address: it has no public origin.'];
        }

        $geo = $this->geo($ip);
        $useRdap = (bool) $this->config->get('parry.ip_origin.rdap', true);
        $rdap = $useRdap ? $this->rdap($ip) : [];

        $rows = [];
        foreach ([...$geo, ...$rdap] as $label => $value) {
            $rows[] = ['label' => $label, 'value' => $value];
        }

        return ['ip' => $ip, 'rows' => $rows, 'note' => match (true) {
            $useRdap && $rdap === [] => 'The Internet registry did not answer. Try again in a few minutes.',
            $rows === [] => 'No information on this address.',
            default => '',
        }];
    }

    /**
     * @return array<string, string>
     */
    private function geo(string $ip): array
    {
        $city = $this->read(GeoDatabase::City, $ip);
        $asn = $this->read(GeoDatabase::Asn, $ip);

        $location = array_unique(array_filter([
            self::text($city, 'city.names.en'),
            self::text($city, 'subdivisions.0.names.en'),
            self::text($city, 'country.names.en'),
        ]));
        $number = self::text($asn, 'autonomous_system_number');

        return array_filter([
            'Location (approx.)' => implode(', ', $location),
            'Operator' => trim(self::text($asn, 'autonomous_system_organization').($number === '' ? '' : " (AS{$number})")),
        ]);
    }

    /**
     * Record of a local MaxMind database; empty when it is not installed or not readable.
     *
     * @return array<mixed>
     */
    private function read(GeoDatabase $database, string $ip): array
    {
        $path = $database->path();
        if (! is_file($path) || ! class_exists(Reader::class)) {
            return [];
        }

        try {
            $reader = new Reader($path);
            $record = $reader->get($ip);
            $reader->close();

            return \is_array($record) ? $record : [];
        } catch (Throwable) {
            return [];
        }
    }

    /**
     * @return array<string, string>
     */
    private function rdap(string $ip): array
    {
        $cache = $this->cache->repository();
        $key = $this->cache->key('ip-origin', $ip);

        $cached = $cache->get($key);
        if (\is_array($cached)) {
            /** @var array<string, string> $cached */
            return $cached;
        }

        try {
            $data = $this->http
                ->accept('application/rdap+json')
                ->connectTimeout(2)
                ->timeout(5)
                ->withOptions(['allow_redirects' => ['max' => 3, 'protocols' => ['https']]])
                ->get(self::RDAP.$ip)
                ->throw()
                ->json();
            $rows = \is_array($data) ? self::network($data) : [];
        } catch (Throwable) {
            $rows = [];
        }

        $cache->put($key, $rows, $rows === [] ? self::FAILURE_SECONDS : self::CACHE_SECONDS);

        return $rows;
    }

    /**
     * Useful part of an RDAP answer (RFC 9083).
     *
     * @param  array<mixed>  $data
     * @return array<string, string>
     */
    private static function network(array $data): array
    {
        $entities = self::entities($data);
        $owner = $contact = $country = $abuse = '';

        foreach ($entities as $entity) {
            $roles = \is_array($entity['roles'] ?? null) ? $entity['roles'] : [];
            $name = self::vcard($entity, 'fn');

            // Technical accounts ("OVH-MNT", "FT-BRX") have their handle as their name.
            $named = $name !== '' && $name !== self::text($entity, 'handle');

            if ($owner === '' && $named && \in_array('registrant', $roles, true)) {
                $owner = $name;
                // ARIN only gives the country as the last line of the postal address.
                $lines = explode("\n", trim(self::vcard($entity, 'adr')));
                $country = trim(end($lines));
            }
            if ($abuse === '' && \in_array('abuse', $roles, true)) {
                $abuse = self::vcard($entity, 'email');
            }
            // Some ranges name no owner: team in charge, never a person.
            if ($named && self::vcard($entity, 'kind') === 'group' && ($contact === '' || \in_array('abuse', $roles, true))) {
                $contact = $name;
            }
        }

        $start = self::text($data, 'startAddress');
        $range = self::text($data, 'cidr0_cidrs.0.v4prefix') ?: self::text($data, 'cidr0_cidrs.0.v6prefix');
        $range = $range !== '' && ! \is_array($data['cidr0_cidrs'][1] ?? null)
            ? $range.'/'.self::text($data, 'cidr0_cidrs.0.length')
            : trim($start.' – '.self::text($data, 'endAddress'), ' –');
        $name = self::text($data, 'name');

        return array_filter([
            'Network owner' => $owner,
            'Network contact' => $owner === '' ? $contact : '',
            // LACNIC repeats the range as the name.
            'Network' => $name === '' || ($start !== '' && str_contains($name, $start)) ? $range : trim("{$name} · {$range}", ' ·'),
            'Registered in' => self::country(self::text($data, 'country')) ?: $country,
            'Abuse contact' => $abuse,
        ]);
    }

    /**
     * Entities of every level, outermost first.
     *
     * @param  array<mixed>  $data
     * @return list<array<mixed>>
     */
    private static function entities(array $data, int $depth = 0): array
    {
        $level = array_values(array_filter(\is_array($data['entities'] ?? null) ? $data['entities'] : [], 'is_array'));
        $nested = [];

        if ($depth < 3) {
            foreach ($level as $entity) {
                array_push($nested, ...self::entities($entity, $depth + 1));
            }
        }

        return [...$level, ...$nested];
    }

    /**
     * Property of an entity's jCard: [name, parameters, type, value].
     *
     * @param  array<mixed>  $entity
     */
    private static function vcard(array $entity, string $property): string
    {
        $card = $entity['vcardArray'][1] ?? null;

        foreach (\is_array($card) ? $card : [] as $item) {
            if (\is_array($item) && ($item[0] ?? null) === $property) {
                return $property === 'adr' ? self::text($item, '1.label') : self::text($item, '3');
            }
        }

        return '';
    }

    private static function country(string $code): string
    {
        if (preg_match('/^[a-z]{2}$/i', $code) !== 1 || ! class_exists(\Locale::class)) {
            return $code;
        }

        return \Locale::getDisplayRegion('-'.$code, 'en') ?: $code;
    }

    /**
     * Scalar at a "dotted.path", as bounded text.
     *
     * @param  array<mixed>  $data
     */
    private static function text(array $data, string $path): string
    {
        $value = data_get($data, $path);

        return \is_scalar($value) ? mb_substr(trim((string) $value), 0, 300) : '';
    }
}
