<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Fixtures\Cache;

use Illuminate\Cache\ArrayStore;

/** "array" store that counts reads and writes. */
final class SpyStore extends ArrayStore
{
    /** @var list<string> */
    public array $writes = [];

    /** @var list<string> */
    public array $reads = [];

    public function get($key)
    {
        $this->reads[] = (string) $key;

        return parent::get($key);
    }

    public function put($key, $value, $seconds)
    {
        $this->writes[] = 'put '.$key;

        return parent::put($key, $value, $seconds);
    }

    public function increment($key, $value = 1)
    {
        $this->writes[] = 'increment '.$key;

        return parent::increment($key, $value);
    }

    public function decrement($key, $value = 1)
    {
        $this->writes[] = 'decrement '.$key;

        return parent::decrement($key, $value);
    }

    public function forever($key, $value)
    {
        $this->writes[] = 'forever '.$key;

        return parent::forever($key, $value);
    }

    public function forget($key)
    {
        $this->writes[] = 'forget '.$key;

        return parent::forget($key);
    }
}
