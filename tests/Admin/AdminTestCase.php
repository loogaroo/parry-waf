<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Tests\Admin;

use Illuminate\Support\Facades\Gate;
use Loogaroo\Parry\Tests\TestCase;

abstract class AdminTestCase extends TestCase
{
    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(random_bytes(32)));
        $app['config']->set('parry.admin.middleware', ['web']);
        $app['config']->set('logging.channels.parry.path', sys_get_temp_dir().'/parry-admin-tests/parry.log');
    }

    protected function setUp(): void
    {
        parent::setUp();

        Gate::define('viewParry', static fn ($user = null): bool => true);
    }
}
