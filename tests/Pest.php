<?php

declare(strict_types=1);

use Loogaroo\Parry\Tests\Admin\AdminTestCase;
use Loogaroo\Parry\Tests\TestCase;

pest()->extend(TestCase::class)->in('Unit', 'Feature');
pest()->extend(AdminTestCase::class)->in('Admin');
