<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Loogaroo\Parry\Admin\Http\Controllers\AssetController;
use Loogaroo\Parry\Admin\Http\Controllers\ConfigController;
use Loogaroo\Parry\Admin\Http\Controllers\DashboardController;
use Loogaroo\Parry\Admin\Http\Controllers\IncidentsController;
use Loogaroo\Parry\Admin\Http\Controllers\IpController;
use Loogaroo\Parry\Admin\Http\Controllers\IpOriginController;
use Loogaroo\Parry\Admin\Http\Controllers\LogsController;
use Loogaroo\Parry\Admin\Http\Controllers\TesterController;
use Loogaroo\Parry\Admin\Http\Controllers\TopController;
use Loogaroo\Parry\Admin\Http\Middleware\Authorize;
use Loogaroo\Parry\Admin\Http\Middleware\SecurityHeaders;
use Loogaroo\Parry\Settings;

/*
 * Routes of the Parry administration interface.
 * Only loaded when "parry.admin.enabled" is true.
 */

$settings = app(Settings::class);
$middleware = config('parry.admin.middleware', ['web', 'auth']);

Route::group([
    'prefix' => $settings->adminPath,
    'domain' => $settings->adminDomain,
    'middleware' => [...(is_array($middleware) ? $middleware : [$middleware]), Authorize::class, SecurityHeaders::class],
    'as' => 'parry.',
], static function (): void {
    Route::get('/', DashboardController::class)->name('dashboard');
    Route::get('incidents', [IncidentsController::class, 'index'])->name('incidents');
    Route::get('top', TopController::class)->name('top');
    Route::get('ip', [IpController::class, 'index'])->name('ip');
    Route::post('ip/ban', [IpController::class, 'ban'])->name('ip.ban');
    Route::post('ip/unban', [IpController::class, 'unban'])->name('ip.unban');
    Route::post('ip/allow', [IpController::class, 'allow'])->name('ip.allow');
    Route::get('logs', [LogsController::class, 'index'])->name('logs');
    Route::get('logs/download', [LogsController::class, 'download'])->name('logs.download');
    Route::get('config', ConfigController::class)->name('config');
    Route::get('tester', [TesterController::class, 'index'])->name('tester');
    Route::post('tester', [TesterController::class, 'run'])->name('tester.run');

    Route::get('api/stats', [DashboardController::class, 'stats'])->name('api.stats');
    Route::get('api/incidents', [IncidentsController::class, 'export'])->name('api.incidents');
    Route::get('api/ip', IpOriginController::class)->name('api.ip');
    Route::post('api/test', [TesterController::class, 'run'])->name('api.test');

    Route::get('assets/{file}', AssetController::class)
        ->where('file', 'parry\.css|parry\.js|favicon\.svg')
        ->name('asset');
});
