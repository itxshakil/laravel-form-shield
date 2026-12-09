<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/** `view:cache` compiles every registered view, rendered or not, so each one has to compile in the app it ships to. */
final class ViewCacheTest extends TestCase
{
    protected function tearDown(): void
    {
        Artisan::call('view:clear');

        parent::tearDown();
    }

    #[Test]
    public function views_cache_without_pulse(): void
    {
        $code = Artisan::call('view:cache');

        self::assertSame(0, $code, Artisan::output());
    }
}
