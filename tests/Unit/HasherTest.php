<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class HasherTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.hash_key', 'a-dedicated-hash-key');
    }

    #[Test]
    public function it_hashes_with_hmac_sha256_and_the_configured_key(): void
    {
        self::assertSame(hash_hmac('sha256', '203.0.113.9', 'a-dedicated-hash-key'), Hasher::ip('203.0.113.9'));
        self::assertSame(hash_hmac('sha256', 'jane@example.com', 'a-dedicated-hash-key'), Hasher::email('  Jane@Example.com '));
    }

    #[Test]
    public function the_network_hash_uses_the_policys_prefix(): void
    {
        config()->set('form-shield.profiles.wide', ['rate_limits' => ['network_prefix' => ['ipv4' => 16, 'ipv6' => 48]]]);

        self::assertSame(
            hash_hmac('sha256', '203.0.0.0/16', 'a-dedicated-hash-key'),
            Hasher::network('203.0.113.9', FormShield::policy('wide')),
        );
        self::assertSame(
            hash_hmac('sha256', '203.0.113.0/24', 'a-dedicated-hash-key'),
            Hasher::network('203.0.113.9', FormShield::policy('default')),
        );
    }

    #[Test]
    public function an_unset_key_falls_back_to_a_derived_key_without_logging(): void
    {
        // doctor reports the missing key; a warning on every worker's first
        // inspection would only add noise.
        config()->set('form-shield.hash_key', null);
        Log::shouldReceive('warning')->never();

        $first = Hasher::ip('203.0.113.9');

        self::assertSame(64, strlen($first));
        self::assertNotSame(hash_hmac('sha256', '203.0.113.9', 'a-dedicated-hash-key'), $first);
        self::assertSame($first, Hasher::ip('203.0.113.9'));
    }

    #[Test]
    public function the_fallback_key_is_an_hkdf_of_app_key(): void
    {
        config()->set('form-shield.hash_key', '');

        $key = hash_hkdf('sha256', str_repeat('k', 32), 32, 'form-shield-hash');

        self::assertSame(hash_hmac('sha256', 'x@example.com', $key), Hasher::email('x@example.com'));
    }
}
