<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Support\Network;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class NetworkTest extends TestCase
{
    #[Test]
    public function ipv4_addresses_mask_to_their_network(): void
    {
        self::assertSame('198.51.100.0/24', Network::of('198.51.100.7'));
        self::assertSame('198.51.96.0/20', Network::of('198.51.100.7', ipv4Prefix: 20));
        self::assertSame('198.51.100.7/32', Network::of('198.51.100.7', ipv4Prefix: 32));
    }

    #[Test]
    public function ipv6_addresses_mask_to_their_network(): void
    {
        self::assertSame('2001:db8:1:2::/64', Network::of('2001:db8:1:2:aaaa:bbbb:cccc:dddd'));
        self::assertSame('2001:db8::/48', Network::of('2001:db8:0:ffff::1', ipv6Prefix: 48));
    }

    #[Test]
    public function ipv4_mapped_ipv6_addresses_are_treated_as_ipv4(): void
    {
        self::assertSame('198.51.100.0/24', Network::of('::ffff:198.51.100.7'));
        self::assertNotSame(Network::of('::ffff:198.51.100.7'), Network::of('::ffff:203.0.113.7'));
    }

    #[Test]
    public function an_unparseable_address_stands_for_itself(): void
    {
        self::assertSame('not-an-ip', Network::of('not-an-ip'));
        self::assertSame('', Network::of(''));
    }

    #[Test]
    public function out_of_range_prefixes_are_clamped(): void
    {
        self::assertSame('198.51.100.7/32', Network::of('198.51.100.7', ipv4Prefix: 99));
        self::assertSame('0.0.0.0/0', Network::of('198.51.100.7', ipv4Prefix: -1));
        self::assertSame('2001:db8::1/128', Network::of('2001:db8::1', ipv6Prefix: 500));
    }
}
