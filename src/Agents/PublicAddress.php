<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Whether an address is on the public internet, so a fetch the request
 * chose can't reach the server's own network.
 *
 * Refused: private, loopback, link-local, CGNAT, multicast, documentation,
 * benchmarking and reserved ranges, for IPv4 and IPv6. An IPv4-mapped or
 * NAT64 IPv6 address is checked as the IPv4 address it carries. IPv6 must
 * be global unicast (2000::/3).
 *
 * @internal
 */
final class PublicAddress
{
    private const array REFUSED_V4 = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.0.0.0/24',
        '192.0.2.0/24',
        '192.88.99.0/24',
        '192.168.0.0/16',
        '198.18.0.0/15',
        '198.51.100.0/24',
        '203.0.113.0/24',
        '224.0.0.0/4',
        '240.0.0.0/4',
    ];

    private const array REFUSED_V6 = [
        '2001::/23',
        '2001:db8::/32',
        '2002::/16',
        '3fff::/20',
    ];

    public static function check(string $address): bool
    {
        $packed = filter_var($address, FILTER_VALIDATE_IP) === false ? false : inet_pton($address);

        if ($packed === false) {
            return false;
        }

        if (strlen($packed) === 4) {
            return ! IpUtils::checkIp($address, self::REFUSED_V4);
        }

        // ::ffff:a.b.c.d (mapped) and 64:ff9b::a.b.c.d (NAT64) carry an IPv4 address.
        if (str_starts_with($packed, str_repeat("\0", 10)."\xff\xff") || str_starts_with($packed, "\x00\x64\xff\x9b".str_repeat("\0", 8))) {
            return self::check((string) inet_ntop(substr($packed, 12)));
        }

        return IpUtils::checkIp($address, '2000::/3') && ! IpUtils::checkIp($address, self::REFUSED_V6);
    }
}
