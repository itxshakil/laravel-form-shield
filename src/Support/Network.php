<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

/**
 * Masks an IP address to the network it belongs to, e.g. 198.51.100.7 with a
 * /24 prefix becomes 198.51.100.0/24. Unlike IpUtils::anonymize(), the
 * prefixes are configurable.
 */
final class Network
{
    public static function of(string $ip, int $ipv4Prefix = 24, int $ipv6Prefix = 64): string
    {
        // An unparseable address stands for itself.
        $packed = filter_var($ip, FILTER_VALIDATE_IP) === false ? false : inet_pton($ip);

        if ($packed === false) {
            return $ip;
        }

        // An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is IPv4. Masked as IPv6,
        // every such address would share one /64.
        if (strlen($packed) === 16 && str_starts_with($packed, str_repeat("\0", 10)."\xff\xff")) {
            $packed = substr($packed, 12);
        }

        $prefix = strlen($packed) === 4
            ? max(0, min(32, $ipv4Prefix))
            : max(0, min(128, $ipv6Prefix));

        $masked = '';

        foreach (str_split($packed) as $index => $byte) {
            $bits = max(0, min(8, $prefix - $index * 8));
            $masked .= chr(ord($byte) & (0xFF << (8 - $bits)) & 0xFF);
        }

        return inet_ntop($masked).'/'.$prefix;
    }
}
