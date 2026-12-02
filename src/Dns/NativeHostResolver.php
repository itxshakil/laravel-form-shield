<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Dns;

use ErrorException;
use Itxshakil\FormShield\Contracts\HostResolver;

final class NativeHostResolver implements HostResolver
{
    public function addresses(string $host): array
    {
        try {
            $records = dns_get_record($host.'.', DNS_A | DNS_AAAA);
        } catch (ErrorException) {
            // Laravel turns the lookup's warning into an exception: no answer.
            return [];
        }

        if ($records === false) {
            return [];
        }

        $addresses = [];

        foreach ($records as $record) {
            $address = $record['ip'] ?? $record['ipv6'] ?? null;

            if (is_string($address)) {
                $addresses[] = $address;
            }
        }

        return $addresses;
    }
}
