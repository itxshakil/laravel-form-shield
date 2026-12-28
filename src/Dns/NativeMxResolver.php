<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Dns;

use Closure;
use Itxshakil\FormShield\Contracts\MxResolver;

final class NativeMxResolver implements MxResolver
{
    /** @var Closure(string, int): (array<mixed>|false) */
    private readonly Closure $lookup;

    /** @param  (Closure(string, int): (array<mixed>|false))|null  $lookup  The records of one type, `[]` for none, false for no answer. */
    public function __construct(?Closure $lookup = null)
    {
        // Not checkdnsrr(): it answers false for a domain with no records and
        // for a DNS server that is down. The warning a failure raises is
        // silenced here because the exception below says the same.
        $this->lookup = $lookup ?? static fn (string $host, int $type): array|false => @dns_get_record($host, $type);
    }

    public function hasMxRecord(string $domain): bool
    {
        // A domain with no MX still accepts mail at its A record (RFC 5321 §5.1).
        return $this->has($domain, DNS_MX) || $this->has($domain, DNS_A);
    }

    private function has(string $domain, int $type): bool
    {
        $records = ($this->lookup)($domain.'.', $type);

        if ($records === false) {
            throw new LookupFailed('The DNS lookup for an email domain failed.');
        }

        return $records !== [];
    }
}
