<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

interface MxResolver
{
    /**
     * Whether the domain can receive mail. Throw (`Dns\LookupFailed` or any
     * exception) when the DNS server gives no answer: `no_mx` then doesn't
     * fire and nothing is remembered. False means the domain has no records.
     */
    public function hasMxRecord(string $domain): bool;
}
