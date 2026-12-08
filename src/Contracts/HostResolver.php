<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

interface HostResolver
{
    /**
     * Every IPv4 and IPv6 address the host resolves to; empty when it does
     * not resolve.
     *
     * @return list<string>
     */
    public function addresses(string $host): array;
}
