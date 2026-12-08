<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Itxshakil\FormShield\Contracts\HostResolver;

final class FakeHostResolver implements HostResolver
{
    /** @var list<string> */
    public array $lookups = [];

    /** @param array<string, list<string>> $records */
    public function __construct(public array $records = []) {}

    public function addresses(string $host): array
    {
        $this->lookups[] = $host;

        return $this->records[$host] ?? [];
    }
}
