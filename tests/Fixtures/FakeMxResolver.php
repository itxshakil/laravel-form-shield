<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Fixtures;

use Closure;
use Itxshakil\FormShield\Contracts\MxResolver;

final class FakeMxResolver implements MxResolver
{
    /** @var list<string> */
    public array $lookups = [];

    /** @var (Closure(string): void)|null Runs once, inside the next lookup: stands in for whatever happens while DNS is slow. */
    public ?Closure $onLookup = null;

    /** @param list<string> $deadDomains */
    public function __construct(public array $deadDomains = []) {}

    public function hasMxRecord(string $domain): bool
    {
        $this->lookups[] = $domain;

        if ($this->onLookup !== null) {
            $during = $this->onLookup;
            $this->onLookup = null;
            $during($domain);
        }

        return ! in_array($domain, $this->deadDomains, true);
    }
}
