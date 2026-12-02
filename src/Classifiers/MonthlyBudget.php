<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\Cache\Factory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\CacheStore;
use Itxshakil\FormShield\Support\Value;

/**
 * The classifier's spend this calendar month, in micros, against
 * `classifier.monthly_cap_micros`. Kept in the package's cache store under
 * one key per month (`Y-m`, app timezone), so a new month starts at zero.
 */
final class MonthlyBudget
{
    /** Long enough to outlive the month it counts. */
    private const TTL_SECONDS = 40 * 86400;

    public function __construct(
        private readonly Factory $cache,
        private readonly Config $config,
    ) {}

    public function cap(): int
    {
        return max(0, Value::int($this->config->get('form-shield.classifier.monthly_cap_micros')));
    }

    public function spent(): int
    {
        return Value::int($this->store()->get($this->key()));
    }

    public function reached(): bool
    {
        return $this->spent() >= $this->cap();
    }

    public function charge(int $micros): void
    {
        if ($micros <= 0) {
            return;
        }

        $store = $this->store();
        $key = $this->key();

        // add() only writes a missing key, so the TTL is set once and increment() stays atomic.
        $store->add($key, 0, self::TTL_SECONDS);
        $store->increment($key, $micros);
    }

    private function key(): string
    {
        return CacheKey::make('classifier', 'spent', Carbon::now()->format('Y-m'));
    }

    private function store(): Repository
    {
        return CacheStore::resolve($this->cache, $this->config);
    }
}
