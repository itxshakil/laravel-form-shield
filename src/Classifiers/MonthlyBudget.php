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
 *
 * A call reserves its estimated cost atomically before it is made, and is
 * settled to its real cost after, so workers running at once can't all pass
 * the check and then overspend together.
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

    /** What a call is reserved at before it is made: `pricing.flat_micros_per_call`. */
    public function estimate(): int
    {
        return max(0, Value::int($this->config->get('form-shield.classifier.pricing.flat_micros_per_call')));
    }

    /** Whether no further call fits under the cap at its estimated cost. */
    public function reached(): bool
    {
        $spent = $this->spent();

        return $spent >= $this->cap() || $spent + $this->estimate() > $this->cap();
    }

    /**
     * Reserve a call's estimated cost. Null, and nothing reserved, when the
     * cap is already reached or the reservation would pass it.
     *
     * @return string|null The reservation, for settle().
     */
    public function reserve(int $micros): ?string
    {
        $micros = max(0, $micros);
        $store = $this->store();
        $key = $this->key();

        // add() only writes a missing key, so the TTL is set once and increment() stays atomic.
        $store->add($key, 0, self::TTL_SECONDS);
        $after = Value::int($store->increment($key, $micros));

        if ($after - $micros >= $this->cap() || $after > $this->cap()) {
            if ($micros > 0) {
                $store->decrement($key, $micros);
            }

            return null;
        }

        return $key;
    }

    /** Replace a reservation with what the call really cost, in the month it was reserved in. */
    public function settle(string $reservation, int $reserved, int $actual): void
    {
        $delta = max(0, $actual) - max(0, $reserved);

        if ($delta > 0) {
            $this->store()->increment($reservation, $delta);
        } elseif ($delta < 0) {
            $this->store()->decrement($reservation, -$delta);
        }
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
