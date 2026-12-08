<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\RateLimiting;

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Value;

/**
 * Escalating bans for senders that keep getting quarantined.
 *
 * Each quarantine is a strike against the sender's IP hash and, separately,
 * against its network hash. A count that reaches the rule's quarantines within
 * its window bans that key. The first ban lasts `bans.base_seconds`; each
 * repeat for the same key doubles it, up to `bans.max_seconds`, and the repeat
 * count is remembered for `bans.memory_seconds`.
 *
 * Network bans apply only when `bans.network` is on: offices and carriers
 * share a network, so one bot there would lock out real people.
 *
 * Keys hold only keyed hashes, never an address. Strikes and bans live in
 * `form-shield.cache_store` when it is set, else in the app's default store
 * (and its rate limiter store for the strike counts).
 */
final class BanList
{
    public function __construct(
        private readonly RateLimiter $limiter,
        private readonly Cache $cache,
        private readonly CacheFactory $stores,
        private readonly Config $config,
    ) {}

    /**
     * Record a quarantine. Bans a key whose strikes reach the rule.
     *
     * A policy in report-only mode for `ban` strikes as usual but sets no
     * ban. What the longest of them would have been is returned instead, as
     * `['scope' => 'ip'|'net', 'seconds' => int]`; null when none was reached.
     *
     * @return array{scope: string, seconds: int}|null
     */
    public function strike(string $ipHash, string $networkHash, Policy $policy): ?array
    {
        $rule = $this->rule($policy);

        if ($rule === null) {
            return null;
        }

        $would = [$this->strikeKey('ip', $ipHash, $rule, $policy)];

        if (Value::bool($policy->get('bans.network'))) {
            $would[] = $this->strikeKey('net', $networkHash, $rule, $policy);
        }

        $longest = null;

        foreach ($would as $ban) {
            if ($ban !== null && ($longest === null || $ban['seconds'] > $longest['seconds'])) {
                $longest = $ban;
            }
        }

        return $longest;
    }

    /** Seconds left on the longest ban covering this sender, or null when none applies. */
    public function banned(string $ipHash, string $networkHash): ?int
    {
        $left = [];

        foreach ([['ip', $ipHash], ['net', $networkHash]] as [$scope, $hash]) {
            $until = $this->cache()->get(CacheKey::make('ban', $scope, $hash));

            if (is_int($until) && $until > Carbon::now()->getTimestamp()) {
                $left[] = $until - Carbon::now()->getTimestamp();
            }
        }

        return $left === [] ? null : max($left);
    }

    /** @return array{quarantines: int, window: int}|null */
    private function rule(Policy $policy): ?array
    {
        $rule = $policy->banRule();

        if ($rule === null) {
            $after = Value::nullableInt($policy->get('bans.after'));
            $rule = $after === null ? null : ['quarantines' => $after, 'window' => Value::int($policy->get('bans.window_seconds'), 3600)];
        }

        return $rule !== null && $rule['quarantines'] > 0 && $rule['window'] > 0 ? $rule : null;
    }

    /**
     * @param  array{quarantines: int, window: int}  $rule
     * @return array{scope: string, seconds: int}|null The ban this strike earned, applied or, in report-only mode, only reported.
     */
    private function strikeKey(string $scope, string $hash, array $rule, Policy $policy): ?array
    {
        $key = CacheKey::make('strikes', $scope, $hash);

        // Count first, then compare, as the submission caps do, so two
        // concurrent quarantines can't both miss the last strike.
        $limiter = $this->limiter();

        if ($limiter->hit($key, $rule['window']) < $rule['quarantines']) {
            return null;
        }

        $limiter->clear($key);

        return ['scope' => $scope, 'seconds' => $this->ban($scope, $hash, $policy, $policy->reportsOnly('ban'))];
    }

    /** Sets the ban and returns its length. With `$reportOnly`, sets nothing and returns the length it would have had. */
    private function ban(string $scope, string $hash, Policy $policy, bool $reportOnly): int
    {
        $repeats = CacheKey::make('ban-count', $scope, $hash);
        $cache = $this->cache();

        if ($reportOnly) {
            $count = Value::int($cache->get($repeats)) + 1;
        } else {
            $cache->add($repeats, 0, max(1, $policy->int('bans.memory_seconds', 2592000)));
            $count = Value::int($cache->increment($repeats), 1);
        }

        $base = max(1, $policy->int('bans.base_seconds', 3600));
        $max = max($base, $policy->int('bans.max_seconds', 604800));
        $length = min($max, $base * (2 ** min(30, $count - 1)));

        if (! $reportOnly) {
            $cache->put(CacheKey::make('ban', $scope, $hash), Carbon::now()->getTimestamp() + $length, $length);
        }

        return $length;
    }

    private function store(): string
    {
        return Value::string($this->config->get('form-shield.cache_store'));
    }

    private function cache(): Cache
    {
        return $this->store() === '' ? $this->cache : $this->stores->store($this->store());
    }

    private function limiter(): RateLimiter
    {
        return $this->store() === '' ? $this->limiter : new RateLimiter($this->stores->store($this->store()));
    }
}
