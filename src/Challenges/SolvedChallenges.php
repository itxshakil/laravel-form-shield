<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Value;

/**
 * The single-use passes written when a challenge is solved.
 *
 * A pass is keyed by the parked submission's id and exists only after the
 * driver verified a solution for it, so a client that merely sends the
 * `X-Form-Shield-Solved` header with an id it was given gains nothing. It is
 * bound to the policy and, when the parked submission had one, the session,
 * and it is spent by the first inspection that presents it.
 *
 * @internal
 */
final class SolvedChallenges
{
    public const HEADER = 'X-Form-Shield-Solved';

    public function __construct(
        private readonly Config $config,
        private readonly CacheFactory $cache,
    ) {}

    /**
     * Record a solved challenge. With `$bySession`, the session's next
     * submission to the policy also finds the pass without naming its id:
     * a classic upload form, submitted again by hand.
     */
    public function mark(ParkedSubmission $parked, bool $bySession = false): void
    {
        $ttl = $this->ttl();

        $this->store()->put($this->key($parked->id), ['policy' => $parked->policy, 'session' => $parked->sessionId], $ttl);

        if ($bySession && $parked->sessionId !== null) {
            $this->store()->put($this->sessionKey($parked->sessionId, $parked->policy), $parked->id, $ttl);
        }
    }

    /**
     * Spend the pass for this policy, if there is one. `$parkedId` comes from
     * the header or the Livewire state; without one, the session's pass is
     * looked up.
     */
    public function consume(?string $parkedId, string $policy, ?string $sessionId): bool
    {
        if (($parkedId === null || $parkedId === '') && $sessionId !== null) {
            $parkedId = Value::string($this->store()->pull($this->sessionKey($sessionId, $policy)));
        }

        if ($parkedId === null || $parkedId === '') {
            return false;
        }

        $key = $this->key($parkedId);
        $pass = Value::map($this->store()->get($key));

        if ($pass === [] || ($pass['policy'] ?? null) !== $policy) {
            return false;
        }

        $boundTo = $pass['session'] ?? null;

        if (is_string($boundTo) && ($sessionId === null || ! hash_equals($boundTo, $sessionId))) {
            return false;
        }

        // add() is atomic in every shared store: of two racing requests, one wins.
        if (! $this->store()->add($key.':spent', 1, $this->ttl())) {
            return false;
        }

        $this->store()->forget($key);

        if ($sessionId !== null) {
            $this->store()->forget($this->sessionKey($sessionId, $policy));
        }

        return true;
    }

    private function key(string $parkedId): string
    {
        return CacheKey::make('solved', hash('sha256', $parkedId));
    }

    private function sessionKey(string $sessionId, string $policy): string
    {
        return CacheKey::make('solved-session', hash('sha256', $sessionId), hash('sha256', $policy));
    }

    private function ttl(): int
    {
        return max(1, Value::int($this->config->get('form-shield.challenge.park_seconds'), 600));
    }

    private function store(): Cache
    {
        $store = Value::string($this->config->get('form-shield.cache_store'));

        return $this->cache->store($store === '' ? null : $store);
    }
}
