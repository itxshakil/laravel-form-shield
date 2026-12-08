<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Request;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\CacheStore;
use Itxshakil\FormShield\Support\Value;

/**
 * The single-use passes written when a challenge is solved for a submission
 * that can't be replayed: a Livewire action, which re-runs itself, and an
 * upload, which the visitor submits again.
 *
 * A pass exists only after the driver verified a solution. It is bound to the
 * policy, a hash of the input that was scored (without the shield fields),
 * and the session when the parked submission had one, so it carries over to
 * that same submission only. It is kept server-side, never named by the
 * client, and spent by the first inspection that matches it.
 *
 * A plain HTTP submission needs no pass: the challenge endpoint replays it
 * in-process and marks the rebuilt request itself.
 *
 * @internal
 */
final class SolvedChallenges
{
    /** Input keys that never count toward the hash: they change between two posts of the same form. */
    private const VOLATILE = ['_token'];

    public function __construct(
        private readonly Config $config,
        private readonly CacheFactory $cache,
    ) {}

    /** Record a solved challenge for the parked submission's input. */
    public function mark(ParkedSubmission $parked): void
    {
        $this->store()->put($this->key($parked->policy, $parked->inputHash, $parked->sessionId), $parked->id, $this->ttl());
    }

    /** Spend the pass for this policy and input, if there is one. */
    public function consume(string $policy, string $inputHash, ?string $sessionId): bool
    {
        $key = $this->key($policy, $inputHash, $sessionId);
        $parkedId = $this->store()->get($key);

        if (! is_string($parkedId)) {
            return false;
        }

        // add() is atomic in every shared store: of two racing requests, one
        // wins. Spent per pass, so a later challenge for the same input, once
        // solved, earns a pass of its own.
        if (! $this->store()->add($key.':spent:'.hash('sha256', $parkedId), 1, $this->ttl())) {
            return false;
        }

        $this->store()->forget($key);

        return true;
    }

    /**
     * A stable hash of the input a submission was scored on: the shield
     * fields and the CSRF token left out, keys sorted at every depth, and
     * anything that is not a scalar or an array reduced to its type.
     *
     * The top-level shield names are always left out, and with a policy, the
     * names that policy's forms use as well.
     *
     * @param  array<array-key, mixed>  $input
     */
    public function inputHash(array $input, ?string $policy = null): string
    {
        $shield = app(FormShield::class);
        $ignored = [
            ...self::VOLATILE,
            ...array_values($shield->fieldNames()),
            ...($policy === null ? [] : array_values($shield->fieldNames($policy))),
        ];

        return hash('sha256', (string) json_encode(self::canonical(array_diff_key($input, array_flip($ignored)))));
    }

    /**
     * The body of a request, as a parked submission keeps it: JSON or form
     * fields, never the query string or files.
     *
     * @return array<array-key, mixed>
     */
    public static function body(Request $request): array
    {
        return $request->isJson() ? $request->json()->all() : $request->request->all();
    }

    private static function canonical(mixed $value): mixed
    {
        if (is_array($value)) {
            ksort($value);

            return array_map(self::canonical(...), $value);
        }

        return is_scalar($value) || $value === null ? $value : '['.get_debug_type($value).']';
    }

    private function key(string $policy, string $inputHash, ?string $sessionId): string
    {
        return CacheKey::make('solved', hash('sha256', $policy), $inputHash, $sessionId === null ? '-' : hash('sha256', $sessionId));
    }

    private function ttl(): int
    {
        return max(1, Value::int($this->config->get('form-shield.challenge.park_seconds'), 600));
    }

    private function store(): Cache
    {
        return CacheStore::resolve($this->cache, $this->config);
    }
}
