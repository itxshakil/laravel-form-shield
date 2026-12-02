<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Closure;
use Illuminate\Http\Request;

/**
 * The per-name code overrides behind `FormShield::policy()`, and the two
 * per-request hooks: which policy a request uses, and the cache key prefix.
 *
 * A singleton that outlives the request under Octane, so fill it in a service
 * provider's `boot()` like `FormShield::extend()`, never while handling a request.
 */
final class PolicyRegistry
{
    /** @var array<string, array<string, mixed>> */
    private array $overrides = [];

    /** @var (Closure(Request): string)|null */
    private ?Closure $policyResolver = null;

    /** @var (Closure(): string)|null */
    private ?Closure $cachePrefixResolver = null;

    /**
     * Declares the name, so it counts as defined, and returns its builder.
     *
     * @param  array<array-key, mixed>  $config  The full form-shield config array.
     */
    public function policy(string $name, array $config): Policy
    {
        $this->overrides[$name] ??= [];

        return $this->resolve($name, $config)->attachTo($this);
    }

    /**
     * The settings to inspect with. Always a `Profile`, which is a `Policy`,
     * so 1.x signals that type-hint `Profile` keep working.
     *
     * @param  array<array-key, mixed>  $config
     */
    public function resolve(string $name, array $config): Policy
    {
        return Profile::resolve($name, $config, $this->overrides[$name] ?? null);
    }

    /**
     * The names declared in code with `FormShield::policy()`.
     *
     * @return list<string>
     */
    public function names(): array
    {
        return array_map(strval(...), array_keys($this->overrides));
    }

    /**
     * @internal
     *
     * @param  array<string, mixed>  $patch
     * @return array<string, mixed>
     */
    public function patch(string $name, array $patch): array
    {
        return $this->overrides[$name] = Policy::mergeOverrides($this->overrides[$name] ?? [], $patch);
    }

    /** @param Closure(Request): string $resolver */
    public function usePolicy(Closure $resolver): void
    {
        $this->policyResolver = $resolver;
    }

    /** @param Closure(): string $resolver */
    public function useCachePrefix(Closure $resolver): void
    {
        $this->cachePrefixResolver = $resolver;
    }

    /** The policy name for a request that named none, or the given one. */
    public function nameFor(Request $request, string $name): string
    {
        if ($name !== 'default' || $this->policyResolver === null) {
            return $name;
        }

        $resolved = ($this->policyResolver)($request);

        return $resolved === '' ? $name : $resolved;
    }

    public function cachePrefix(): string
    {
        return $this->cachePrefixResolver === null ? '' : ($this->cachePrefixResolver)();
    }
}
