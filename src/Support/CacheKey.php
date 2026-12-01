<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Illuminate\Container\Container;
use Itxshakil\FormShield\PolicyRegistry;

/**
 * Builds every cache key the package writes, so a multi-tenant app can
 * separate tenants with `FormShield::cachePrefixUsing()`.
 *
 * @internal
 */
final class CacheKey
{
    public static function make(string ...$parts): string
    {
        $prefix = Container::getInstance()->make(PolicyRegistry::class)->cachePrefix();

        return ($prefix === '' ? '' : $prefix.':').'form-shield:'.implode(':', $parts);
    }
}
