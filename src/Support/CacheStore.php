<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Illuminate\Contracts\Cache\Factory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Config\Repository as Config;

/**
 * The store the package keeps its own state in: `form-shield.cache_store`
 * when it names one, else the app's default store.
 *
 * @internal
 */
final class CacheStore
{
    public static function resolve(Factory $cache, Config $config): Repository
    {
        $store = Value::string($config->get('form-shield.cache_store'));

        return $cache->store($store === '' ? null : $store);
    }
}
