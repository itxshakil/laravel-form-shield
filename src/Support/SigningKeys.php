<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Illuminate\Contracts\Config\Repository as Config;

/**
 * Keys derived from APP_KEY, one per purpose, so a MAC made for one purpose is
 * never valid for another.
 *
 * @internal
 */
final class SigningKeys
{
    /** A Laravel key as raw bytes: a `base64:` key decoded, or '' when unset or undecodable. */
    public static function raw(mixed $key): string
    {
        $key = Value::string($key);

        return str_starts_with($key, 'base64:') ? (string) base64_decode(substr($key, 7), true) : $key;
    }

    /**
     * The keys for a purpose: APP_KEY's first, then each of APP_PREVIOUS_KEYS.
     *
     * @return list<string>
     */
    public static function derive(Config $config, string $purpose): array
    {
        $keys = [];

        foreach ([$config->get('app.key'), ...Value::strings($config->get('app.previous_keys'))] as $key) {
            $raw = self::raw($key);

            if ($raw !== '') {
                $keys[] = hash_hkdf('sha256', $raw, 32, $purpose);
            }
        }

        return $keys;
    }
}
