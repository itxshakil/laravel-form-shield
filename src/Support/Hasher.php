<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Policy;
use RuntimeException;

/**
 * Keyed hashes of identifiers, so the log can group by sender without
 * keeping the raw address.
 *
 * The key is FORM_SHIELD_HASH_KEY, kept apart from APP_KEY so that rotating
 * APP_KEY doesn't change every stored hash. While it is unset, a key derived
 * from APP_KEY is used and a warning is logged once, so nothing breaks but
 * the hashes will change on rotation.
 */
final class Hasher
{
    private static bool $warned = false;

    public static function ip(string $ip): string
    {
        $packed = filter_var($ip, FILTER_VALIDATE_IP) === false ? false : inet_pton($ip);

        return self::hash($packed === false ? $ip : (string) inet_ntop($packed));
    }

    /** The keyed hash of an address, or null when there is none. */
    public static function ipOrNull(?string $ip): ?string
    {
        return $ip !== null && $ip !== '' ? self::ip($ip) : null;
    }

    public static function network(string $ip, Policy $policy): string
    {
        return self::hash(Network::of(
            $ip,
            $policy->int('rate_limits.network_prefix.ipv4', 24),
            $policy->int('rate_limits.network_prefix.ipv6', 64),
        ));
    }

    public static function email(string $email): string
    {
        return self::hash(mb_strtolower(trim($email)));
    }

    /** Forget that the fallback warning was shown. For tests. */
    public static function flush(): void
    {
        self::$warned = false;
    }

    private static function hash(string $value): string
    {
        return hash_hmac('sha256', $value, self::key());
    }

    private static function key(): string
    {
        $key = Value::string(config('form-shield.hash_key'));

        if ($key !== '') {
            return $key;
        }

        $appKey = Value::string(config('app.key'));

        if (str_starts_with($appKey, 'base64:')) {
            $appKey = (string) base64_decode(substr($appKey, 7), true);
        }

        if ($appKey === '') {
            throw new RuntimeException('Form Shield cannot hash identifiers: neither FORM_SHIELD_HASH_KEY nor APP_KEY is set. Run `php artisan form-shield:install` to generate the key.');
        }

        if (! self::$warned) {
            self::$warned = true;
            Log::warning('FORM_SHIELD_HASH_KEY is not set, so identifier hashes are derived from APP_KEY and will change when it is rotated. Run `php artisan form-shield:install` to generate one.');
        }

        return hash_hkdf('sha256', $appKey, 32, 'form-shield-hash');
    }
}
