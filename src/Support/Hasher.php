<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Itxshakil\FormShield\Policy;
use RuntimeException;

/**
 * Keyed hashes of identifiers, so the log can group by sender without
 * keeping the raw address.
 *
 * The key is FORM_SHIELD_HASH_KEY, kept apart from APP_KEY so that rotating
 * APP_KEY doesn't change every stored hash. While it is unset, a key derived
 * from APP_KEY is used, so nothing breaks but the hashes change on rotation;
 * `php artisan form-shield:doctor` reports it.
 */
final class Hasher
{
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

    /**
     * The keyed hash of the sender's network (/24 and /64 by default). Read
     * key by key: `rate_limits` merges one level deep, so a profile that sets
     * only `ipv4` would otherwise lose the `ipv6` default.
     */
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

    /** The keyed hash of a domain name, such as an email's domain or a link's host. */
    public static function domain(string $domain): string
    {
        return self::hash(mb_strtolower(trim($domain, " \t\n\r\0\x0B.")));
    }

    /**
     * A message fingerprint (16 hex digits) as it is stored: XORed with a
     * mask derived from the hash key. XOR keeps the distance between any two
     * fingerprints, so near ones still group, but a stored value can't be
     * matched against a fingerprint computed from a guessed message without
     * the key.
     */
    public static function fingerprint(string $fingerprint): string
    {
        $mask = hash_hkdf('sha256', self::key(), 8, 'form-shield-fingerprint');

        return bin2hex((string) hex2bin($fingerprint) ^ $mask);
    }

    /**
     * A MAC over a value the package stores and must trust when it reads it
     * back, such as a held action. The key is derived from the hash key for
     * that purpose alone, so a MAC is never also a valid identifier hash.
     */
    public static function mac(string $value, string $purpose): string
    {
        return hash_hmac('sha256', $value, hash_hkdf('sha256', self::key(), 32, 'form-shield-'.$purpose));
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

        $appKey = SigningKeys::raw(config('app.key'));

        if ($appKey === '') {
            throw new RuntimeException('Form Shield cannot hash identifiers: neither FORM_SHIELD_HASH_KEY nor APP_KEY is set. Run `php artisan form-shield:install` to generate the key.');
        }

        return hash_hkdf('sha256', $appKey, 32, 'form-shield-hash');
    }
}
