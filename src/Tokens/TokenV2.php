<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tokens;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Value;
use RuntimeException;

/**
 * Signed, versioned tokens:
 *
 *     v2.<issued_at>.<profile>.<nonce>.<mac>
 *
 * Every part is base64url. The MAC covers the first four parts (and the
 * session id when the token is bound to one), keyed from APP_KEY. Nothing in
 * the token is secret, so it is signed rather than encrypted.
 *
 * The 16-byte nonce is 8 random bytes followed by an 8-byte fingerprint of
 * the signing key. A bad MAC with a fingerprint no current key matches means
 * the key was rotated away, which is told apart from a tampered token.
 * A forger can fake the fingerprint, but all that earns is an `expired`
 * verdict, which never passes.
 */
final class TokenV2
{
    public const PREFIX = 'v2.';

    public function __construct(
        private readonly Config $config,
        private readonly CacheFactory $cache,
    ) {}

    public function mint(string $profile, ?string $sessionId = null, ?int $issuedAt = null): string
    {
        $key = $this->keys()[0] ?? throw new RuntimeException('Form Shield cannot mint a token: APP_KEY is not set.');

        $parts = [
            'v2',
            $this->encode((string) ($issuedAt ?? Carbon::now()->getTimestamp())),
            $this->encode($profile),
            $this->encode(random_bytes(8).$this->fingerprint($key)),
        ];

        $body = implode('.', $parts);

        return $body.'.'.$this->encode($this->mac($body, $sessionId, $key));
    }

    public function verify(string $token, string $profile, ?string $sessionId = null, bool $consume = true): TokenResult
    {
        if ($token === '') {
            return TokenResult::failed(TokenFailure::Missing);
        }

        $parts = explode('.', $token);

        if (count($parts) !== 5 || $parts[0] !== 'v2') {
            return TokenResult::failed(TokenFailure::Malformed);
        }

        [, $issued, $tokenProfile, $nonce, $mac] = array_map($this->decode(...), $parts);

        if ($issued === null || ! ctype_digit($issued) || $tokenProfile === null || $nonce === null || strlen($nonce) !== 16 || $mac === null) {
            return TokenResult::failed(TokenFailure::Malformed);
        }

        $body = implode('.', array_slice($parts, 0, 4));
        $fingerprint = substr($nonce, 8);
        $known = false;
        $signed = false;

        foreach ($this->keys() as $key) {
            if (hash_equals($this->fingerprint($key), $fingerprint)) {
                $known = true;
            }

            if (hash_equals($this->mac($body, $sessionId, $key), $mac)) {
                $signed = true;

                break;
            }
        }

        if (! $signed) {
            return TokenResult::failed(match (true) {
                ! $known => TokenFailure::KeyRotated,
                // A bound token checked against the wrong session fails its
                // MAC the same way a tampered one does; they can't be told apart.
                $sessionId !== null => TokenFailure::WrongSession,
                default => TokenFailure::BadSignature,
            });
        }

        if (! hash_equals($tokenProfile, $profile)) {
            return TokenResult::failed(TokenFailure::WrongProfile);
        }

        $nonceId = $this->encode($nonce);

        if ($consume && Value::bool($this->config->get('form-shield.tokens.single_use')) && ! $this->spend($nonceId, $profile)) {
            return TokenResult::failed(TokenFailure::Spent);
        }

        return TokenResult::valid((int) $issued, $nonceId);
    }

    /** The issued-at time a token claims. Unverified: for display only. */
    public function issuedAt(string $token): ?int
    {
        $parts = explode('.', $token);

        if (count($parts) !== 5 || $parts[0] !== 'v2') {
            return null;
        }

        $issued = $this->decode($parts[1]);

        return $issued !== null && ctype_digit($issued) ? (int) $issued : null;
    }

    /** Whether the single-use nonce was fresh. */
    private function spend(string $nonce, string $profile): bool
    {
        $store = Value::string($this->config->get('form-shield.cache_store'));
        $profiles = Value::map($this->config->get('form-shield.profiles'));
        $maxAge = Value::int(Value::map($profiles[$profile] ?? [])['max_age_seconds'] ?? $this->config->get('form-shield.max_age_seconds'), 43200);

        return $this->cache->store($store === '' ? null : $store)->add(CacheKey::make('nonce', $nonce), 1, $maxAge);
    }

    /**
     * The derived signing keys: the current one, then each previous key.
     *
     * @return list<string>
     */
    private function keys(): array
    {
        $keys = [];

        foreach ([$this->config->get('app.key'), ...Value::strings($this->config->get('app.previous_keys'))] as $raw) {
            $raw = Value::string($raw);

            if (str_starts_with($raw, 'base64:')) {
                $raw = (string) base64_decode(substr($raw, 7), true);
            }

            if ($raw !== '') {
                $keys[] = hash_hkdf('sha256', $raw, 32, 'form-shield-token');
            }
        }

        return $keys;
    }

    private function mac(string $body, ?string $sessionId, string $key): string
    {
        return hash_hmac('sha256', $sessionId === null ? $body : $body.'.'.$sessionId, $key, true);
    }

    private function fingerprint(string $key): string
    {
        return substr(hash_hmac('sha256', 'key-id', $key, true), 0, 8);
    }

    private function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function decode(string $value): ?string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);

        return $decoded === false ? null : $decoded;
    }
}
