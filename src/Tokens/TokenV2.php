<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tokens;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\PolicyRegistry;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\CacheStore;
use Itxshakil\FormShield\Support\SigningKeys;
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
 * The nonce is 16 random bytes. Nothing in it names the signing key, so a
 * token signed with a key that was rotated away fails as `bad_signature`,
 * the same as a tampered one. docs/protocol.md specifies the format.
 */
final class TokenV2
{
    public const PREFIX = 'v2.';

    public function __construct(
        private readonly Config $config,
        private readonly CacheFactory $cache,
        private readonly PolicyRegistry $policies,
    ) {}

    public function mint(string $profile, ?string $sessionId = null, ?int $issuedAt = null): string
    {
        return $this->mintWith($profile, $sessionId, $issuedAt ?? Carbon::now()->getTimestamp(), random_bytes(16));
    }

    /**
     * Mint with a fixed issue time and nonce, for the protocol test vectors.
     *
     * @internal
     */
    public function mintWith(string $profile, ?string $sessionId, int $issuedAt, string $nonce): string
    {
        $key = $this->keys()[0] ?? throw new RuntimeException('Form Shield cannot mint a token: APP_KEY is not set.');

        $parts = [
            'v2',
            $this->encode((string) $issuedAt),
            $this->encode($profile),
            $this->encode($nonce),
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
        $signed = false;

        foreach ($this->keys() as $key) {
            if (hash_equals($this->mac($body, $sessionId, $key), $mac)) {
                $signed = true;

                break;
            }
        }

        if (! $signed) {
            // A bound token checked against the wrong session fails its MAC the
            // same way a tampered one does; they can't be told apart.
            return TokenResult::failed($sessionId !== null ? TokenFailure::WrongSession : TokenFailure::BadSignature);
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
        // The policy's own lifetime, code overrides included: the nonce must be
        // remembered for as long as the token it spends is accepted.
        $maxAge = $this->policies->resolve($profile, Value::map($this->config->get('form-shield')))->int('max_age_seconds', 43200);

        return CacheStore::resolve($this->cache, $this->config)->add(CacheKey::make('nonce', $nonce), 1, $maxAge);
    }

    /** @return list<string> */
    private function keys(): array
    {
        return SigningKeys::derive($this->config, 'form-shield-token');
    }

    private function mac(string $body, ?string $sessionId, string $key): string
    {
        return hash_hmac('sha256', $sessionId === null ? $body : $body.'.'.$sessionId, $key, true);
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
