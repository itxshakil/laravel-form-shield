<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Value;
use RuntimeException;

/**
 * A self-hosted, ALTCHA-compatible proof-of-work challenge.
 *
 * The client finds the number `n` in [0, maxnumber] where sha256(salt . n)
 * equals `challenge`. The salt carries its expiry and the parked submission id
 * (`<random>?expires=<unix>&parked=<id>`), and `signature` is an HMAC of the
 * challenge, so a solution can be checked without storing anything. Only the
 * spent salts are stored.
 */
final class ProofOfWork implements ChallengeDriver
{
    public const NAME = 'pow';

    public function __construct(
        private readonly Config $config,
        private readonly CacheFactory $cache,
    ) {}

    public function issue(string $parkedId): Challenge
    {
        $key = $this->keys()[0] ?? throw new RuntimeException('Form Shield cannot issue a challenge: APP_KEY is not set.');
        $expiresAt = Carbon::now()->getTimestamp() + $this->expiresSeconds();
        $maxNumber = $this->maxNumber();

        $salt = bin2hex(random_bytes(12)).'?expires='.$expiresAt.'&parked='.rawurlencode($parkedId);
        $challenge = hash('sha256', $salt.random_int(0, $maxNumber));

        return new Challenge(self::NAME, $parkedId, [
            'algorithm' => 'SHA-256',
            'challenge' => $challenge,
            'salt' => $salt,
            'signature' => hash_hmac('sha256', $challenge, $key),
            'maxnumber' => $maxNumber,
        ], $expiresAt);
    }

    public function verify(string $parkedId, string $solution): bool
    {
        $decoded = base64_decode($solution, true);
        $data = $decoded === false ? null : json_decode($decoded, true);

        if (! is_array($data)) {
            return false;
        }

        $algorithm = $data['algorithm'] ?? null;
        $challenge = $data['challenge'] ?? null;
        $number = $data['number'] ?? null;
        $salt = $data['salt'] ?? null;
        $signature = $data['signature'] ?? null;

        if ($algorithm !== 'SHA-256' || ! is_string($challenge) || ! is_int($number) || $number < 0 || ! is_string($salt) || ! is_string($signature)) {
            return false;
        }

        if (! hash_equals(hash('sha256', $salt.$number), $challenge) || ! $this->signed($challenge, $signature)) {
            return false;
        }

        $query = [];
        parse_str((string) parse_url('?'.(explode('?', $salt, 2)[1] ?? ''), PHP_URL_QUERY), $query);
        $expires = $query['expires'] ?? null;

        if (! is_string($expires) || ! ctype_digit($expires) || ($query['parked'] ?? null) !== $parkedId) {
            return false;
        }

        $remaining = (int) $expires - Carbon::now()->getTimestamp();

        return $remaining > 0 && $this->spend($salt, $remaining);
    }

    public function view(): string
    {
        return 'form-shield::challenge.pow';
    }

    /** Whether the salt was fresh. */
    private function spend(string $salt, int $ttl): bool
    {
        $store = Value::string($this->config->get('form-shield.cache_store'));

        return $this->cache->store($store === '' ? null : $store)->add(CacheKey::make('challenge', hash('sha256', $salt)), 1, $ttl);
    }

    private function signed(string $challenge, string $signature): bool
    {
        foreach ($this->keys() as $key) {
            if (hash_equals(hash_hmac('sha256', $challenge, $key), $signature)) {
                return true;
            }
        }

        return false;
    }

    private function maxNumber(): int
    {
        return max(1, Value::int($this->config->get('form-shield.challenge.pow.max_number'), 100000));
    }

    private function expiresSeconds(): int
    {
        return max(1, Value::int($this->config->get('form-shield.challenge.expires_seconds'), 600));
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
                $keys[] = hash_hkdf('sha256', $raw, 32, 'form-shield-challenge');
            }
        }

        return $keys;
    }
}
