<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\CacheStore;
use Itxshakil\FormShield\Support\SigningKeys;
use Itxshakil\FormShield\Support\Value;
use RuntimeException;

/**
 * A self-hosted, ALTCHA-compatible proof-of-work challenge.
 *
 * The client finds the number `n` in [0, maxnumber] where sha256(salt . n)
 * equals `challenge`. The salt carries its expiry and the parked submission id
 * (`<24 hex>?expires=<unix>&parked=<40 letters and digits>`), and `signature`
 * is an HMAC of the challenge, so a solution can be checked without storing
 * anything. Only the spent salts are stored.
 *
 * A solution's salt must have exactly that layout. The hash covers salt and
 * number as one string, so a looser parse would let digits move between them.
 */
final class ProofOfWork implements ChallengeDriver
{
    public const NAME = 'pow';

    /** A parked id: what ParkedSubmission::park() makes, and the challenge route accepts. */
    private const PARKED_ID = '/^[A-Za-z0-9]{40}$/D';

    private const SALT = '/^[0-9a-f]{24}\?expires=([0-9]+)&parked=([A-Za-z0-9]{40})$/D';

    public function __construct(
        private readonly Config $config,
        private readonly CacheFactory $cache,
    ) {}

    public function issue(string $parkedId): Challenge
    {
        return $this->issueWith($parkedId, random_bytes(12), random_int(0, $this->maxNumber()));
    }

    /**
     * Issue with fixed salt bytes and a fixed secret number, for the protocol
     * test vectors.
     *
     * @internal
     */
    public function issueWith(string $parkedId, string $random, int $number): Challenge
    {
        if (preg_match(self::PARKED_ID, $parkedId) !== 1) {
            throw new InvalidArgumentException('A parked id is 40 ASCII letters and digits.');
        }

        if (strlen($random) !== 12) {
            throw new InvalidArgumentException('The salt takes 12 random bytes.');
        }

        $key = $this->keys()[0] ?? throw new RuntimeException('Form Shield cannot issue a challenge: APP_KEY is not set.');
        $expiresAt = Carbon::now()->getTimestamp() + $this->expiresSeconds();
        $maxNumber = $this->maxNumber();

        $salt = bin2hex($random).'?expires='.$expiresAt.'&parked='.$parkedId;
        $challenge = hash('sha256', $salt.$number);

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

        if (preg_match(self::SALT, $salt, $layout) !== 1 || ! hash_equals($layout[2], $parkedId)) {
            return false;
        }

        $remaining = (int) $layout[1] - Carbon::now()->getTimestamp();

        return $remaining > 0 && $this->spend($salt, $remaining);
    }

    public function view(): string
    {
        return 'form-shield::challenge.pow';
    }

    /** Whether the salt was fresh. */
    private function spend(string $salt, int $ttl): bool
    {
        return CacheStore::resolve($this->cache, $this->config)->add(CacheKey::make('challenge', hash('sha256', $salt)), 1, $ttl);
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

    /** @return list<string> */
    private function keys(): array
    {
        return SigningKeys::derive($this->config, 'form-shield-challenge');
    }
}
