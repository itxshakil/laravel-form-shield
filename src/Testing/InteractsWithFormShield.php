<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Testing;

use Illuminate\Support\Carbon;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Token;
use RuntimeException;

/**
 * For tests that post a protected form. Without these fields the inspector
 * sees no token and quarantines the submission, quietly, by design.
 *
 *     $this->post('/contact', [...$data, ...$this->formShieldFields()]);
 *
 * The timestamp is minted in the past, so there's nothing to sleep() for.
 */
trait InteractsWithFormShield
{
    /** @return array<string, string> */
    protected function formShieldFields(int $secondsAgo = 10, bool $withJs = true, string $profile = 'default'): array
    {
        $token = app(Token::class)->mintAt(Carbon::now()->getTimestamp() - $secondsAgo, $profile);
        $names = app(FormShield::class)->fieldNames($profile);

        return [
            $names['timestamp'] => $token,
            $names['js'] => $withJs ? Token::marker($token) : '',
        ];
    }

    /**
     * Solve a proof-of-work challenge payload the way the shield script does,
     * and return the `solution` to post to the challenge endpoint.
     *
     *     $challenge = $this->postJson('/contact', $data)->json('form_shield.challenge');
     *     $this->postJson($challenge['url'], ['solution' => $this->solveFormShieldChallenge($challenge['payload'])]);
     *
     * @param  array<string, mixed>  $payload
     */
    protected function solveFormShieldChallenge(array $payload): string
    {
        $salt = is_string($payload['salt'] ?? null) ? $payload['salt'] : '';
        $max = is_int($payload['maxnumber'] ?? null) ? $payload['maxnumber'] : 0;

        for ($number = 0; $number <= $max; $number++) {
            if (hash('sha256', $salt.$number) === ($payload['challenge'] ?? null)) {
                return base64_encode((string) json_encode([
                    'algorithm' => $payload['algorithm'] ?? null,
                    'challenge' => $payload['challenge'],
                    'number' => $number,
                    'salt' => $salt,
                    'signature' => $payload['signature'] ?? null,
                ]));
            }
        }

        throw new RuntimeException('The challenge has no solution within maxnumber.');
    }
}
