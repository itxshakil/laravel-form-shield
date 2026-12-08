<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Support\Facades\Cache;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use Itxshakil\FormShield\Tokens\TokenFailure;
use PHPUnit\Framework\Attributes\Test;

final class TokenV2Test extends TestCase
{
    private Token $token;

    protected function setUp(): void
    {
        parent::setUp();

        $this->token = $this->app->make(Token::class);
    }

    #[Test]
    public function a_minted_token_verifies_for_its_profile(): void
    {
        $result = $this->token->verify($this->token->mint('contact'), 'contact');

        self::assertTrue($result->valid);
        self::assertSame(now()->getTimestamp(), $result->issuedAt);
        self::assertNull($result->failure);
        self::assertFalse($result->legacy);
        self::assertNotEmpty($result->nonce);
    }

    #[Test]
    public function a_token_has_the_documented_shape(): void
    {
        $parts = explode('.', $this->token->mint('contact'));

        self::assertCount(5, $parts);
        self::assertSame('v2', $parts[0]);
        self::assertSame(now()->getTimestamp(), (int) $this->decode($parts[1]));
        self::assertSame('contact', $this->decode($parts[2]));
        self::assertSame(16, strlen($this->decode($parts[3])));
        self::assertSame(32, strlen($this->decode($parts[4])));
    }

    #[Test]
    public function every_token_has_its_own_nonce(): void
    {
        self::assertNotSame($this->token->mint('contact'), $this->token->mint('contact'));
    }

    #[Test]
    public function a_token_for_another_profile_fails(): void
    {
        // Between two named policies the binding holds: a newsletter token is no contact token.
        self::assertSame(TokenFailure::WrongProfile, $this->token->verify($this->token->mint('newsletter'), 'contact')->failure);
        self::assertSame(TokenFailure::WrongProfile, $this->token->verify($this->token->mint('contact'), 'signup')->failure);
        self::assertSame(TokenFailure::WrongProfile, $this->token->verify($this->token->mint('contact'), 'default')->failure);
    }

    #[Test]
    public function a_default_token_is_accepted_by_any_policy(): void
    {
        // An unbound form (a 1.x page, <x-form-shield /> with no profile) mints for default.
        $result = $this->token->verify($this->token->mint('default'), 'contact');

        self::assertTrue($result->valid);
        self::assertSame('default', $result->profile);
        self::assertSame('contact', $this->token->verify($this->token->mint('contact'), 'contact')->profile);
    }

    #[Test]
    public function a_single_use_default_token_is_spent_once_across_policies(): void
    {
        config(['form-shield.tokens.single_use' => true]);
        $token = $this->token->mint('default');

        self::assertTrue($this->token->verify($token, 'contact')->valid);
        self::assertSame(TokenFailure::Spent, $this->token->verify($token, 'signup')->failure);
        self::assertSame(TokenFailure::Spent, $this->token->verify($token, 'default')->failure);
    }

    #[Test]
    public function a_default_token_spent_on_a_short_lived_policy_stays_spent_for_a_long_lived_one(): void
    {
        config(['form-shield.tokens.single_use' => true]);
        FormShield::policy('short')->maxAge(100);
        FormShield::policy('long')->maxAge(100000);
        $token = $this->token->mint('default');

        self::assertTrue($this->token->verify($token, 'short')->valid);

        // Past the short policy's lifetime, but well inside the long one's.
        $this->travel(500)->seconds();

        self::assertSame(TokenFailure::Spent, $this->token->verify($token, 'long')->failure);
    }

    #[Test]
    public function a_tampered_token_fails(): void
    {
        $token = $this->token->mint('contact');
        // Flip the first character of the signature: the last base64 character
        // of a 32-byte MAC carries padding bits, so changing it can decode to
        // the same bytes.
        $signature = strrpos($token, '.') + 1;
        $flipped = substr($token, 0, $signature).($token[$signature] === 'A' ? 'B' : 'A').substr($token, $signature + 1);

        self::assertSame(TokenFailure::BadSignature, $this->token->verify($flipped, 'contact')->failure);
    }

    #[Test]
    public function only_the_canonical_mac_encoding_verifies(): void
    {
        // A MAC with a URL-safe character, so the standard alphabet differs from it.
        do {
            $token = $this->token->mint('contact');
            $signature = strrpos($token, '.') + 1;
            $mac = substr($token, $signature);
        } while (strpbrk($mac, '-_') === false);
        $prefix = substr($token, 0, $signature);
        // A 32-byte MAC is 43 characters; the last carries 2 unused low bits.
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $lowBits = $alphabet[strpos($alphabet, $mac[42]) ^ 1];

        self::assertTrue($this->token->verify($token, 'contact')->valid);
        self::assertSame(TokenFailure::BadSignature, $this->token->verify($prefix.$mac.'=', 'contact')->failure);
        self::assertSame(TokenFailure::BadSignature, $this->token->verify($prefix.substr($mac, 0, 42).$lowBits, 'contact')->failure);
        self::assertSame(TokenFailure::BadSignature, $this->token->verify($prefix.strtr($mac, '-_', '+/'), 'contact')->failure);
    }

    #[Test]
    public function a_forged_issue_time_fails(): void
    {
        $parts = explode('.', $this->token->mint('contact'));
        $parts[1] = rtrim(strtr(base64_encode('1'), '+/', '-_'), '=');

        self::assertSame(TokenFailure::BadSignature, $this->token->verify(implode('.', $parts), 'contact')->failure);
    }

    #[Test]
    public function missing_and_malformed_tokens_fail(): void
    {
        self::assertSame(TokenFailure::Missing, $this->token->verify('', 'contact')->failure);
        self::assertSame(TokenFailure::Malformed, $this->token->verify('v2.x.y', 'contact')->failure);
        self::assertSame(TokenFailure::Malformed, $this->token->verify('v2.!.!.!.!', 'contact')->failure);
        self::assertSame(TokenFailure::Malformed, $this->token->verify((string) time(), 'contact')->failure);
    }

    #[Test]
    public function a_token_signed_with_a_previous_key_verifies(): void
    {
        $token = $this->token->mint('contact');

        config(['app.previous_keys' => [config('app.key')], 'app.key' => 'base64:'.base64_encode(random_bytes(32))]);

        self::assertTrue($this->app->make(Token::class)->verify($token, 'contact')->valid);
    }

    #[Test]
    public function a_plain_previous_key_verifies(): void
    {
        config(['app.key' => str_repeat('p', 32)]);
        $token = $this->token->mint('contact');

        config(['app.previous_keys' => [str_repeat('p', 32)], 'app.key' => 'base64:'.base64_encode(random_bytes(32))]);

        self::assertTrue($this->token->verify($token, 'contact')->valid);
    }

    #[Test]
    public function a_key_change_without_previous_keys_is_a_bad_signature(): void
    {
        $token = $this->token->mint('contact');

        config(['app.key' => 'base64:'.base64_encode(random_bytes(32))]);

        self::assertSame(TokenFailure::BadSignature, $this->token->verify($token, 'contact')->failure);
    }

    #[Test]
    public function a_forged_nonce_is_a_bad_signature(): void
    {
        $parts = explode('.', $this->token->mint('contact'));
        $parts[3] = $this->encode(random_bytes(16));

        self::assertSame(TokenFailure::BadSignature, $this->token->verify(implode('.', $parts), 'contact')->failure);
    }

    #[Test]
    public function a_profile_swapped_token_with_a_forged_nonce_is_a_bad_signature(): void
    {
        $parts = explode('.', $this->token->mint('contact'));
        $parts[2] = $this->encode('signup');
        $parts[3] = $this->encode(random_bytes(16));

        self::assertSame(TokenFailure::BadSignature, $this->token->verify(implode('.', $parts), 'signup')->failure);

        // Relabelled as default, which any policy accepts: the MAC still refuses it.
        $parts = explode('.', $this->token->mint('newsletter'));
        $parts[2] = $this->encode('default');

        self::assertSame(TokenFailure::BadSignature, $this->token->verify(implode('.', $parts), 'contact')->failure);

        $parts = explode('.', $this->token->mint('contact'));
        $parts[2] = $this->encode('signup');
        $parts[3] = $this->encode(random_bytes(16));

        self::assertSame(TokenFailure::BadSignature, $this->token->verify(implode('.', $parts), 'signup')->failure);
    }

    #[Test]
    public function the_nonce_is_sixteen_random_bytes(): void
    {
        $nonces = [];

        foreach (range(1, 5) as $i) {
            $nonces[] = substr($this->decode(explode('.', $this->token->mint('contact'))[3]), 8);
        }

        // No key-derived tail shared between tokens.
        self::assertCount(5, array_unique($nonces));
    }

    #[Test]
    public function a_spent_nonce_is_remembered_for_the_policy_max_age(): void
    {
        config(['form-shield.tokens.single_use' => true]);
        FormShield::policy('long')->maxAge(100000);
        $token = $this->token->mint('long');

        self::assertTrue($this->token->verify($token, 'long')->valid);

        $this->travel(50000)->seconds();

        self::assertSame(TokenFailure::Spent, $this->token->verify($token, 'long')->failure);
    }

    #[Test]
    public function session_binding_rejects_another_session(): void
    {
        $token = $this->token->mint('contact', 'session-a');

        self::assertTrue($this->token->verify($token, 'contact', 'session-a')->valid);
        self::assertSame(TokenFailure::WrongSession, $this->token->verify($token, 'contact', 'session-b')->failure);
    }

    #[Test]
    public function an_unbound_token_is_rejected_when_a_session_is_required(): void
    {
        self::assertSame(TokenFailure::WrongSession, $this->token->verify($this->token->mint('contact'), 'contact', 'session-a')->failure);
    }

    #[Test]
    public function a_single_use_token_is_spent_after_one_verify(): void
    {
        config(['form-shield.tokens.single_use' => true]);
        Cache::store('array')->flush();
        $token = $this->token->mint('contact');

        self::assertTrue($this->token->verify($token, 'contact')->valid);
        self::assertSame(TokenFailure::Spent, $this->token->verify($token, 'contact')->failure);
    }

    #[Test]
    public function looking_at_a_single_use_token_does_not_spend_it(): void
    {
        config(['form-shield.tokens.single_use' => true]);
        $token = $this->token->mint('contact');

        self::assertTrue($this->token->verify($token, 'contact', consume: false)->valid);
        self::assertTrue($this->token->verify($token, 'contact')->valid);
    }

    #[Test]
    public function tokens_are_reusable_when_single_use_is_off(): void
    {
        $token = $this->token->mint('contact');

        self::assertTrue($this->token->verify($token, 'contact')->valid);
        self::assertTrue($this->token->verify($token, 'contact')->valid);
    }

    #[Test]
    public function the_request_session_is_used_when_bind_session_is_on(): void
    {
        config(['form-shield.tokens.bind_session' => true]);
        $this->app['request']->setLaravelSession($this->app['session.store']);

        $token = $this->token->mint('contact');

        self::assertTrue($this->token->verify($token, 'contact')->valid);

        $this->app['session.store']->setId(str_repeat('b', 40));

        self::assertSame(TokenFailure::WrongSession, $this->token->verify($token, 'contact')->failure);
    }

    #[Test]
    public function the_marker_is_not_the_token(): void
    {
        $token = $this->token->mint('contact');

        self::assertNotSame($token, Token::marker($token));
        self::assertSame(64, strlen(Token::marker($token)));
        self::assertSame(hash('sha256', 'form-shield-marker:'.$token), Token::marker($token));
    }

    private function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function decode(string $value): string
    {
        return (string) base64_decode(strtr($value, '-_', '+/'), true);
    }
}
