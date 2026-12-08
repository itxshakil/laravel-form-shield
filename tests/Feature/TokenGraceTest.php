<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use Itxshakil\FormShield\Tokens\TokenFailure;
use PHPUnit\Framework\Attributes\Test;

final class TokenGraceTest extends TestCase
{
    #[Test]
    public function a_v1_token_is_accepted_during_the_grace_window(): void
    {
        $issued = now()->getTimestamp() - 60;
        $v1 = encrypt((string) $issued, false);
        config(['form-shield.tokens.legacy_until' => now()->addHour()->getTimestamp()]);

        $result = app(Token::class)->verify($v1, 'default');

        self::assertTrue($result->valid);
        self::assertTrue($result->legacy);
        self::assertSame($issued, $result->issuedAt);
        self::assertNull($result->nonce);
    }

    #[Test]
    public function a_v1_token_is_rejected_after_the_grace_window(): void
    {
        $v1 = encrypt((string) now()->getTimestamp(), false);
        config(['form-shield.tokens.legacy_until' => now()->subSecond()->getTimestamp()]);

        $result = app(Token::class)->verify($v1, 'default');

        self::assertFalse($result->valid);
        self::assertSame(TokenFailure::Malformed, $result->failure);
    }

    #[Test]
    public function a_v1_token_is_rejected_when_no_window_is_set(): void
    {
        self::assertFalse(app(Token::class)->verify(encrypt((string) now()->getTimestamp(), false), 'default')->valid);
    }

    #[Test]
    public function a_forged_v1_token_is_rejected_during_the_window(): void
    {
        config(['form-shield.tokens.legacy_until' => now()->addHour()->getTimestamp()]);

        self::assertFalse(app(Token::class)->verify('not-a-token', 'default')->valid);
        self::assertFalse(app(Token::class)->verify(encrypt('abc', false), 'default')->valid);
    }

    #[Test]
    public function the_inspector_accepts_a_v1_submission_during_the_window(): void
    {
        config(['form-shield.tokens.legacy_until' => now()->addHour()->getTimestamp()]);
        $v1 = encrypt((string) (now()->getTimestamp() - 30), false);

        $verdict = FormShield::inspect(\Itxshakil\FormShield\Submission::fromArray([
            'email' => 'jane@example.com',
            'message' => 'Hello, I would like a quote for hosting my small business website.',
            '_fs_started' => $v1,
            '_fs_js' => Token::marker($v1),
        ], '203.0.113.9', 'Mozilla/5.0'));

        self::assertTrue($verdict->passes());
    }
}
