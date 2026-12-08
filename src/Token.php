<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\StringEncrypter;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Tokens\TokenFailure;
use Itxshakil\FormShield\Tokens\TokenResult;
use Itxshakil\FormShield\Tokens\TokenV2;

/**
 * The "form started at" token: a signed v2 token bound to a profile, plus the
 * 1.x encrypted-timestamp decoder for the grace window after an upgrade
 * (`tokens.legacy_until`).
 */
final class Token
{
    public function __construct(
        private readonly TokenV2 $v2,
        private readonly StringEncrypter $encrypter,
        private readonly Config $config,
    ) {}

    public function mint(string $profile = 'default', ?string $sessionId = null): string
    {
        return $this->v2->mint($profile, $this->session($sessionId));
    }

    /**
     * Mint as if the form was rendered at `$issuedAt`. For tests: use
     * `InteractsWithFormShield::formShieldFields()` rather than calling it.
     *
     * @internal
     */
    public function mintAt(int $issuedAt, string $profile = 'default', ?string $sessionId = null): string
    {
        return $this->v2->mint($profile, $this->session($sessionId), $issuedAt);
    }

    /**
     * @param  bool  $consume  Pass false to look without spending a single-use token.
     */
    public function verify(string $token, string $profile = 'default', ?string $sessionId = null, bool $consume = true): TokenResult
    {
        if ($token === '') {
            return TokenResult::failed(TokenFailure::Missing);
        }

        if (str_starts_with($token, TokenV2::PREFIX)) {
            return $this->v2->verify($token, $profile, $this->session($sessionId), $consume);
        }

        return $this->verifyLegacy($token);
    }

    /** What the shield script writes into the JS field once it has run. */
    public static function marker(string $token): string
    {
        return hash('sha256', 'form-shield-marker:'.$token);
    }

    /**
     * When the token says it was issued, without verifying it. For display
     * only, such as the refresh time the component renders. Null for a token
     * that is not v2-shaped.
     */
    public static function issuedAt(string $token): ?int
    {
        return app(TokenV2::class)->issuedAt($token);
    }

    /**
     * The end of the 1.x token window, `tokens.legacy_until`, or null when
     * it is not set. The one place it is read: the verifier, the policy and
     * `form-shield:doctor` all go through here.
     */
    public static function legacyUntil(Config $config): ?int
    {
        return Value::nullableInt($config->get('form-shield.tokens.legacy_until'));
    }

    /** Whether 1.x tokens are still accepted: `tokens.legacy_until` is set and in the future. */
    public static function inLegacyWindow(Config $config): bool
    {
        $until = self::legacyUntil($config);

        return $until !== null && $until > Carbon::now()->getTimestamp();
    }

    private function verifyLegacy(string $token): TokenResult
    {
        if (! self::inLegacyWindow($this->config)) {
            return TokenResult::failed(TokenFailure::Malformed);
        }

        try {
            $value = $this->encrypter->decryptString($token);
        } catch (DecryptException) {
            return TokenResult::failed(TokenFailure::Malformed);
        }

        return ctype_digit($value) ? TokenResult::valid((int) $value, null, true) : TokenResult::failed(TokenFailure::Malformed);
    }

    /** The explicit session id, or the request's when `tokens.bind_session` is on. */
    private function session(?string $sessionId): ?string
    {
        if ($sessionId !== null || ! Value::bool($this->config->get('form-shield.tokens.bind_session'))) {
            return $sessionId;
        }

        $request = request();

        return $request->hasSession() ? $request->session()->getId() : null;
    }
}
