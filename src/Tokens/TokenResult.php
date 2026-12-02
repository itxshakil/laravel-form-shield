<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tokens;

final class TokenResult
{
    private function __construct(
        public readonly bool $valid,
        public readonly ?int $issuedAt,
        public readonly ?string $nonce,
        public readonly ?TokenFailure $failure,
        public readonly bool $legacy,
        /** The policy a valid v2 token was minted for; null for a legacy token or a failure. */
        public readonly ?string $profile = null,
    ) {}

    public static function valid(int $issuedAt, ?string $nonce, bool $legacy = false, ?string $profile = null): self
    {
        return new self(true, $issuedAt, $nonce, null, $legacy, $profile);
    }

    public static function failed(TokenFailure $failure): self
    {
        return new self(false, null, null, $failure, false);
    }

    /**
     * Whether a valid token was minted for `default` but accepted by another
     * policy: its form is not bound to the policy it posts to.
     */
    public function unboundFor(string $policy): bool
    {
        return $this->valid && $this->profile === TokenV2::UNBOUND && $policy !== TokenV2::UNBOUND;
    }
}
