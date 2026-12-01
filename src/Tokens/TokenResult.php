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
    ) {}

    public static function valid(int $issuedAt, ?string $nonce, bool $legacy = false): self
    {
        return new self(true, $issuedAt, $nonce, null, $legacy);
    }

    public static function failed(TokenFailure $failure): self
    {
        return new self(false, null, null, $failure, false);
    }
}
