<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

final readonly class Challenge
{
    /** @param array<string, mixed> $payload Public: sent to the client. */
    public function __construct(
        public string $driver,
        public string $parkedId,
        public array $payload,
        public int $expiresAt,
    ) {}
}
