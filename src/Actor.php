<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Stringable;

/** Who submitted: a human, a named agent, or someone we could not tell. */
final class Actor implements Stringable
{
    private function __construct(
        public readonly string $kind,
        public readonly ?string $identity = null,
    ) {}

    public static function human(): self
    {
        return new self('human');
    }

    public static function agent(string $identity): self
    {
        return new self('agent', $identity);
    }

    public static function unknown(): self
    {
        return new self('unknown');
    }

    public function __toString(): string
    {
        return $this->identity === null ? $this->kind : $this->kind.':'.$this->identity;
    }
}
