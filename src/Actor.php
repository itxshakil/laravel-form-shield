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

    /** The inverse of `__toString()`: 'human', 'unknown' or 'agent:<identity>'. Null and anything else is unknown. */
    public static function fromString(?string $value): self
    {
        return match (true) {
            $value === 'human' => self::human(),
            is_string($value) && str_starts_with($value, 'agent:') && strlen($value) > 6 => self::agent(substr($value, 6)),
            default => self::unknown(),
        };
    }

    public function __toString(): string
    {
        return $this->identity === null ? $this->kind : $this->kind.':'.$this->identity;
    }
}
