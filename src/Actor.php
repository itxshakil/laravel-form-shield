<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Illuminate\Database\Query\Builder;
use InvalidArgumentException;
use Stringable;

/** Who submitted: a human, a named agent, or someone we could not tell. */
final class Actor implements Stringable
{
    public const HUMAN = 'human';

    public const AGENT = 'agent';

    public const UNKNOWN = 'unknown';

    public const KINDS = [self::HUMAN, self::AGENT, self::UNKNOWN];

    private function __construct(
        public readonly string $kind,
        public readonly ?string $identity = null,
    ) {}

    public static function human(): self
    {
        return new self(self::HUMAN);
    }

    public static function agent(string $identity): self
    {
        return new self(self::AGENT, $identity);
    }

    public static function unknown(): self
    {
        return new self(self::UNKNOWN);
    }

    /** The inverse of `__toString()`: 'human', 'unknown' or 'agent:<identity>'. Null and anything else is unknown. */
    public static function fromString(?string $value): self
    {
        return match (true) {
            $value === self::HUMAN => self::human(),
            is_string($value) && str_starts_with($value, self::AGENT.':') && strlen($value) > 6 => self::agent(substr($value, 6)),
            default => self::unknown(),
        };
    }

    /**
     * @internal
     *
     * @throws InvalidArgumentException For a kind that is not one of KINDS.
     */
    public static function assertKind(string $kind): void
    {
        if (! in_array($kind, self::KINDS, true)) {
            throw new InvalidArgumentException(sprintf('Unknown actor type [%s]. Use one of: %s.', $kind, implode(', ', self::KINDS)));
        }
    }

    /**
     * Narrow a query to the rows whose stored actor (`__toString()`) reads
     * back as this kind with `fromString()`: `unknown` includes null and any
     * value that is neither `human` nor `agent:<identity>`.
     *
     * @internal
     *
     * @throws InvalidArgumentException For a kind that is not one of KINDS.
     */
    public static function whereKind(Builder $query, string $column, string $kind): void
    {
        self::assertKind($kind);
        $agent = self::AGENT.':_%';

        match ($kind) {
            self::HUMAN => $query->where($column, self::HUMAN),
            self::AGENT => $query->where($column, 'like', $agent),
            self::UNKNOWN => $query->where(static fn (Builder $query): Builder => $query
                ->whereNull($column)
                ->orWhere(static fn (Builder $query): Builder => $query->where($column, '!=', self::HUMAN)->where($column, 'not like', $agent))),
            default => null,
        };
    }

    public function __toString(): string
    {
        return $this->identity === null ? $this->kind : $this->kind.':'.$this->identity;
    }
}
