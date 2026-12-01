<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

/**
 * One signal's contribution to a verdict.
 *
 * A hard finding decides on its own. A soft finding adds its weight to the
 * score. A finding in `report` mode is recorded but never counts.
 */
final class Finding
{
    public const ENFORCE = 'enforce';

    public const REPORT = 'report';

    /** @param array<string, mixed> $evidence */
    public function __construct(
        public readonly string $signal,
        public readonly int $weight,
        public readonly bool $hard = false,
        public readonly array $evidence = [],
        public readonly string $mode = self::ENFORCE,
    ) {}

    public function enforced(): bool
    {
        return $this->mode === self::ENFORCE;
    }

    /** @return array{signal: string, weight: int, hard: bool, evidence: array<string, mixed>, mode: string} */
    public function toArray(): array
    {
        return [
            'signal' => $this->signal,
            'weight' => $this->weight,
            'hard' => $this->hard,
            'evidence' => $this->evidence,
            'mode' => $this->mode,
        ];
    }
}
