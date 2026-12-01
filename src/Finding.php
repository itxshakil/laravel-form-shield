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

    /** Findings for a rule that is in report-only mode: what it would have done, never done. */
    public const WOULD_CHALLENGE = 'would_challenge';

    public const WOULD_BAN = 'would_ban';

    public const WOULD_RATE_LIMIT = 'would_rate_limit';

    public const WOULD_HAVE = [self::WOULD_CHALLENGE, self::WOULD_BAN, self::WOULD_RATE_LIMIT];

    /** @param array<string, mixed> $evidence */
    public function __construct(
        public readonly string $signal,
        public readonly int $weight,
        public readonly bool $hard = false,
        public readonly array $evidence = [],
        public readonly string $mode = self::ENFORCE,
    ) {}

    /** Whether this records what a report-only rule would have done. */
    public function isWouldHave(): bool
    {
        return in_array($this->signal, self::WOULD_HAVE, true);
    }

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
