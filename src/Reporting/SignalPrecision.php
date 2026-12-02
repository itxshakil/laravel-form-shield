<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Reporting;

use Itxshakil\FormShield\Enums\SignalMode;

/**
 * How one signal (or one report-only rule) measured against human review.
 *
 * Only rows a person ruled on are ground truth: `reviewed` counts those the
 * signal fired on, `confirmedSpam` the ones the person called spam.
 */
final readonly class SignalPrecision
{
    public function __construct(
        /** The policy the rows were judged under, or null for every policy together. */
        public ?string $policy,
        /** The signal name, a hard reason, or a `would_*` finding of a report-only rule. */
        public string $signal,
        /** Rows in the window it fired on, reviewed or not. */
        public int $fired,
        /** Of those, rows a person ruled on. */
        public int $reviewed,
        /** Of those, rows the person called spam. */
        public int $confirmedSpam,
        /** `report` for a `would_*` finding, or a signal set to report mode; else `enforce`. */
        public SignalMode $mode,
        /** The configured weight, or null for a hard signal and for a `would_*` finding. */
        public ?int $weight,
        /** Whether it only ever decided a verdict alone, with no weight in the score. */
        public bool $hard,
    ) {}

    /** Of the reviewed rows it fired on, the share that were spam (0 to 1), or null when none were reviewed. */
    public function precision(): ?float
    {
        return $this->reviewed === 0 ? null : $this->confirmedSpam / $this->reviewed;
    }

    /** Reviewed rows the person called legitimate. */
    public function reviewedAsHam(): int
    {
        return $this->reviewed - $this->confirmedSpam;
    }
}
