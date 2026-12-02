<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Reporting;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Enums\SpamSource;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Support\Value;

/**
 * The counts of one group of rows. Precision keeps one per policy and one for all.
 *
 * @internal
 */
final class Tally
{
    public int $total = 0;

    public int $quarantined = 0;

    public int $reviewed = 0;

    public int $falsePositives = 0;

    public int $missed = 0;

    /** @var array<string, int> */
    public array $fired = [];

    /** @var array<string, int> */
    public array $onReviewed = [];

    /** @var array<string, int> */
    public array $onHam = [];

    /** @var array<string, array{fired: int, reviewed: int, ham: int}> `would_*` findings of report-only rules. */
    public array $would = [];

    /** Rows whose token came from a form minted for `default` (the `unbound_token` label). */
    public int $unbound = 0;

    public function add(Model $row): void
    {
        $this->total++;

        $source = $row->getAttribute('spam_source');
        $isGroundTruth = $source instanceof SpamSource
            ? $source->isGroundTruth()
            : $source === SpamSource::Reviewer->value;
        $isSpam = (bool) $row->getAttribute('is_spam');
        $isHam = $isGroundTruth && ! $isSpam;
        $flagged = self::detectorFlagged($row);

        if ($isSpam) {
            $this->quarantined++;
        }

        if ($isGroundTruth) {
            $this->reviewed++;

            if ($isHam && $flagged) {
                $this->falsePositives++;
            }

            if ($isSpam && ! $flagged) {
                $this->missed++;
            }
        }

        if (array_key_exists(Finding::UNBOUND_TOKEN, Value::map($row->getAttribute('spam_signals')))) {
            $this->unbound++;
        }

        foreach (self::wouldHaveFindings($row) as $finding) {
            $tally = $this->would[$finding] ?? ['fired' => 0, 'reviewed' => 0, 'ham' => 0];
            $tally['fired']++;
            $tally['reviewed'] += $isGroundTruth ? 1 : 0;
            $tally['ham'] += $isHam ? 1 : 0;
            $this->would[$finding] = $tally;
        }

        foreach (self::firedSignals($row) as $signal) {
            $this->fired[$signal] = ($this->fired[$signal] ?? 0) + 1;

            if ($isGroundTruth) {
                $this->onReviewed[$signal] = ($this->onReviewed[$signal] ?? 0) + 1;
            }

            if ($isHam) {
                $this->onHam[$signal] = ($this->onHam[$signal] ?? 0) + 1;
            }
        }
    }

    /**
     * The `would_*` findings stored on a row. They sit in `spam_signals` at
     * weight 0, so they never count as signals.
     *
     * @return list<string>
     */
    private static function wouldHaveFindings(Model $row): array
    {
        $signals = $row->getAttribute('spam_signals');

        return is_array($signals)
            ? array_values(array_filter(array_map(strval(...), array_keys($signals)), static fn (string $name): bool => in_array($name, Finding::WOULD_HAVE, true)))
            : [];
    }

    private static function detectorFlagged(Model $row): bool
    {
        $reason = $row->getAttribute('spam_reason');

        return is_string($reason) && Reason::flagsSpam($reason);
    }

    /**
     * Soft signals that carried weight, plus the hard signal that decided the
     * verdict, if any. A soft signal in report mode, stored as
     * `would_<signal>`, counts under its own name: its mode comes from the
     * policy, so the report shows it as `report`. Zero-weight entries (the
     * known_sender, injection_like and unbound_token labels) are
     * bookkeeping, not signals, as in `Verdict::reasons()`.
     *
     * @return list<string>
     */
    private static function firedSignals(Model $row): array
    {
        $names = [];

        foreach (Value::map($row->getAttribute('spam_signals')) as $name => $weight) {
            if (Value::int($weight) > 0) {
                $names[] = Finding::reportedSignal((string) $name) ?? (string) $name;
            }
        }

        $reason = $row->getAttribute('spam_reason');

        if (is_string($reason) && self::detectorFlagged($row) && $reason !== Reason::Score->value) {
            $names[] = $reason;
        }

        return array_values(array_unique($names));
    }
}
