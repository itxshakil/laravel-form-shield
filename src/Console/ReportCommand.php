<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Console\Concerns\ResolvesVerdictModel;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Enums\SpamSource;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Precision per signal, measured against human review labels.
 *
 * Every weight and threshold starts as a guess. This command replaces the
 * guesses with counts, and it's the reason to have people label submissions
 * at all.
 *
 * Only rows a person ruled on count as ground truth. Rows the detector
 * flagged that nobody checked are its own output, and scoring against them
 * just confirms what it already believes.
 */
final class ReportCommand extends Command
{
    use ResolvesVerdictModel;

    protected $signature = 'form-shield:report
        {model? : The Eloquent model that stores submissions (uses HasSpamVerdict). Defaults to the built-in log}
        {--days=30 : How far back to measure}
        {--profile= : Only count rows recorded under this profile, and show its weights (default: every row, default profile weights)}
        {--without-global-scopes : Read every row, even ones a global scope on the model hides}
        {--json : Print the report as JSON, for CI and dashboards}';

    protected $description = 'Per-signal spam detection precision, measured against human review labels';

    /** @var array<string, int> */
    private array $fired = [];

    /** @var array<string, int> */
    private array $firedOnReviewed = [];

    /** @var array<string, int> */
    private array $firedOnHam = [];

    /** @var array<string, array{fired: int, reviewed: int, ham: int}> `would_*` findings of report-only rules. */
    private array $would = [];

    private int $total = 0;

    private int $quarantined = 0;

    private int $reviewed = 0;

    private int $falsePositives = 0;

    private int $missed = 0;

    public function handle(FormShield $shield): int
    {
        $this->fired = $this->firedOnReviewed = $this->firedOnHam = $this->would = [];
        $this->total = $this->quarantined = $this->reviewed = $this->falsePositives = $this->missed = 0;

        $model = $this->verdictModel();

        if ($model === null) {
            return self::FAILURE;
        }

        $days = max(1, (int) $this->option('days'));
        $since = Carbon::now()->subDays($days);
        $profile = $this->option('profile');
        $profile = is_string($profile) && $profile !== '' ? $profile : null;
        $weights = $shield->profile($profile ?? 'default')->weights();

        $instance = new $model;
        $filterByProfile = false;

        if ($profile !== null) {
            $filterByProfile = ColumnProbe::has($instance, 'spam_profile');

            if (! $filterByProfile && ! $this->option('json')) {
                $this->line(sprintf(
                    'Note: [%s] has no spam_profile column, so every row is counted. Add it with: php artisan form-shield:columns %s --upgrade',
                    $instance->getTable(),
                    $instance->getTable(),
                ));
            }
        }

        // Chunked, not get(): every submission writes a row and nothing prunes
        // by default, so the window has no upper bound. One pass fills every tally.
        // --without-global-scopes is for a model whose scope hides quarantined
        // rows: without it, the report would see only the clean ones.
        $model::query()
            ->when((bool) $this->option('without-global-scopes'), static fn ($query) => $query->withoutGlobalScopes())
            ->when($filterByProfile, static fn ($query) => $query->where($instance->qualifyColumn('spam_profile'), $profile))
            ->where($instance->qualifyColumn($instance->getCreatedAtColumn() ?? 'created_at'), '>=', $since)
            ->select([$instance->getKeyName(), 'is_spam', 'spam_reason', 'spam_score', 'spam_signals', 'spam_source', 'reviewed_at'])
            ->chunkById(1000, function ($rows): void {
                foreach ($rows as $row) {
                    $this->tally($row);
                }
            });

        if ($this->option('json')) {
            $this->output->writeln(
                (string) json_encode($this->summary($since, $days, $weights), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                OutputInterface::OUTPUT_RAW,
            );

            return self::SUCCESS;
        }

        if ($this->total === 0) {
            $this->warn(sprintf('No submissions in the last %d days.', $days));

            return self::SUCCESS;
        }

        $this->newLine();
        $this->line(sprintf('Submissions since %s: <info>%d</info>', $since->toDateString(), $this->total));
        $this->newLine();

        $this->renderSignalTable($weights);
        $this->renderWouldHave();
        $this->renderTotals();

        if ($this->reviewed === 0) {
            $this->newLine();
            $this->warn('No reviewed rows yet, so precision cannot be measured. Label some submissions '
                .'with markAsSpam() / markAsHam() first, including some false positives.');
        }

        return self::SUCCESS;
    }

    /**
     * @param  array<string, int>  $weights
     * @return array<string, mixed>
     */
    private function summary(Carbon $since, int $days, array $weights): array
    {
        $fired = $this->fired;
        arsort($fired);

        $signals = [];

        foreach ($fired as $signal => $count) {
            $reviewed = $this->firedOnReviewed[$signal] ?? 0;
            $ham = $this->firedOnHam[$signal] ?? 0;

            $signals[] = [
                'signal' => $signal,
                // Null for a hard signal: it has no weight, it decides alone.
                'weight' => $weights[$signal] ?? null,
                'fired' => $count,
                'reviewed' => $reviewed,
                'reviewed_as_ham' => $ham,
                'precision' => $reviewed === 0 ? null : round(($reviewed - $ham) / $reviewed, 4),
            ];
        }

        return [
            'since' => $since->toIso8601String(),
            'days' => $days,
            'submissions' => $this->total,
            'quarantined' => $this->quarantined,
            'reviewed' => $this->reviewed,
            'false_positives' => $this->falsePositives,
            'missed' => $this->missed,
            'signals' => $signals,
            'would_have' => $this->wouldHaveRows(),
        ];
    }

    private function tally(Model $row): void
    {
        $this->total++;

        $source = $row->getAttribute('spam_source');
        $isGroundTruth = $source instanceof SpamSource
            ? $source->isGroundTruth()
            : $source === SpamSource::Reviewer->value;
        $isSpam = (bool) $row->getAttribute('is_spam');
        $isHam = $isGroundTruth && ! $isSpam;
        $flagged = $this->detectorFlagged($row);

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

        foreach ($this->wouldHaveFindings($row) as $finding) {
            $tally = $this->would[$finding] ?? ['fired' => 0, 'reviewed' => 0, 'ham' => 0];
            $tally['fired']++;
            $tally['reviewed'] += $isGroundTruth ? 1 : 0;
            $tally['ham'] += $isHam ? 1 : 0;
            $this->would[$finding] = $tally;
        }

        foreach ($this->firedSignals($row) as $signal) {
            $this->fired[$signal] = ($this->fired[$signal] ?? 0) + 1;

            if ($isGroundTruth) {
                $this->firedOnReviewed[$signal] = ($this->firedOnReviewed[$signal] ?? 0) + 1;
            }

            if ($isHam) {
                $this->firedOnHam[$signal] = ($this->firedOnHam[$signal] ?? 0) + 1;
            }
        }
    }

    /** @param array<string, int> $weights */
    private function renderSignalTable(array $weights): void
    {
        if ($this->fired === []) {
            $this->warn('No signals fired in this window.');

            return;
        }

        $fired = $this->fired;
        arsort($fired);

        $rows = [];

        foreach ($fired as $signal => $count) {
            $reviewed = $this->firedOnReviewed[$signal] ?? 0;
            $ham = $this->firedOnHam[$signal] ?? 0;

            $rows[] = [
                $signal,
                isset($weights[$signal]) ? (string) $weights[$signal] : 'hard',
                (string) $count,
                (string) $reviewed,
                (string) $ham,
                $this->rate($reviewed - $ham, $reviewed),
            ];
        }

        $this->table(['Signal', 'Weight', 'Fired', 'Reviewed', 'Reviewed as ham', 'Precision'], $rows);
    }

    /**
     * What report-only rules would have done, with precision worked out as for
     * a signal: of the reviewed rows it fired on, how many were spam.
     *
     * @return list<array{finding: string, fired: int, reviewed: int, reviewed_as_ham: int, precision: float|null}>
     */
    private function wouldHaveRows(): array
    {
        $would = $this->would;
        uasort($would, static fn (array $a, array $b): int => $b['fired'] <=> $a['fired']);

        $rows = [];

        foreach ($would as $finding => $tally) {
            $rows[] = [
                'finding' => $finding,
                'fired' => $tally['fired'],
                'reviewed' => $tally['reviewed'],
                'reviewed_as_ham' => $tally['ham'],
                'precision' => $tally['reviewed'] === 0 ? null : round(($tally['reviewed'] - $tally['ham']) / $tally['reviewed'], 4),
            ];
        }

        return $rows;
    }

    private function renderWouldHave(): void
    {
        $rows = $this->wouldHaveRows();

        if ($rows === []) {
            return;
        }

        $this->newLine();
        $this->line('<comment>Would have</comment> (report-only rules: decided and recorded, never applied)');
        $this->table(
            ['Would have', 'Fired', 'Reviewed', 'Reviewed as ham', 'Precision'],
            array_map(fn (array $row): array => [
                $row['finding'],
                (string) $row['fired'],
                (string) $row['reviewed'],
                (string) $row['reviewed_as_ham'],
                $this->rate($row['reviewed'] - $row['reviewed_as_ham'], $row['reviewed']),
            ], $rows),
        );
    }

    /**
     * The `would_*` findings stored on a row. They sit in `spam_signals` at
     * weight 0, so they never count as signals.
     *
     * @return list<string>
     */
    private function wouldHaveFindings(Model $row): array
    {
        $signals = $row->getAttribute('spam_signals');

        return is_array($signals)
            ? array_values(array_filter(array_map(strval(...), array_keys($signals)), static fn (string $name): bool => in_array($name, Finding::WOULD_HAVE, true)))
            : [];
    }

    private function renderTotals(): void
    {
        $this->line(sprintf('Quarantined:      %d', $this->quarantined));
        $this->line(sprintf('Reviewed:         %d', $this->reviewed));
        $this->line(sprintf(
            'False positives:  %d%s',
            $this->falsePositives,
            $this->reviewed > 0 ? sprintf('  (%s of reviewed)', $this->rate($this->falsePositives, $this->reviewed)) : '',
        ));
        $this->line(sprintf('Missed spam:      %d  (marked spam by a reviewer, passed by the detector)', $this->missed));
        $this->newLine();
        $this->line('<comment>Precision only counts reviewed rows.</comment> A soft signal at 100% over a meaningful');
        $this->line('sample is a candidate for a higher weight or a hard signal. One below ~90% wants a');
        $this->line('lower weight, or removal. Note the date in config/form-shield.php when you change one.');
    }

    private function detectorFlagged(Model $row): bool
    {
        $reason = $row->getAttribute('spam_reason');

        return is_string($reason) && Reason::flagsSpam($reason);
    }

    /**
     * Soft signals that carried weight, plus the hard signal that decided the
     * verdict, if any. Zero-weight entries (the known-sender marker) are
     * bookkeeping, not signals.
     *
     * @return list<string>
     */
    private function firedSignals(Model $row): array
    {
        $signals = $row->getAttribute('spam_signals');
        $names = is_array($signals)
            ? array_keys(array_filter($signals, static fn (mixed $weight): bool => Value::int($weight) > 0))
            : [];

        $reason = $row->getAttribute('spam_reason');

        if (is_string($reason) && $this->detectorFlagged($row) && $reason !== Reason::Score->value) {
            $names[] = $reason;
        }

        return array_map(strval(...), $names);
    }

    private function rate(int $part, int $whole): string
    {
        return $whole === 0 ? '-' : sprintf('%.1f%%', ($part / $whole) * 100);
    }
}
