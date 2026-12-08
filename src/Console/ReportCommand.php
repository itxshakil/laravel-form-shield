<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Itxshakil\FormShield\Console\Concerns\ResolvesVerdictModel;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Reporting\Precision;
use Itxshakil\FormShield\Reporting\SignalPrecision;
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

    public function handle(): int
    {
        $model = $this->verdictModel();

        if ($model === null) {
            return self::FAILURE;
        }

        $days = max(1, (int) $this->option('days'));
        $profile = $this->option('profile');
        $profile = is_string($profile) && $profile !== '' ? $profile : null;

        $precision = Precision::measure($model, $days, $profile, (bool) $this->option('without-global-scopes'));

        if ($profile !== null && ! $precision->hasPolicyColumn() && ! $this->option('json')) {
            $table = (new $model)->getTable();

            $this->line(sprintf(
                'Note: [%s] has no spam_profile column, so every row is counted. Add it with: php artisan form-shield:columns %s --upgrade',
                $table,
                $table,
            ));
        }

        if ($this->option('json')) {
            $this->output->writeln(
                (string) json_encode($this->summary($precision), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
                OutputInterface::OUTPUT_RAW,
            );

            return self::SUCCESS;
        }

        $totals = $precision->totals();

        if ($totals['submissions'] === 0) {
            $this->warn(sprintf('No submissions in the last %d days.', $days));

            return self::SUCCESS;
        }

        $this->newLine();
        $this->line(sprintf('Submissions since %s: <info>%d</info>', $precision->since()->toDateString(), $totals['submissions']));
        $this->newLine();

        [$enforced, $reported] = self::byMode($precision->signals());

        $this->renderSignalTable($enforced);
        $this->renderReportMode($reported);
        $this->renderWouldHave($precision->wouldHave());
        $this->renderThreats($precision);
        $this->renderUnbound($precision->unboundTokens());
        $this->renderTotals($totals);

        if ($totals['reviewed'] === 0) {
            $this->newLine();
            $this->warn('No reviewed rows yet, so precision cannot be measured. Label some submissions '
                .'with markAsSpam() / markAsHam() first, including some false positives.');
        }

        return self::SUCCESS;
    }

    /** @return array<string, mixed> */
    private function summary(Precision $precision): array
    {
        $totals = $precision->totals();
        $row = static fn (SignalPrecision $row): array => [
            'signal' => $row->signal,
            // Null for a hard signal: it has no weight, it decides alone.
            'weight' => $row->weight,
            'fired' => $row->fired,
            'reviewed' => $row->reviewed,
            'reviewed_as_ham' => $row->reviewedAsHam(),
            'precision' => self::rounded($row),
        ];
        [$enforced, $reported] = self::byMode($precision->signals());

        return [
            'since' => $precision->since()->toIso8601String(),
            'days' => $precision->days(),
            'submissions' => $totals['submissions'],
            'quarantined' => $totals['quarantined'],
            'reviewed' => $totals['reviewed'],
            'false_positives' => $totals['false_positives'],
            'missed' => $totals['missed'],
            'signals' => array_map($row, $enforced),
            // Recorded as would_<signal>, never added to a score.
            'report_mode' => array_map($row, $reported),
            'would_have' => array_map(static fn (SignalPrecision $row): array => [
                'finding' => $row->signal,
                'fired' => $row->fired,
                'reviewed' => $row->reviewed,
                'reviewed_as_ham' => $row->reviewedAsHam(),
                'precision' => self::rounded($row),
            ], $precision->wouldHave()),
            'threats' => $precision->threats(),
            'unbound_tokens' => $precision->unboundTokens(),
        ];
    }

    /**
     * The signals that counted, and those in report mode, which were only
     * recorded: a reader must not take one for the other.
     *
     * @param  list<SignalPrecision>  $rows
     * @return array{list<SignalPrecision>, list<SignalPrecision>}
     */
    private static function byMode(array $rows): array
    {
        $reported = static fn (SignalPrecision $row): bool => $row->mode === SignalMode::Report;

        return [
            array_values(array_filter($rows, static fn (SignalPrecision $row): bool => ! $reported($row))),
            array_values(array_filter($rows, $reported)),
        ];
    }

    private static function rounded(SignalPrecision $row): ?float
    {
        $precision = $row->precision();

        return $precision === null ? null : round($precision, 4);
    }

    /** @param list<SignalPrecision> $signals */
    private function renderSignalTable(array $signals): void
    {
        if ($signals === []) {
            $this->warn('No signals fired in this window.');

            return;
        }

        $this->table(['Signal', 'Weight', 'Fired', 'Reviewed', 'Reviewed as ham', 'Precision'], array_map(fn (SignalPrecision $row): array => [
            $row->signal,
            $row->weight !== null ? (string) $row->weight : 'hard',
            (string) $row->fired,
            (string) $row->reviewed,
            (string) $row->reviewedAsHam(),
            $this->rate($row->confirmedSpam, $row->reviewed),
        ], $signals));
    }

    /**
     * Signals in report mode: what they found, with the weight they would
     * have added, and how that held up against review.
     *
     * @param  list<SignalPrecision>  $rows
     */
    private function renderReportMode(array $rows): void
    {
        if ($rows === []) {
            return;
        }

        $this->newLine();
        $this->line('<comment>Report mode</comment> (signals recorded as would_<signal>, never added to a score)');
        $this->table(
            ['Signal', 'Would add', 'Fired', 'Reviewed', 'Reviewed as ham', 'Precision'],
            array_map(fn (SignalPrecision $row): array => [
                $row->signal,
                $row->weight !== null ? (string) $row->weight : '-',
                (string) $row->fired,
                (string) $row->reviewed,
                (string) $row->reviewedAsHam(),
                $this->rate($row->confirmedSpam, $row->reviewed),
            ], $rows),
        );
    }

    /**
     * What report-only rules would have done, with precision worked out as for
     * a signal: of the reviewed rows it fired on, how many were spam.
     *
     * @param  list<SignalPrecision>  $rows
     */
    private function renderWouldHave(array $rows): void
    {
        if ($rows === []) {
            return;
        }

        $this->newLine();
        $this->line('<comment>Would have</comment> (report-only rules: decided and recorded, never applied)');
        $this->table(
            ['Would have', 'Fired', 'Reviewed', 'Reviewed as ham', 'Precision'],
            array_map(fn (SignalPrecision $row): array => [
                $row->signal,
                (string) $row->fired,
                (string) $row->reviewed,
                (string) $row->reviewedAsHam(),
                $this->rate($row->confirmedSpam, $row->reviewed),
            ], $rows),
        );
    }

    /**
     * Policies that accepted tokens minted for `default`, from forms that do
     * not name their policy.
     *
     * @param  array<string, int>  $counts
     */
    private function renderUnbound(array $counts): void
    {
        if ($counts === []) {
            return;
        }

        $this->newLine();
        $this->line('<comment>Unbound forms</comment> (tokens minted for default; give these forms their policy\'s name, e.g. <x-form-shield profile="contact" />)');
        $this->table(
            ['Policy', 'Submissions with an unbound token'],
            array_map(static fn (string $policy, int $count): array => [$policy, (string) $count], array_keys($counts), $counts),
        );
    }

    /** Rows per OWASP threat (`Policy::threat()`), shown once some policy names one. */
    private function renderThreats(Precision $precision): void
    {
        if (! $precision->hasThreats()) {
            return;
        }

        $this->newLine();
        $this->line('<comment>By threat</comment> (the OWASP automated threat each policy names)');
        $this->table(
            ['Threat', 'Submissions', 'Quarantined', 'Reviewed', 'False positives', 'Missed spam'],
            array_map(static fn (string $id, array $row): array => [
                $row['name'] === null ? $id : $id.' '.$row['name'],
                (string) $row['submissions'],
                (string) $row['quarantined'],
                (string) $row['reviewed'],
                (string) $row['false_positives'],
                (string) $row['missed'],
            ], array_keys($precision->threats()), $precision->threats()),
        );
    }

    /** @param array{submissions: int, quarantined: int, reviewed: int, false_positives: int, missed: int} $totals */
    private function renderTotals(array $totals): void
    {
        $this->line(sprintf('Quarantined:      %d', $totals['quarantined']));
        $this->line(sprintf('Reviewed:         %d', $totals['reviewed']));
        $this->line(sprintf(
            'False positives:  %d%s',
            $totals['false_positives'],
            $totals['reviewed'] > 0 ? sprintf('  (%s of reviewed)', $this->rate($totals['false_positives'], $totals['reviewed'])) : '',
        ));
        $this->line(sprintf('Missed spam:      %d  (marked spam by a reviewer, passed by the detector)', $totals['missed']));
        $this->newLine();
        $this->line('<comment>Precision only counts reviewed rows.</comment> A soft signal at 100% over a meaningful');
        $this->line('sample is a candidate for a higher weight or a hard signal. One below ~90% wants a');
        $this->line('lower weight, or removal. Note the date in config/form-shield.php when you change one.');
    }

    private function rate(int $part, int $whole): string
    {
        return $whole === 0 ? '-' : sprintf('%.1f%%', ($part / $whole) * 100);
    }
}
