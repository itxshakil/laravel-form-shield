<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Reporting;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Support\Value;

/**
 * Per-signal precision, measured against human review labels.
 *
 *     $precision = Precision::measure(Inquiry::class, days: 30);
 *
 *     foreach ($precision->signals('contact') as $row) {
 *         $row->signal;       // 'no_js'
 *         $row->fired;        // 120
 *         $row->reviewed;     // 40
 *         $row->confirmedSpam; // 39
 *         $row->precision();  // 0.975, or null when nothing was reviewed
 *         $row->mode;         // SignalMode::Enforce or SignalMode::Report
 *     }
 *
 * The model is the built-in log's model or an app model using HasSpamVerdict.
 * Only rows a person ruled on count as ground truth: rows the detector flagged
 * that nobody checked are its own output, and scoring against them confirms
 * what it already believes.
 *
 * Rows are grouped by the policy that judged them (the `spam_profile` column).
 * A table without that column has no such record, so every row counts under
 * `default`; see `hasPolicyColumn()`.
 */
final class Precision
{
    /** The policy a row without a recorded policy counts under. */
    public const DEFAULT_POLICY = 'default';

    /** The group of rows whose policy names no threat, in `threats()`. */
    public const NO_THREAT = 'none';

    /**
     * @param  array<string, Tally>  $byPolicy
     * @param  Tally  $all  Every policy together.
     */
    private function __construct(
        private readonly Carbon $since,
        private readonly int $days,
        private readonly bool $policyColumn,
        private readonly string $reference,
        private readonly FormShield $shield,
        private readonly array $byPolicy,
        private readonly Tally $all,
    ) {}

    /**
     * Read the window's rows and tally them, in chunks, so the window can be as long as it likes.
     *
     * @param  class-string<Model>  $model
     * @param  string|null  $policy  Only count rows judged under this policy. Ignored when the table has no policy column.
     * @param  bool  $withoutGlobalScopes  Read every row, even ones a global scope on the model hides.
     * @param  FormShield|null  $shield  Resolves each policy's weights and modes. Defaults to the container's.
     */
    public static function measure(string $model, int $days = 30, ?string $policy = null, bool $withoutGlobalScopes = false, ?FormShield $shield = null): self
    {
        $days = max(1, $days);
        $since = Carbon::now()->subDays($days);
        $instance = new $model;
        $hasPolicyColumn = ColumnProbe::has($instance, 'spam_profile');
        $filter = $hasPolicyColumn ? $policy : null;

        $byPolicy = [];
        $all = new Tally;

        // Chunked, not get(): every submission writes a row and nothing prunes
        // by default, so the window has no upper bound. One pass fills every tally.
        $model::query()
            ->when($withoutGlobalScopes, static fn ($query) => $query->withoutGlobalScopes())
            ->when($filter !== null, static fn ($query) => $query->where($instance->qualifyColumn('spam_profile'), $filter))
            ->where($instance->qualifyColumn($instance->getCreatedAtColumn() ?? 'created_at'), '>=', $since)
            ->select([$instance->getKeyName(), 'is_spam', 'spam_reason', 'spam_score', 'spam_signals', 'spam_source', 'reviewed_at', ...($hasPolicyColumn ? ['spam_profile'] : [])])
            ->chunkById(1000, static function ($rows) use (&$byPolicy, &$all, $hasPolicyColumn): void {
                foreach ($rows as $row) {
                    $name = $hasPolicyColumn ? Value::string($row->getAttribute('spam_profile')) : '';
                    $name = $name === '' ? self::DEFAULT_POLICY : $name;
                    $byPolicy[$name] ??= new Tally;

                    $all->add($row);
                    $byPolicy[$name]->add($row);
                }
            });

        return new self($since, $days, $hasPolicyColumn, $policy ?? self::DEFAULT_POLICY, $shield ?? app(FormShield::class), $byPolicy, $all);
    }

    public function since(): Carbon
    {
        return $this->since;
    }

    public function days(): int
    {
        return $this->days;
    }

    /** Whether the table records the policy per row. When false, every row counts under `default`. */
    public function hasPolicyColumn(): bool
    {
        return $this->policyColumn;
    }

    /**
     * The policies that have rows in the window.
     *
     * @return list<string>
     */
    public function policies(): array
    {
        $names = array_keys($this->byPolicy);
        sort($names);

        return $names;
    }

    /**
     * Counts of the rows in the window, for one policy or (with null) all of them.
     *
     * @return array{submissions: int, quarantined: int, reviewed: int, false_positives: int, missed: int}
     */
    public function totals(?string $policy = null): array
    {
        $tally = $this->tallyFor($policy);

        return [
            'submissions' => $tally->total,
            'quarantined' => $tally->quarantined,
            'reviewed' => $tally->reviewed,
            'false_positives' => $tally->falsePositives,
            'missed' => $tally->missed,
        ];
    }

    /**
     * Each signal that fired, most often first: soft signals that carried
     * weight, plus the hard signal that decided a verdict. With null for the
     * policy, every policy counts together, with weight and mode read from the
     * policy `measure()` filtered on (else `default`).
     *
     * @return list<SignalPrecision>
     */
    public function signals(?string $policy = null): array
    {
        $tally = $this->tallyFor($policy);
        $resolved = $this->shield->profile($policy ?? $this->reference);
        $fired = $tally->fired;
        arsort($fired);

        $rows = [];

        foreach ($fired as $signal => $count) {
            $reviewed = $tally->onReviewed[$signal] ?? 0;
            $ham = $tally->onHam[$signal] ?? 0;
            $weight = $resolved->configuredWeight($signal);

            $rows[] = new SignalPrecision(
                $policy,
                $signal,
                $count,
                $reviewed,
                $reviewed - $ham,
                $resolved->mode($signal),
                $weight,
                $weight === null,
            );
        }

        return $rows;
    }

    /**
     * What report-only rules (`would_challenge`, `would_ban`, `would_rate_limit`)
     * would have done, measured the same way: of the reviewed rows one fired on,
     * how many were spam. Their mode is always `report`, and they have no weight.
     *
     * @return list<SignalPrecision>
     */
    public function wouldHave(?string $policy = null): array
    {
        $would = $this->tallyFor($policy)->would;
        uasort($would, static fn (array $a, array $b): int => $b['fired'] <=> $a['fired']);

        $rows = [];

        foreach ($would as $finding => $tally) {
            $rows[] = new SignalPrecision(
                $policy,
                (string) $finding,
                $tally['fired'],
                $tally['reviewed'],
                $tally['reviewed'] - $tally['ham'],
                SignalMode::Report,
                null,
                false,
            );
        }

        return $rows;
    }

    /**
     * Per policy, how many rows posted a token minted for `default`: forms
     * that do not name the policy they post to. Policies with none are left
     * out. Give each such form its policy's name so its tokens are bound.
     *
     * @return array<string, int>
     */
    public function unboundTokens(): array
    {
        $counts = array_filter(array_map(static fn (Tally $tally): int => $tally->unbound, $this->byPolicy));
        ksort($counts);

        return $counts;
    }

    /**
     * The window's rows grouped by the OWASP threat their policy names
     * (`Policy::threat()`), most rows first. Rows whose policy names none
     * count under `none`. The threat is the policy's current one, read now,
     * not stored per row.
     *
     * @return array<string, array{name: string|null, submissions: int, quarantined: int, reviewed: int, false_positives: int, missed: int}>
     */
    public function threats(): array
    {
        $threats = [];

        foreach ($this->policies() as $policy) {
            $id = $this->shield->profile($policy)->threat() ?? self::NO_THREAT;
            $totals = $this->totals($policy);
            $row = $threats[$id] ?? ['name' => Policy::THREATS[$id] ?? null, 'submissions' => 0, 'quarantined' => 0, 'reviewed' => 0, 'false_positives' => 0, 'missed' => 0];

            foreach ($totals as $key => $count) {
                $row[$key] += $count;
            }

            $threats[$id] = $row;
        }

        uksort($threats, static fn (string $a, string $b): int => [$a === self::NO_THREAT, -$threats[$a]['submissions'], $a] <=> [$b === self::NO_THREAT, -$threats[$b]['submissions'], $b]);

        return $threats;
    }

    /** Whether any policy with rows in the window names a threat. */
    public function hasThreats(): bool
    {
        return array_diff(array_keys($this->threats()), [self::NO_THREAT]) !== [];
    }

    private function tallyFor(?string $policy): Tally
    {
        return $policy === null ? $this->all : ($this->byPolicy[$policy] ?? new Tally);
    }
}
