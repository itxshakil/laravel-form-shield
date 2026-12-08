<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Concerns;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Enums\SpamSource;
use Itxshakil\FormShield\Events\SubmissionReleased;
use Itxshakil\FormShield\Events\SubmissionReviewed;
use Itxshakil\FormShield\HeldActions;
use Itxshakil\FormShield\Jobs\RescoreSubmission;
use Itxshakil\FormShield\Reputation\ReputationStore;
use Itxshakil\FormShield\SubmissionSnapshot;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;
use Throwable;

/**
 * For models that store form submissions. Add the columns with
 * `$table->spamColumns()` in a migration, or upgrade a 1.x table with
 * `php artisan form-shield:columns {table} --upgrade`.
 *
 * Two different facts live on the row, and they're kept apart on purpose:
 *
 *   - What the detector thought: spam_reason, spam_score and spam_signals.
 *     Written once and never overwritten.
 *   - What is currently true: is_spam, plus spam_source, reviewed_at and
 *     reviewed_by when a person decided.
 *
 * With one boolean you couldn't tell a correct prediction from a corrected
 * one, and the labels would be useless for tuning.
 *
 * @property bool $is_spam
 * @property string|null $spam_reason
 * @property int $spam_score
 * @property array<string, int>|null $spam_signals
 * @property SpamSource $spam_source
 * @property Carbon|null $reviewed_at
 * @property string|null $reviewed_by
 * @property string|null $spam_action
 * @property string|null $spam_actor
 * @property string|null $spam_profile
 * @property string|null $spam_campaign
 * @property array<string, mixed>|null $spam_held
 *
 * @mixin Model
 */
trait HasSpamVerdict
{
    /** @var array{policy: string, snapshot: SubmissionSnapshot}|null A re-score to queue once the model is saved. */
    private ?array $pendingRescore = null;

    /** Whether a verdict was applied since the last save, so the save makes it the record's current one. */
    private bool $verdictApplied = false;

    /**
     * The one place a re-score is queued: when a model holding a verdict
     * with deferred signals pending is saved. The built-in log goes through
     * here too. Inside a transaction the job is queued once it commits, and
     * never for a rollback.
     */
    public static function bootHasSpamVerdict(): void
    {
        static::saved(static function (self $model): void {
            $pending = $model->pendingRescore;
            $applied = $model->verdictApplied;
            $model->pendingRescore = null;
            $model->verdictApplied = false;

            if ($applied) {
                // Once committed, a job queued for an earlier verdict on this record is stale.
                $model->getConnection()->afterCommit(static fn () => RescoreSubmission::noteCurrent($model, $pending['snapshot'] ?? null));
            }

            if ($pending !== null) {
                RescoreSubmission::dispatch($model, $pending['policy'], $pending['snapshot'])->afterCommit();
            }
        });
    }

    public function initializeHasSpamVerdict(): void
    {
        $this->mergeCasts([
            'is_spam' => 'boolean',
            'spam_score' => 'integer',
            'spam_signals' => 'array',
            'spam_source' => SpamSource::class,
            'reviewed_at' => 'datetime',
            'spam_held' => 'array',
        ]);
    }

    /**
     * Create and save a row from your validated data plus a verdict.
     *
     * `$attributes` go through normal mass-assignment (your `$fillable`
     * applies). The verdict columns are force-filled, so they're saved even
     * when they aren't fillable, which is the usual case.
     *
     * @param  array<string, mixed>  $attributes
     */
    public static function createWithVerdict(array $attributes, Verdict $verdict): static
    {
        $model = static::query()->make($attributes);
        $model->applyVerdict($verdict)->save();

        return $model;
    }

    /**
     * Copy a verdict onto the model (unsaved). Bypasses `$fillable` for the
     * verdict columns only.
     */
    public function applyVerdict(Verdict $verdict): static
    {
        $this->forceFill($verdict->toAttributes());

        // The deferred (networked) signals still wait for a queued re-score;
        // it is dispatched when the model is saved.
        $this->pendingRescore = $verdict->pending === null
            ? null
            : ['policy' => $verdict->profile, 'snapshot' => $verdict->pending];
        $this->verdictApplied = true;

        // Apps that haven't run the 2.0 upgrade migration keep saving: the new
        // columns are only written once the table has them.
        if (ColumnProbe::has($this, 'spam_action')) {
            $this->forceFill($verdict->toV2Attributes());
        }

        HeldActions::attach($this, $verdict);

        return $this;
    }

    /**
     * Apply a re-score result. The re-score job notes the record's current
     * verdict itself, under its row lock, so the save leaves the note alone.
     * Not public, so an app's save always notes its verdict: only the job
     * calls this, through a closure bound to the model. Protected, so that
     * works when the model inherits the trait from a parent class.
     */
    protected function applyRescoredVerdict(Verdict $verdict): static
    {
        $this->applyVerdict($verdict);
        $this->verdictApplied = false;

        return $this;
    }

    /** @param Builder<static> $query */
    public function scopeSpam(Builder $query): void
    {
        $query->where($query->qualifyColumn('is_spam'), true);
    }

    /** @param Builder<static> $query */
    public function scopeNotSpam(Builder $query): void
    {
        $query->where($query->qualifyColumn('is_spam'), false);
    }

    /** @param Builder<static> $query */
    public function scopeReviewed(Builder $query): void
    {
        $query->whereNotNull($query->qualifyColumn('reviewed_at'));
    }

    /** @param Builder<static> $query */
    public function scopeUnreviewed(Builder $query): void
    {
        $query->whereNull($query->qualifyColumn('reviewed_at'));
    }

    /**
     * Rows whose submitter was of this kind: `human`, `agent` or `unknown`.
     * `unknown` includes rows with no actor recorded, and every row of a
     * table without the `spam_actor` column.
     *
     * @param  Builder<static>  $query
     * @param  'human'|'agent'|'unknown'  $type
     *
     * @throws InvalidArgumentException For any other type.
     */
    public function scopeActorType(Builder $query, string $type): void
    {
        Actor::assertKind($type);

        if (ColumnProbe::has($this, 'spam_actor')) {
            Actor::whereKind($query->getQuery(), $query->qualifyColumn('spam_actor'), $type);
        } elseif ($type !== Actor::UNKNOWN) {
            $query->whereRaw('1 = 0');
        }
    }

    public function markAsSpam(Authenticatable|int|string|null $by = null): static
    {
        return $this->recordReview(true, $by);
    }

    public function markAsHam(Authenticatable|int|string|null $by = null): static
    {
        return $this->recordReview(false, $by);
    }

    /** What the detector concluded, whatever a reviewer did later. */
    public function detectorFlagged(): bool
    {
        return Reason::flagsSpam($this->spam_reason);
    }

    public function isReviewed(): bool
    {
        return $this->reviewed_at !== null;
    }

    /** A person ruled this legitimate after the detector flagged it. */
    public function isFalsePositive(): bool
    {
        return $this->isReviewed() && ! $this->is_spam && $this->detectorFlagged();
    }

    /** A person ruled this spam after the detector let it through. */
    public function isMissedSpam(): bool
    {
        return $this->isReviewed() && $this->is_spam && ! $this->detectorFlagged();
    }

    private function recordReview(bool $isSpam, Authenticatable|int|string|null $by): static
    {
        $wasSpam = (bool) $this->is_spam;
        $reviewer = match (true) {
            $by instanceof Authenticatable => is_scalar($id = $by->getAuthIdentifier()) ? (string) $id : null,
            $by === null => null,
            default => (string) $by,
        };

        $release = [];
        $previous = null;

        // Take the held actions off the row under a lock, in the same write as
        // the review, so two releases can't both get them. They run once that
        // write is committed, never inside it. The row is read and cleared
        // without global scopes, as the save writes it: a trashed row, or one a
        // tenant scope hides, is still reviewed.
        $this->getConnection()->transaction(function () use ($isSpam, $reviewer, &$release, &$previous): void {
            $fresh = $this->newQueryWithoutScopes()->whereKey($this->getKey())->lockForUpdate()->first();
            $held = $fresh?->getAttribute('spam_held');

            // The row as it was, with the label this one replaces: learned from
            // once the review is committed.
            $previous = $fresh ?? clone $this;

            $this->forceFill([
                'is_spam' => $isSpam,
                'spam_source' => SpamSource::Reviewer,
                'reviewed_at' => Carbon::now(),
                'reviewed_by' => $reviewer,
            ]);

            // Spam discards the held actions; ham releases them. The locked row
            // is cleared directly: this instance may already hold null, and
            // then its save would not write the column.
            if ($held !== null) {
                $this->newQueryWithoutScopes()->whereKey($this->getKey())->update(['spam_held' => null]);
            }

            if ($this->getAttribute('spam_held') !== null || $held !== null) {
                $this->forceFill(['spam_held' => null])->syncOriginalAttribute('spam_held');
            }

            if (! $isSpam && is_array($held)) {
                $release = array_values(array_filter($held, is_array(...)));
            }

            $this->save();
        });

        if ($previous !== null) {
            $this->getConnection()->afterCommit(fn () => $this->learnReputation($previous, $isSpam));
        }

        if ($release !== []) {
            $this->getConnection()->afterCommit(fn () => $this->releaseHeld($release));
        }

        if (Value::bool(config('form-shield.events', true), true)) {
            event(new SubmissionReviewed($this, $isSpam, $wasSpam, $reviewer));
        }

        return $this;
    }

    /**
     * Learning runs after the review is committed, in its own transaction,
     * so its row locks never join the review's: a deadlock there can't roll
     * the review back. A failure to learn is reported and never undoes it.
     */
    private function learnReputation(Model $previous, bool $isSpam): void
    {
        try {
            app(ReputationStore::class)->learn($previous, $isSpam);
        } catch (Throwable $e) {
            report($e);
        }
    }

    /**
     * Run the released actions in order. A failed action stays held with the
     * ones after it, and the error is reported. One that fails its signature
     * check is reported, never run, and stays held for someone to look at.
     *
     * @param  list<array<mixed>>  $held
     */
    private function releaseHeld(array $held): void
    {
        $released = 0;
        $kept = [];

        foreach ($held as $index => $entry) {
            try {
                if (HeldActions::run($entry)) {
                    $released++;
                } else {
                    $kept[] = $entry;
                }
            } catch (Throwable $e) {
                report($e);

                $kept = [...$kept, ...array_slice($held, $index)];

                break;
            }
        }

        if ($kept !== []) {
            $this->forceFill(['spam_held' => $kept])->save();
        }

        if ($released > 0 && Value::bool(config('form-shield.events', true), true)) {
            event(new SubmissionReleased($this, $released));
        }
    }
}
