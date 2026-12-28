<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Container\Container;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Queue\ShouldBeEncrypted;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Itxshakil\FormShield\Events\SubmissionRescored;
use Itxshakil\FormShield\Inspector;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\SubmissionSnapshot;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;
use LogicException;
use Throwable;

/**
 * Runs the deferred (networked) signals after the response, on a stored record,
 * and saves the result onto it. The record may move into or out of quarantine.
 *
 * The job holds the record, the policy name and a SubmissionSnapshot: the
 * input redacted as the log stores it (strings capped), the keyed IP hash and
 * the user agent. Never the raw address, so a deferred signal sees no IP and
 * a quarantine found here is not a strike toward a ban. A custom
 * DeferredSignal gets the snapshot's fields only. The snapshot has the email
 * and the message in it, so the queued payload is encrypted.
 *
 * A row a reviewer already decided is left alone: the person's call stands.
 * Without a stored record, deferred signals don't run (see `options.inline`).
 *
 * A record is re-scored once per pending verdict: the job claims the record
 * and that verdict (what it waits for, and when it was inspected) in the cache
 * (the `form-shield.cache_store`, else the default store) before it runs, so a
 * redelivered copy does nothing, and gives the claim back when it fails before
 * the save, so a retry still runs. A later verdict applied to the same record
 * is a new claim, so it is re-scored too.
 *
 * The job carries the hash of the pending verdict it was queued for, and the
 * record's current pending verdict is noted in the same cache when it is
 * saved. A job that arrives after a newer verdict was saved on the record,
 * with or without anything pending, is stale and does nothing, so it never
 * scores an older input over the newer row. With no note (an evicted cache)
 * the job runs, as before.
 *
 * The signals run without a lock and can be slow, so the result is saved
 * under a row lock only if the row is unchanged since it was scored: no
 * review, no newer note, the same verdict columns. Otherwise it is dropped.
 * The job notes its own result under that lock, so it never marks a newer
 * pending verdict as done.
 */
final class RescoreSubmission implements ShouldBeEncrypted, ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public bool $deleteWhenMissingModels = true;

    /** How long a record's claim is kept: past any queue's retry window. */
    private const CLAIM_SECONDS = 7 * 86400;

    /** The note for a record whose current verdict has nothing pending. */
    private const NOTHING_PENDING = 'none';

    /** The columns a newer verdict or a review changes. */
    private const VERDICT_COLUMNS = ['is_spam', 'spam_reason', 'spam_score', 'spam_signals', 'spam_source', 'spam_action', 'reviewed_at'];

    /** Which pending verdict this job was queued for. */
    public readonly string $pendingHash;

    /** @param  Model  $record  A model using HasSpamVerdict. */
    public function __construct(
        public readonly Model $record,
        public readonly string $policy,
        public readonly SubmissionSnapshot $snapshot,
    ) {
        $this->pendingHash = $snapshot->pendingHash();
    }

    /**
     * Note the verdict just saved on a record as its current one: the pending
     * verdict a queued job is for, or null for one with nothing pending. A
     * record with no note yet and nothing pending is left without one, so a
     * plain save writes nothing to the cache.
     */
    public static function noteCurrent(Model $record, ?SubmissionSnapshot $pending): void
    {
        $cache = self::cache();
        $key = self::currentKey($record);

        if ($pending !== null) {
            $cache->put($key, $pending->pendingHash(), self::CLAIM_SECONDS);
        } elseif ($cache->has($key)) {
            $cache->put($key, self::NOTHING_PENDING, self::CLAIM_SECONDS);
        }
    }

    private static function cache(): Cache
    {
        $config = Container::getInstance()->make(Config::class);

        return Container::getInstance()->make(CacheFactory::class)->store(Value::string($config->get('form-shield.cache_store')) ?: null);
    }

    private static function currentKey(Model $record): string
    {
        $key = $record->getKey();

        return CacheKey::make('rescore-current', hash('xxh128', $record::class.'|'.(is_scalar($key) ? (string) $key : '')));
    }

    public function handle(Inspector $inspector, Config $config, Dispatcher $events, CacheFactory $caches): void
    {
        if (! method_exists($this->record, 'applyVerdict')) {
            throw new LogicException(sprintf('%s must use the HasSpamVerdict trait to be re-scored.', $this->record::class));
        }

        // Read the row as it is now: a reviewer may have decided it since.
        $record = $this->record->fresh();

        if ($record === null || $record->getAttribute('reviewed_at') !== null || ! method_exists($record, 'applyVerdict')) {
            return;
        }

        $cache = $caches->store(Value::string($config->get('form-shield.cache_store')) ?: null);
        $current = $cache->get(self::currentKey($record));

        if (is_string($current) && $current !== $this->pendingHash) {
            return;
        }

        $key = $record->getKey();
        $claim = CacheKey::make('rescored', hash('xxh128', implode('|', [
            $record::class,
            is_scalar($key) ? (string) $key : '',
            implode(',', $this->snapshot->pending),
            $this->snapshot->inspectedAt ?? '',
        ])));

        if (! $cache->add($claim, true, self::CLAIM_SECONDS)) {
            return;
        }

        $noted = false;

        try {
            $before = Verdict::fromRecord($record);
            $submission = Submission::fromArray($this->snapshot->input, null, $this->snapshot->userAgent);
            $after = $inspector->rescore($submission, $before, $this->policy);

            // The lookups above can be slow. Save only if the row is still the
            // one that was scored, under a lock, and note the result there too.
            $saved = $record->getConnection()->transaction(function () use ($record, $after, $cache, &$noted): ?Model {
                $locked = $record->newQueryWithoutScopes()->whereKey($record->getKey())->lockForUpdate()->first();

                if (! $locked instanceof Model || ! method_exists($locked, 'applyRescoredVerdict') || ! $this->stillCurrent($record, $locked, $cache)) {
                    return null;
                }

                (fn () => $this->applyRescoredVerdict($after))->call($locked);
                $locked->save();

                $cache->put(self::currentKey($locked), $after->pending?->pendingHash() ?? self::NOTHING_PENDING, self::CLAIM_SECONDS);
                $noted = true;

                return $locked;
            });
        } catch (Throwable $e) {
            $cache->forget($claim);

            if ($noted) {
                $cache->put(self::currentKey($record), $this->pendingHash, self::CLAIM_SECONDS);
            }

            throw $e;
        }

        if ($saved !== null && Value::bool($config->get('form-shield.events', true), true)) {
            $events->dispatch(new SubmissionRescored($saved, $before, $after));
        }
    }

    /**
     * Whether the locked row still holds the verdict this job scored: nobody
     * reviewed it, no newer verdict was noted, and its verdict columns are
     * unchanged (a newer verdict is noted only once it is committed).
     */
    private function stillCurrent(Model $scored, Model $locked, Cache $cache): bool
    {
        if ($locked->getAttribute('reviewed_at') !== null) {
            return false;
        }

        $current = $cache->get(self::currentKey($locked));

        if (is_string($current) && $current !== $this->pendingHash) {
            return false;
        }

        $columns = array_flip(self::VERDICT_COLUMNS);

        return array_intersect_key($scored->getAttributes(), $columns) === array_intersect_key($locked->getAttributes(), $columns);
    }
}
