<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Events\Dispatcher;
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
 * DeferredSignal gets the snapshot's fields only.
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
 */
final class RescoreSubmission implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public bool $deleteWhenMissingModels = true;

    /** How long a record's claim is kept: past any queue's retry window. */
    private const CLAIM_SECONDS = 7 * 86400;

    /** @param  Model  $record  A model using HasSpamVerdict. */
    public function __construct(
        public readonly Model $record,
        public readonly string $policy,
        public readonly SubmissionSnapshot $snapshot,
    ) {}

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

        try {
            $before = Verdict::fromRecord($record);
            $submission = Submission::fromArray($this->snapshot->input, null, $this->snapshot->userAgent);
            $after = $inspector->rescore($submission, $before, $this->policy);

            $record->applyVerdict($after);
            $record->save();
        } catch (Throwable $e) {
            $cache->forget($claim);

            throw $e;
        }

        if (Value::bool($config->get('form-shield.events', true), true)) {
            $events->dispatch(new SubmissionRescored($record, $before, $after));
        }
    }
}
