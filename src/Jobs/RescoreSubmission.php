<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Jobs;

use Illuminate\Bus\Queueable;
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
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;
use LogicException;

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
 */
final class RescoreSubmission implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public bool $deleteWhenMissingModels = true;

    /** @param  Model  $record  A model using HasSpamVerdict. */
    public function __construct(
        public readonly Model $record,
        public readonly string $policy,
        public readonly SubmissionSnapshot $snapshot,
    ) {}

    public function handle(Inspector $inspector, Config $config, Dispatcher $events): void
    {
        if (! method_exists($this->record, 'applyVerdict')) {
            throw new LogicException(sprintf('%s must use the HasSpamVerdict trait to be re-scored.', $this->record::class));
        }

        // Read the row as it is now: a reviewer may have decided it since.
        $record = $this->record->fresh();

        if ($record === null || $record->getAttribute('reviewed_at') !== null || ! method_exists($record, 'applyVerdict')) {
            return;
        }

        $before = Verdict::fromRecord($record);
        $submission = Submission::fromArray($this->snapshot->input, null, $this->snapshot->userAgent);
        $after = $inspector->rescore($submission, $before, $this->policy);

        $record->applyVerdict($after);
        $record->save();

        if (Value::bool($config->get('form-shield.events', true), true)) {
            $events->dispatch(new SubmissionRescored($record, $before, $after));
        }
    }
}
