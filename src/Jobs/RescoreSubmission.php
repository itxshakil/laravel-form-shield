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
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Inspector;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;
use LogicException;

/**
 * Runs the deferred (networked) signals after the response, on a stored record,
 * and saves the result onto it. The record may move into or out of quarantine.
 *
 * The job holds the record, the policy name and the email domains the deferred
 * signals check. It never keeps the raw input. Without a stored record the
 * deferred signals run inline during inspection, as in 1.x.
 */
final class RescoreSubmission implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public bool $deleteWhenMissingModels = true;

    /**
     * @param  Model  $record  A model using HasSpamVerdict.
     * @param  list<string>  $domains
     */
    public function __construct(
        public readonly Model $record,
        public readonly string $policy = 'default',
        public readonly array $domains = [],
    ) {}

    public function handle(Inspector $inspector, Config $config, Dispatcher $events, FormShield $shield): void
    {
        $record = $this->record;

        if (! method_exists($record, 'applyVerdict')) {
            throw new LogicException(sprintf('%s must use the HasSpamVerdict trait to be re-scored.', $record::class));
        }

        $before = Verdict::fromRecord($record);
        $policy = $shield->profile($this->policy);

        $keys = $policy->inputKeys('email');
        $data = [];

        foreach ($this->domains as $i => $domain) {
            if (isset($keys[$i])) {
                $data[$keys[$i]] = 'rescore@'.$domain;
            }
        }

        $after = $inspector->rescore(Submission::fromArray($data), $before);

        $record->applyVerdict($after);
        $record->save();

        if (Value::bool($config->get('form-shield.events', true))) {
            $events->dispatch(new SubmissionRescored($record, $before, $after));
        }
    }
}
