<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Storage;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Contracts\Recorder;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\HeldActions;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Redactor;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;

/**
 * Writes inspected submissions to the built-in log.
 *
 * Addresses are stored as keyed hashes (see Hasher). The raw `ip` and `email`
 * are written only when `store.raw_identifiers` is on. Columns the table does
 * not have yet, because the 2.0 upgrade migration hasn't run, are skipped.
 *
 * Use FormShield::record(). Bind your own Recorder to store elsewhere.
 */
class SubmissionRecorder implements Recorder
{
    public function __construct(private readonly Config $config) {}

    public function record(Submission $submission, Verdict $verdict, Policy $policy, ?Model $subject = null): ?Model
    {
        /** @var class-string<ShieldSubmission> $model */
        $model = $this->modelClass();

        $record = new $model;
        $email = $policy->email($submission);
        $ip = $submission->ip();
        $raw = Value::bool($this->config->get('form-shield.store.raw_identifiers'));

        $record->forceFill([
            'profile' => $verdict->profile,
            'email' => $raw && $email !== '' ? $email : null,
            'payload' => Redactor::payload($submission, $policy),
            'ip' => $raw ? $ip : null,
            'user_agent' => mb_substr((string) $submission->userAgent(), 0, 512) ?: null,
        ]);

        // The verdict columns, held actions and any pending re-score, the same
        // way an app model gets them. A subject that keeps the held actions
        // itself (createWithVerdict() put them there) doesn't get them twice.
        $record->applyVerdict($subject !== null && HeldActions::areWith($subject) ? $verdict->withoutHeldActions() : $verdict);

        if (ColumnProbe::has($record, 'ip_hash')) {
            $record->forceFill([
                'ip_hash' => Hasher::ipOrNull($ip),
                'network_hash' => $ip !== null && $ip !== '' ? Hasher::network($ip, $policy) : null,
                'email_hash' => $email !== '' ? Hasher::email($email) : null,
            ]);
        }

        if ($subject !== null) {
            $record->subject()->associate($subject);
        }

        $record->save();

        return $record;
    }

    /** Whether a verdict of this kind belongs in the log at all. */
    public function shouldRecord(Verdict $verdict): bool
    {
        // A flood (rate limited), a stale form (expired) or a banned sender's
        // next attempt isn't a submission anyone needs to review, and logging
        // them would let a bot fill the table.
        return ! in_array($verdict->action, [Action::RateLimited, Action::Expired, Action::Ban], true);
    }

    /** @return class-string<ShieldSubmission> */
    public function modelClass(): string
    {
        $model = Value::string($this->config->get('form-shield.store.model'), ShieldSubmission::class);

        return is_a($model, ShieldSubmission::class, true) ? $model : ShieldSubmission::class;
    }
}
