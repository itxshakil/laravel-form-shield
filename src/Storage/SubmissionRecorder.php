<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Storage;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Contracts\Recorder;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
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
    private const ALWAYS_REDACTED = ['_token', '_method'];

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
            'payload' => $this->payload($submission, $policy),
            'ip' => $raw ? $ip : null,
            'user_agent' => mb_substr((string) $submission->userAgent(), 0, 512) ?: null,
            ...$verdict->toAttributes(),
        ]);

        if (ColumnProbe::has($record, 'spam_action')) {
            $record->forceFill($verdict->toV2Attributes());
        }

        if (ColumnProbe::has($record, 'ip_hash')) {
            $record->forceFill([
                'ip_hash' => $ip !== null && $ip !== '' ? Hasher::ip($ip) : null,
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
        // A flood (rate limited) or a stale form (expired) isn't a submission
        // anyone needs to review, and logging floods would let a bot fill the table.
        return ! $verdict->isRateLimited && ! $verdict->isExpired;
    }

    /** @return class-string<ShieldSubmission> */
    public function modelClass(): string
    {
        $model = Value::string($this->config->get('form-shield.store.model'), ShieldSubmission::class);

        return is_a($model, ShieldSubmission::class, true) ? $model : ShieldSubmission::class;
    }

    /** @return array<string, mixed> */
    private function payload(Submission $submission, Policy $policy): array
    {
        $redact = array_map('mb_strtolower', [
            ...self::ALWAYS_REDACTED,
            ...Value::strings($this->config->get('form-shield.store.redact')),
            $policy->field('honeypot'),
            $policy->field('timestamp'),
            $policy->field('js'),
        ]);

        /** @var array<string, mixed> */
        return $this->clean($submission->all(), $redact);
    }

    /**
     * Scalars and nested arrays only, so uploaded files and objects never
     * reach the log. Redacted keys are dropped at any depth, so
     * `user[password]` is dropped like `password`.
     *
     * @param  list<string>  $redact
     */
    private function clean(mixed $value, array $redact): mixed
    {
        if (is_array($value)) {
            $cleaned = [];

            foreach ($value as $key => $item) {
                if (! in_array(mb_strtolower((string) $key), $redact, true)) {
                    $cleaned[$key] = $this->clean($item, $redact);
                }
            }

            return $cleaned;
        }

        if (is_string($value)) {
            return mb_substr($value, 0, 10000);
        }

        return is_scalar($value) || $value === null ? $value : '['.get_debug_type($value).']';
    }
}
