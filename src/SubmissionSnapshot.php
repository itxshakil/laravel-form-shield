<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Redactor;

/**
 * What events carry of a submission: redacted input (scalars and arrays only,
 * so it serialises into queued listeners), a keyed IP hash and the user agent.
 *
 * It follows the same redaction rules as the stored log. The raw `Submission`
 * never leaves the inspector.
 */
final class SubmissionSnapshot
{
    /**
     * @param  array<array-key, mixed>  $input
     * @param  list<string>  $pending  On the snapshot a verdict leaves for a re-score: what it waits for (deferred signal names, `classifier`), sorted.
     * @param  string|null  $inspectedAt  On that same snapshot: when the submission was inspected, as `U.u`.
     */
    public function __construct(
        public readonly array $input,
        public readonly ?string $ipHash,
        public readonly ?string $userAgent,
        public readonly array $pending = [],
        public readonly ?string $inspectedAt = null,
    ) {}

    public static function fromSubmission(Submission $submission, Policy $policy): self
    {
        return new self(
            Redactor::payload($submission, $policy),
            Hasher::ipOrNull($submission->ip()),
            $submission->userAgent() !== null ? mb_substr($submission->userAgent(), 0, 512) : null,
        );
    }

    /**
     * The snapshot a verdict leaves for its queued re-score, stamped with what
     * the re-score waits for and when the submission was inspected. Together
     * they tell one pending verdict on a record from a later one.
     *
     * @param  list<string>  $pending
     */
    public static function forRescore(Submission $submission, Policy $policy, array $pending, string $inspectedAt): self
    {
        $snapshot = self::fromSubmission($submission, $policy);
        sort($pending);

        return new self($snapshot->input, $snapshot->ipHash, $snapshot->userAgent, array_values(array_unique($pending)), $inspectedAt);
    }

    /** Which pending verdict this is: what it waits for and when it was inspected. */
    public function pendingHash(): string
    {
        return hash('xxh128', implode(',', $this->pending).'|'.($this->inspectedAt ?? ''));
    }
}
