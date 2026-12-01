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
    /** @param array<array-key, mixed> $input */
    public function __construct(
        public readonly array $input,
        public readonly ?string $ipHash,
        public readonly ?string $userAgent,
    ) {}

    public static function fromSubmission(Submission $submission, Policy $policy): self
    {
        return new self(
            Redactor::payload($submission, $policy),
            Hasher::ipOrNull($submission->ip()),
            $submission->userAgent() !== null ? mb_substr($submission->userAgent(), 0, 512) : null,
        );
    }
}
