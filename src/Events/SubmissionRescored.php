<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Events;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Verdict;

/**
 * Dispatched after a queued re-score has run the deferred signals on a stored
 * record and saved the result. `before` is the verdict the record held,
 * `after` the one it holds now; compare their actions to see whether the
 * re-score moved it into or out of quarantine.
 */
final class SubmissionRescored
{
    public function __construct(
        public readonly Model $record,
        public readonly Verdict $before,
        public readonly Verdict $after,
    ) {}
}
