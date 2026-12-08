<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Events;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\SubmissionSnapshot;
use Itxshakil\FormShield\Verdict;

/**
 * Dispatched when a submission is judged spam.
 *
 * It fires after storage. `record` is the log row written for this
 * inspection, or null when nothing was stored (`store.auto` is off, or the
 * verdict is a flood or an expired form). An app that calls inspect() and
 * later record() itself sees `record = null` here: the event has already fired.
 *
 * `submission` is a redacted snapshot, never the raw input.
 */
final class SubmissionQuarantined
{
    public function __construct(
        public readonly Verdict $verdict,
        public readonly SubmissionSnapshot $submission,
        public readonly ?Model $record = null,
    ) {}
}
