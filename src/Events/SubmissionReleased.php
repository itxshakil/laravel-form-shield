<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Events;

use Illuminate\Database\Eloquent\Model;

/**
 * Dispatched when a reviewer marks a quarantined submission as ham and its
 * held actions (see Verdict::unlessSpam()) have been run.
 */
final class SubmissionReleased
{
    public function __construct(
        public readonly Model $record,
        public readonly int $actions,
    ) {}
}
