<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\EventSubmission;

use Itxshakil\FormShield\Events\SubmissionInspected;

final class SkipAlreadyMarked
{
    public function handle(SubmissionInspected $event): void
    {
        // TODO(form-shield 2.0): $event->submission is a SubmissionSnapshot
        logger($event->submission);
    }
}
