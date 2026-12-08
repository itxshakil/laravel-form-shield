<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Verdict;

/**
 * Where inspected submissions are written. The built-in implementation is
 * the `form_shield_submissions` log. Bind your own to send them elsewhere.
 */
interface Recorder
{
    /** Persist the submission and its verdict, optionally linked to the record your app created. */
    public function record(Submission $submission, Verdict $verdict, Policy $policy, ?Model $subject = null): ?Model;

    /** Whether a verdict of this kind belongs in the log at all. */
    public function shouldRecord(Verdict $verdict): bool;
}
