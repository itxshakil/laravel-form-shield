<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

/**
 * One piece of evidence about a submission.
 *
 * `evaluate()` returns a Finding when the signal fires and null when it
 * doesn't. Take the weight from `$profile->weight($this->name())`, so the
 * config (per form, if need be) stays in charge of it. The inspector applies
 * the signal's `enabled` and `mode` settings, forces a hard signal's weight to
 * zero, and treats an exception as a failed signal that contributes nothing.
 */
interface Evaluates
{
    /** The key used in the `signals` config block, stored findings and the report. */
    public function name(): string;

    public function evaluate(Submission $submission, Profile $profile): ?Finding;
}
