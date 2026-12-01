<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

/**
 * The shield script copies the token into the JS field on the visitor's first
 * interaction with the form. A client that posts without running scripts, or
 * without focusing or typing, leaves the field empty.
 *
 * It's soft on purpose. Real people browse with scripts blocked.
 *
 * A profile with `requires_token` off has no script to run, so it never fires.
 */
final class NoJavaScript implements Evaluates
{
    public function name(): string
    {
        return 'no_js';
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Profile $profile): bool
    {
        return $profile->bool('requires_token', true) && ! $profile->scriptRan($submission);
    }
}
