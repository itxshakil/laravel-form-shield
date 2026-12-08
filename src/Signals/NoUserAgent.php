<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;

final class NoUserAgent implements Evaluates
{
    public function name(): string
    {
        return 'no_user_agent';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Policy $profile): bool
    {
        return trim((string) $submission->userAgent()) === '';
    }
}
