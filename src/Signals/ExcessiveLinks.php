<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Content;
use Itxshakil\FormShield\Support\Value;

/**
 * More links than the `max_links` option allows. Off unless the signal is
 * enabled: it is for forms that quarantine silently, where the `NoSpamContent`
 * rule's visible error is not an option.
 */
final class ExcessiveLinks implements Evaluates
{
    public function name(): string
    {
        return 'excessive_links';
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Profile $profile): bool
    {
        return Content::links($profile->message($submission)) > Value::int($profile->option('excessive_links', 'max_links'), 2);
    }
}
