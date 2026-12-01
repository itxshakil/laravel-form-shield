<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Content;

/**
 * HTML anchors or forum link markup in the message. People type plain
 * addresses; markup is what a bot pastes. Off unless the signal is enabled.
 */
final class LinkMarkup implements Evaluates
{
    public function name(): string
    {
        return 'link_markup';
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Profile $profile): bool
    {
        return Content::hasMarkup($profile->message($submission));
    }
}
