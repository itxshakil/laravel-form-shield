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
 * Any phrase from the `phrases` option in the message. Off unless the signal
 * is enabled. Keep the list to multi-word phrases.
 */
final class BlockedPhrase implements Evaluates
{
    public function name(): string
    {
        return 'blocked_phrase';
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Profile $profile): bool
    {
        return Content::blockedPhrase($profile->message($submission), Value::strings($profile->option('blocked_phrase', 'phrases'))) !== null;
    }
}
