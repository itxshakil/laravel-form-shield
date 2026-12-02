<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Content\InjectionHeuristics;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;

/**
 * The message reads like an attempt to steer a language model: an instruction
 * override, a chat-template role marker, invisible control characters or a
 * large base64 block (see InjectionHeuristics). A label for apps that feed
 * submissions to a model, not a spam signal: its weight is 0, so it never
 * changes the action or the score. `Verdict::injectionLike()` reads it.
 *
 * The evidence lists the names of the patterns found, never the text.
 */
final class InjectionLike implements Evaluates
{
    public function name(): string
    {
        return 'injection_like';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        $patterns = [];

        // Each input on its own: a clean decoy alias must not hide the one the app stores.
        foreach ($profile->messages($submission) as $message) {
            $patterns = [...$patterns, ...InjectionHeuristics::patterns($message)];
        }

        if ($patterns === []) {
            return null;
        }

        return new Finding($this->name(), $profile->weight($this->name()), evidence: [
            'patterns' => array_values(array_unique($patterns)),
        ]);
    }
}
