<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;

/**
 * The form was filled by pasting alone, with no keystroke, and submitted
 * under `options.min_ms` (1500 by default) after the first input.
 *
 * The shield script writes the summary into the behaviour field on submit:
 * `v1.<first input to submit, ms>.<keystrokes>.<paste only, 0 or 1>`. A
 * missing or malformed summary (no JavaScript, a page cached before the field
 * existed, a client that never posts it) says nothing, so the signal stays
 * silent. The field is never stored, and the evidence carries only the two
 * flags, never the numbers.
 */
final class Behaviour implements Evaluates
{
    private const MIN_MS = 1500;

    private const SUMMARY = '/^v1\.(\d{1,7})\.(\d{1,5})\.([01])$/D';

    public function name(): string
    {
        return 'behaviour';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        if (preg_match(self::SUMMARY, $submission->string($profile->field('behaviour')), $summary) !== 1) {
            return null;
        }

        $pasteOnly = $summary[3] === '1' && (int) $summary[2] === 0;
        $fast = (int) $summary[1] < Value::int($profile->option($this->name(), 'min_ms'), self::MIN_MS);

        if (! $pasteOnly || ! $fast) {
            return null;
        }

        return new Finding($this->name(), $profile->weight($this->name()), evidence: ['paste_only' => true, 'fast' => true]);
    }
}
