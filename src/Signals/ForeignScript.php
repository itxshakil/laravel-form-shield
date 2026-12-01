<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;

/**
 * Most of the message's letters are in scripts your visitors don't write in.
 * Only meaningful when your audience writes in a known set of scripts; set
 * the `scripts` option to an empty list, or disable the signal, to turn it off.
 */
final class ForeignScript implements Evaluates
{
    private const MIN_LETTERS = 10;

    private const MIN_ALLOWED_RATIO = 0.5;

    public function name(): string
    {
        return 'foreign_script';
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Profile $profile): bool
    {
        $scripts = Value::strings($profile->option('foreign_script', 'scripts'));

        if ($scripts === []) {
            return false;
        }

        $class = implode('', array_map(
            static fn (string $script): string => '\p{'.preg_replace('/[^A-Za-z_]/', '', $script).'}',
            $scripts,
        ));

        // Each input on its own: a long clean decoy alias mustn't dilute the ratio.
        foreach ($profile->messages($submission) as $message) {
            if ($this->isForeign($message, $class)) {
                return true;
            }
        }

        return false;
    }

    private function isForeign(string $message, string $class): bool
    {
        $letters = preg_replace('/[^\p{L}]/u', '', $message) ?? '';
        $total = mb_strlen($letters);

        if ($total < self::MIN_LETTERS) {
            return false;
        }

        $allowed = preg_replace('/[^'.$class.']/u', '', $letters);

        if ($allowed === null) {
            // An unknown script name makes the pattern invalid. Fail open.
            return false;
        }

        return mb_strlen($allowed) / $total < self::MIN_ALLOWED_RATIO;
    }
}
