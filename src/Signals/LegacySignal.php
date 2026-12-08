<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\Signal;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;

/**
 * Runs a 1.x `Signal` (`fires()`) as an `Evaluates`, weighted from the config,
 * or from the weight given to `FormShield::extend()` when the config has none.
 *
 * @internal
 */
final class LegacySignal implements Evaluates
{
    public function __construct(
        private readonly string $name,
        private readonly Signal $signal,
        private readonly ?int $fallbackWeight = null,
    ) {}

    public function name(): string
    {
        return $this->name;
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        if (! $this->signal->fires($submission, $profile->toProfile())) {
            return null;
        }

        return new Finding($this->name, $profile->configuredWeight($this->name) ?? $this->fallbackWeight ?? 0);
    }
}
