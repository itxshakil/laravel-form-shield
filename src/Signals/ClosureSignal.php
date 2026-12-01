<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Closure;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

/**
 * @internal Wraps a closure registered through FormShield::extend() or extendHard().
 *
 * The closure returns whether the signal fires, or its own Finding (or null).
 */
final class ClosureSignal implements Evaluates
{
    /** @param Closure(Submission, Profile): (bool|Finding|null) $callback */
    public function __construct(
        private readonly string $name,
        private readonly Closure $callback,
        private readonly ?int $fallbackWeight = null,
    ) {}

    public function name(): string
    {
        return $this->name;
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        $result = ($this->callback)($submission, $profile);

        if ($result instanceof Finding) {
            return $result;
        }

        return $result ? new Finding($this->name, $profile->configuredWeight($this->name) ?? $this->fallbackWeight ?? 0) : null;
    }
}
