<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Throwable;

/**
 * Stands in for a registered signal the container could not build, so the
 * failure surfaces where a failing signal's does: the inspector fails open,
 * records `signal_failed` and reports the error.
 *
 * @internal
 */
final class UnresolvedSignal implements Evaluates
{
    public function __construct(
        private readonly string $name,
        private readonly Throwable $error,
    ) {}

    public function name(): string
    {
        return $this->name;
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        throw $this->error;
    }
}
