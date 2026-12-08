<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Events;

use Throwable;

/**
 * Dispatched when a signal throws. The submission is judged without it, so a
 * broken cache or resolver never blocks a form; this event is how you find out.
 */
final class SignalFailed
{
    public function __construct(
        public readonly string $signal,
        public readonly Throwable $error,
        public readonly string $profile,
    ) {}
}
