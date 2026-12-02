<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use RuntimeException;
use Throwable;

/** A classifier gave no usable answer. `$costMicros` is what the call cost anyway. */
final class ClassifierFailed extends RuntimeException
{
    public function __construct(string $message, public readonly int $costMicros = 0, ?Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }
}
