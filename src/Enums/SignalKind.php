<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Enums;

/**
 * When a registered signal runs. Hard signals decide on their own, soft ones
 * add weight, and deferred ones run last and only while the score is under the
 * threshold.
 */
enum SignalKind: string
{
    case Hard = 'hard';
    case Soft = 'soft';
    case Deferred = 'deferred';
}
