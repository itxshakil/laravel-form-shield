<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Enums;

/**
 * What a signal's finding does. `Enforce` counts toward the score (or decides,
 * for a hard signal). `Report` only records it, so a new signal can be
 * measured against real traffic before it is allowed to quarantine anyone.
 */
enum SignalMode: string
{
    case Enforce = 'enforce';
    case Report = 'report';
}
