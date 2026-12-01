<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Rector;

/**
 * Rector sets for upgrading an app that used Form Shield 1.x.
 *
 *     return RectorConfig::configure()->withSets([FormShieldSetList::V2]);
 */
final class FormShieldSetList
{
    public const V2 = __DIR__.'/config/v2.php';
}
