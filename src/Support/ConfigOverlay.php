<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

/**
 * Lays config overrides over a config array, the way a person reads them: a
 * map merges key by key, at any depth, and a list replaces the list below it
 * whole, so a shorter list or an empty one means exactly that.
 *
 * `array_replace_recursive()` would merge two lists index by index, leaving
 * the default's extra entries behind.
 *
 * Used by the config file `php artisan form-shield:upgrade` writes.
 */
final class ConfigOverlay
{
    /**
     * @param  array<array-key, mixed>  $base
     * @param  array<array-key, mixed>  $overrides
     * @return array<array-key, mixed>
     */
    public static function apply(array $base, array $overrides): array
    {
        foreach ($overrides as $key => $value) {
            $below = $base[$key] ?? null;

            $base[$key] = is_array($value) && is_array($below) && ! array_is_list($value) && ! array_is_list($below)
                ? self::apply($below, $value)
                : $value;
        }

        return $base;
    }
}
