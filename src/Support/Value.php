<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Support;

use Illuminate\Support\Env;

/**
 * Typed reads of loosely typed config values. A value of the wrong type
 * falls back to the default instead of being coerced, so a typo in
 * config/form-shield.php can't turn into a surprising verdict.
 *
 * @internal
 */
final class Value
{
    public static function string(mixed $value, string $default = ''): string
    {
        return is_string($value) ? $value : $default;
    }

    public static function int(mixed $value, int $default = 0): int
    {
        if (is_int($value)) {
            return $value;
        }

        return is_string($value) && is_numeric($value) ? (int) $value : $default;
    }

    public static function float(mixed $value, float $default = 0.0): float
    {
        return is_int($value) || is_float($value) || (is_string($value) && is_numeric($value)) ? (float) $value : $default;
    }

    public static function nullableInt(mixed $value): ?int
    {
        return is_int($value) || (is_string($value) && is_numeric($value)) ? (int) $value : null;
    }

    /**
     * A bool, an int (0 is false), or a string such as `"true"`, `"false"`,
     * `"1"`, `"0"`, `"on"`, `"off"`, `"yes"` or `"no"`, as a config value read
     * from the environment can arrive. Anything else is the default, a blank
     * string included: an env var left empty must not turn a flag off.
     */
    public static function bool(mixed $value, bool $default = false): bool
    {
        return match (true) {
            is_bool($value) => $value,
            is_int($value) => $value !== 0,
            is_string($value) && trim($value) !== '' => filter_var($value, FILTER_VALIDATE_BOOL, FILTER_NULL_ON_FAILURE) ?? $default,
            default => $default,
        };
    }

    /**
     * An on/off switch read from the environment the way 1.x's
     * `(bool) env(...)` read it: unset is the default, and a value left empty
     * is off, as are `off`, `no`, `false` and `0`. For the config file only:
     * the flags 1.x cast. Readers still go through bool().
     */
    public static function envBool(string $name, bool $default): bool
    {
        $value = Env::get($name);

        if ($value === null) {
            return $default;
        }

        return is_string($value) && trim($value) === '' ? false : self::bool($value, $default);
    }

    /** @return list<string> */
    public static function strings(mixed $value): array
    {
        if (! is_array($value)) {
            return [];
        }

        $strings = [];

        foreach ($value as $item) {
            if (is_string($item) || is_int($item)) {
                $strings[] = (string) $item;
            }
        }

        return $strings;
    }

    /** @return array<string, mixed> */
    public static function map(mixed $value): array
    {
        if (! is_array($value)) {
            return [];
        }

        $map = [];

        foreach ($value as $key => $item) {
            $map[(string) $key] = $item;
        }

        return $map;
    }
}
