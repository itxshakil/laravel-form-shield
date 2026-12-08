<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Schema;

/**
 * Whether a model's table has a column, or a table exists. One that exists is
 * remembered for the life of the process, since neither is dropped under a
 * running app. A missing one is remembered for `MISSING_TTL` seconds, so a
 * request doesn't ask the schema again each time, and a worker still notices
 * a migration that ran after it booted. A migration run in this process
 * forgets every answer (see FormShieldServiceProvider).
 *
 * Apps that haven't run the v2 upgrade migration yet keep saving: the v2
 * columns are only written when they exist, and the `campaign` and
 * `reputation` signals only run once their table does.
 *
 * @internal
 */
final class ColumnProbe
{
    /** Seconds a missing column or table is remembered before it is asked again. */
    public const MISSING_TTL = 60;

    /** @var array<string, true> */
    private static array $known = [];

    /** @var array<string, int> When each missing answer expires, as a Unix timestamp. */
    private static array $missing = [];

    public static function has(Model $model, string $column): bool
    {
        $connection = $model->getConnectionName();

        return self::probe(
            ($connection ?? '').'|'.$model->getTable().'|'.$column,
            static fn (): bool => Schema::connection($connection)->hasColumn($model->getTable(), $column),
        );
    }

    public static function hasTable(?string $connection, string $table): bool
    {
        return self::probe(
            ($connection ?? '').'|'.$table,
            static fn (): bool => Schema::connection($connection)->hasTable($table),
        );
    }

    public static function flush(): void
    {
        self::$known = [];
        self::$missing = [];
    }

    /** @param callable(): bool $ask */
    private static function probe(string $key, callable $ask): bool
    {
        if (isset(self::$known[$key])) {
            return true;
        }

        $now = Carbon::now()->getTimestamp();

        if (isset(self::$missing[$key]) && self::$missing[$key] > $now) {
            return false;
        }

        if (! $ask()) {
            self::$missing[$key] = $now + self::MISSING_TTL;

            return false;
        }

        unset(self::$missing[$key]);

        return self::$known[$key] = true;
    }
}
