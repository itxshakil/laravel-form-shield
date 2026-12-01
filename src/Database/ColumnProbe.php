<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;

/**
 * Whether a model's table has a column. A column that exists is remembered for
 * the life of the process, since columns are not dropped under a running app.
 * A missing one is asked again each time, so a worker notices a migration that
 * ran after it booted instead of skipping the column until restart. Apps that haven't run the v2 upgrade
 * migration yet keep saving: the v2 columns are only written when they exist.
 *
 * @internal
 */
final class ColumnProbe
{
    /** @var array<string, true> */
    private static array $known = [];

    public static function has(Model $model, string $column): bool
    {
        $connection = $model->getConnectionName();
        $key = ($connection ?? '').'|'.$model->getTable().'|'.$column;

        if (isset(self::$known[$key])) {
            return true;
        }

        if (! Schema::connection($connection)->hasColumn($model->getTable(), $column)) {
            return false;
        }

        return self::$known[$key] = true;
    }

    public static function flush(): void
    {
        self::$known = [];
    }
}
