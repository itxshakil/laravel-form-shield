<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;

/**
 * Whether a model's table has a column, asked once per connection, table and
 * column for the life of the process. Apps that haven't run the v2 upgrade
 * migration yet keep saving: the v2 columns are only written when they exist.
 *
 * @internal
 */
final class ColumnProbe
{
    /** @var array<string, bool> */
    private static array $known = [];

    public static function has(Model $model, string $column): bool
    {
        $connection = $model->getConnectionName();
        $key = ($connection ?? '').'|'.$model->getTable().'|'.$column;

        return self::$known[$key] ??= Schema::connection($connection)->hasColumn($model->getTable(), $column);
    }

    public static function flush(): void
    {
        self::$known = [];
    }
}
