<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Enums\ColumnsOutcome;

/**
 * Writes the package's migrations into the app's database/migrations folder.
 *
 * @internal
 */
final class MigrationWriter
{
    public const SUBMISSIONS_TABLE = 'form_shield_submissions';

    private const REPUTATION_STUB = __DIR__.'/../../database/migrations/create_form_shield_reputation_table.php.stub';

    public function __construct(private readonly Filesystem $files) {}

    /**
     * Validate the table, then write the migration adding the spam columns.
     * The name is checked before anything touches the database or disk.
     */
    public function spamColumns(string $table, ?string $directory = null, bool $index = true): ColumnsResult
    {
        if (! self::isValidTableName($table)) {
            return new ColumnsResult(ColumnsOutcome::InvalidName, $table);
        }

        $exists = Schema::hasTable($table);

        if ($exists) {
            $existing = array_values(array_filter(
                SpamColumns::COLUMNS,
                static fn (string $column): bool => Schema::hasColumn($table, $column),
            ));

            if ($existing !== []) {
                return new ColumnsResult(ColumnsOutcome::AlreadyHasColumns, $table, true, existingColumns: $existing);
            }
        }

        $path = $this->write(
            'add_spam_columns_to_'.$table.'_table',
            __DIR__.'/../../stubs/add_spam_columns.php.stub',
            ['{{ table }}' => $table, '{{ index }}' => $index ? '' : 'false'],
            $directory,
        );

        return $path === null
            ? new ColumnsResult(ColumnsOutcome::AlreadyWritten, $table, $exists)
            : new ColumnsResult(ColumnsOutcome::Written, $table, $exists, $path);
    }

    /**
     * Write the migration that upgrades an existing table's 1.x spam columns
     * to 2.0. Refuses a table that already has every 2.0 column.
     */
    public function upgradeSpamColumns(string $table, ?string $directory = null, bool $pretend = false): ColumnsResult
    {
        if (! self::isValidTableName($table)) {
            return new ColumnsResult(ColumnsOutcome::InvalidName, $table);
        }

        $exists = Schema::hasTable($table);

        if ($exists) {
            $existing = array_values(array_filter(
                SpamColumns::V2_COLUMNS,
                static fn (string $column): bool => Schema::hasColumn($table, $column),
            ));

            if (count($existing) === count(SpamColumns::V2_COLUMNS)) {
                return new ColumnsResult(ColumnsOutcome::AlreadyHasColumns, $table, true, existingColumns: $existing);
            }
        }

        $path = $this->write(
            'add_spam_v2_columns_to_'.$table.'_table',
            __DIR__.'/../../stubs/upgrade_spam_columns.php.stub',
            ['{{ table }}' => $table],
            $directory,
            $pretend,
        );

        return $path === null
            ? new ColumnsResult(ColumnsOutcome::AlreadyWritten, $table, $exists)
            : new ColumnsResult(ColumnsOutcome::Written, $table, $exists, $path);
    }

    public static function isValidTableName(string $table): bool
    {
        return preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $table) === 1;
    }

    /** The built-in submissions table. Returns null when it's already been published. */
    public function submissionsTable(?string $directory = null): ?string
    {
        return $this->write(
            'create_'.self::SUBMISSIONS_TABLE.'_table',
            __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub',
            [],
            $directory,
        );
    }

    /**
     * The local reputation table, which the `campaign` signal needs whatever
     * storage the app picked. Returns null when the table already exists or
     * its migration has already been written.
     */
    public function reputationTable(?string $directory = null, bool $pretend = false): ?string
    {
        if (Schema::hasTable(ReputationTable::NAME)) {
            return null;
        }

        return $this->write('create_'.ReputationTable::NAME.'_table', self::REPUTATION_STUB, [], $directory, $pretend);
    }

    /**
     * The migration that upgrades the 1.x built-in log to 2.0. Returns null
     * when it's already been written. Every step in it checks first, so it is
     * safe on a table that is partly upgraded. It creates the reputation
     * table too.
     */
    public function upgradeSubmissionsTable(?string $directory = null, bool $pretend = false): ?string
    {
        return $this->write(
            'upgrade_form_shield_to_v2',
            __DIR__.'/../../database/migrations/upgrade_form_shield_to_v2.php.stub',
            [],
            $directory,
            $pretend,
        );
    }

    /**
     * Write the migration, or with `$pretend` only say where it would go.
     * Null when one of that name is already in the directory.
     *
     * @param  array<string, string>  $replacements
     */
    private function write(string $name, string $stub, array $replacements, ?string $directory, bool $pretend = false): ?string
    {
        $directory ??= database_path('migrations');

        if ($this->files->glob($directory.'/*_'.$name.'.php') !== []) {
            return null;
        }

        $path = $directory.'/'.Carbon::now()->format('Y_m_d_His').'_'.$name.'.php';

        if ($pretend) {
            return $path;
        }

        $this->files->ensureDirectoryExists($directory);
        $this->files->put($path, strtr($this->files->get($stub), $replacements));

        return $path;
    }
}
