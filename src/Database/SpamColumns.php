<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Database\Connection;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;

/**
 * Registers `$table->spamColumns()` and `$table->dropSpamColumns()`.
 *
 * Pass `false` to both for a table whose `is_spam` index is built elsewhere,
 * such as concurrently in its own migration. The drop takes the same flag
 * rather than asking the database, so it never guesses.
 *
 * @internal
 */
final class SpamColumns
{
    public const COLUMNS = ['is_spam', 'spam_reason', 'spam_score', 'spam_signals', 'spam_source', 'reviewed_at', 'reviewed_by'];

    /** Added in 2.0. Written only when the table has them. */
    public const V2_COLUMNS = ['spam_action', 'spam_actor', 'spam_profile', 'spam_campaign', 'spam_held'];

    public static function register(): void
    {
        Blueprint::macro('spamColumns', function (bool $index = true): void {
            /** @var Blueprint $this */
            $column = $this->boolean('is_spam')->default(false);

            if ($index) {
                $column->index();
            }

            $this->string('spam_reason', 128)->nullable();
            $this->smallInteger('spam_score')->default(0);
            $this->json('spam_signals')->nullable();
            $this->string('spam_source', 16)->default('detector');
            $this->timestamp('reviewed_at')->nullable();
            $this->string('reviewed_by')->nullable();
            // Null reads as the 1.x outcome, from is_spam (see Verdict::fromRecord()).
            $this->string('spam_action', 16)->nullable();
            $this->string('spam_actor', 128)->nullable();
            $this->string('spam_profile', 64)->default('default')->index();
            $this->string('spam_campaign', 32)->nullable()->index();
            $this->json('spam_held')->nullable();
        });

        // The 2.0 upgrade for a table that already has the 1.x columns. Every
        // step checks first, on the table's own connection, so running it
        // twice (or on a half-upgraded table) is safe.
        Blueprint::macro('upgradeSpamColumns', function (): void {
            /** @var Blueprint $this */
            $name = $this->getTable();
            $schema = SpamColumns::schema($this);
            $has = static fn (string $column): bool => $schema->hasColumn($name, $column);

            // Left null on existing rows: they read as their 1.x outcome, from is_spam.
            if (! $has('spam_action')) {
                $this->string('spam_action', 16)->nullable();
            }

            if (! $has('spam_actor')) {
                $this->string('spam_actor', 128)->nullable();
            }

            if (! $has('spam_profile')) {
                $this->string('spam_profile', 64)->default('default');
            }

            if (! $has('spam_campaign')) {
                $this->string('spam_campaign', 32)->nullable();
            }

            if (! $has('spam_held')) {
                $this->json('spam_held')->nullable();
            }

            foreach (['spam_profile', 'spam_campaign'] as $column) {
                if (! $has($column) || ! $schema->hasIndex($name, [$column])) {
                    $this->index($column);
                }
            }

            $this->smallInteger('spam_score')->default(0)->change();
            $this->string('spam_reason', 128)->nullable()->change();
        });

        // The v2 columns and their indexes are dropped only when the table has
        // them, so the macro also undoes a 1.x migration.
        Blueprint::macro('dropSpamColumns', function (bool $index = true): void {
            /** @var Blueprint $this */
            $name = $this->getTable();
            $schema = SpamColumns::schema($this);

            if ($index) {
                $this->dropIndex(['is_spam']);
            }

            foreach (['spam_profile', 'spam_campaign'] as $column) {
                if ($schema->hasColumn($name, $column) && $schema->hasIndex($name, [$column])) {
                    $this->dropIndex([$column]);
                }
            }

            $v2 = array_values(array_filter(SpamColumns::V2_COLUMNS, static fn (string $column): bool => $schema->hasColumn($name, $column)));

            $this->dropColumn([...SpamColumns::COLUMNS, ...$v2]);
        });
    }

    /** The schema builder of the blueprint's own connection, which may not be the default one. */
    public static function schema(Blueprint $table): Builder
    {
        return (fn (): Connection => $this->connection)->call($table)->getSchemaBuilder();
    }
}
