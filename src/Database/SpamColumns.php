<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Database;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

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
            $this->string('spam_action', 16)->default('allow');
            $this->string('spam_actor', 128)->nullable();
            $this->string('spam_profile', 64)->default('default')->index();
            $this->string('spam_campaign', 32)->nullable()->index();
            $this->json('spam_held')->nullable();
        });

        // The 2.0 upgrade for a table that already has the 1.x columns. Every
        // step checks first, so running it twice (or on a half-upgraded table)
        // is safe.
        Blueprint::macro('upgradeSpamColumns', function (): void {
            /** @var Blueprint $this */
            $name = $this->getTable();
            $has = static fn (string $column): bool => Schema::hasColumn($name, $column);

            if (! $has('spam_action')) {
                $this->string('spam_action', 16)->default('allow');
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
                if (! $has($column) || ! Schema::hasIndex($name, [$column])) {
                    $this->index($column);
                }
            }

            $this->smallInteger('spam_score')->default(0)->change();
            $this->string('spam_reason', 128)->nullable()->change();
        });

        Blueprint::macro('dropSpamColumns', function (bool $index = true): void {
            /** @var Blueprint $this */
            if ($index) {
                $this->dropIndex(['is_spam']);
            }

            $this->dropIndex(['spam_profile']);
            $this->dropIndex(['spam_campaign']);
            $this->dropColumn([...SpamColumns::COLUMNS, ...SpamColumns::V2_COLUMNS]);
        });
    }
}
