<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Closure;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ColumnDefinition;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/**
 * MySQL's TEXT holds 64KB. An encrypted 10,000-character non-ASCII message
 * is larger, so the log's payload column must be LONGTEXT.
 */
final class PayloadMigrationTest extends TestCase
{
    private const STUBS = __DIR__.'/../../database/migrations/';

    private function migration(string $stub): Migration
    {
        return require self::STUBS.$stub;
    }

    /** The payload column a stub's Schema callback defines, as the MySQL grammar would see it. */
    private function payloadColumn(string $stub, string $method): ColumnDefinition
    {
        $blueprint = null;

        Schema::shouldReceive('hasTable')->andReturn(true);
        Schema::shouldReceive($method)->once()->andReturnUsing(
            static function (string $table, Closure $callback) use (&$blueprint): void {
                $blueprint = new Blueprint(DB::connection(), $table);
                $callback($blueprint);
            },
        );

        $this->migration($stub)->up();

        self::assertInstanceOf(Blueprint::class, $blueprint);

        $column = collect($blueprint->getColumns())->firstWhere('name', 'payload');
        self::assertInstanceOf(ColumnDefinition::class, $column);

        return $column;
    }

    #[Test]
    public function new_installs_create_a_long_payload_column(): void
    {
        self::assertSame('longText', $this->payloadColumn('create_form_shield_submissions_table.php.stub', 'create')->get('type'));
    }

    #[Test]
    public function the_upgrade_migration_widens_the_payload_column(): void
    {
        $column = $this->payloadColumn('change_form_shield_submissions_payload_to_long_text.php.stub', 'table');

        self::assertSame('longText', $column->get('type'));
        self::assertTrue($column->get('change'));
        self::assertTrue($column->get('nullable'));
    }

    #[Test]
    public function the_upgrade_migration_keeps_rows_and_can_run_twice(): void
    {
        $this->migration('create_form_shield_submissions_table.php.stub')->up();
        DB::table('form_shield_submissions')->insert(['profile' => 'default', 'payload' => '{"a":1}', 'is_spam' => false]);

        $this->migration('change_form_shield_submissions_payload_to_long_text.php.stub')->up();
        $this->migration('change_form_shield_submissions_payload_to_long_text.php.stub')->up();

        self::assertSame('{"a":1}', DB::table('form_shield_submissions')->value('payload'));
    }

    #[Test]
    public function the_upgrade_migration_skips_a_missing_table(): void
    {
        $this->migration('change_form_shield_submissions_payload_to_long_text.php.stub')->up();

        self::assertFalse(Schema::hasTable('form_shield_submissions'));
    }
}
