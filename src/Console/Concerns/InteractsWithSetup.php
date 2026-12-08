<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console\Concerns;

use Illuminate\Console\Command;
use Illuminate\Support\Str;
use Itxshakil\FormShield\Database\ColumnsResult;
use Itxshakil\FormShield\Enums\ColumnsOutcome;

/**
 * Output shared by form-shield:install and form-shield:columns.
 *
 * Messages that end in a path or a code sample end in their own punctuation
 * on purpose: Laravel's components->info() appends a period otherwise.
 *
 * @mixin Command
 */
trait InteractsWithSetup
{
    /** Print the outcome of writing the columns migration. Returns false when it failed. */
    protected function reportColumnsResult(ColumnsResult $result): bool
    {
        switch ($result->outcome) {
            case ColumnsOutcome::InvalidName:
                $this->components->error(sprintf('[%s] is not a valid table name. Use letters, numbers and underscores.', $result->table));

                return false;

            case ColumnsOutcome::AlreadyHasColumns:
                $this->components->error(sprintf(
                    'Table [%s] already has spam columns (%s). Nothing to do.',
                    $result->table,
                    implode(', ', $result->existingColumns),
                ));

                return false;

            case ColumnsOutcome::AlreadyWritten:
                $this->components->warn(sprintf('A migration adding spam columns to [%s] already exists in database/migrations.', $result->table));
                break;

            case ColumnsOutcome::Written:
                $this->components->info(sprintf('Created migration [%s].', $this->relativePath((string) $result->path)));
                break;
        }

        if (! $result->tableExists) {
            $this->components->warn(sprintf(
                'Table [%s] does not exist yet, so the migration was not run. Run `php artisan migrate` once the migration that creates [%s] is in place.',
                $result->table,
                $result->table,
            ));
        }

        return true;
    }

    /** Ask (or obey --migrate) and run migrations. Returns the migrate exit code, or SUCCESS when skipped. */
    protected function maybeMigrate(bool $canMigrate): int
    {
        if (! $canMigrate) {
            return self::SUCCESS;
        }

        $migrate = (bool) $this->option('migrate')
            || ($this->input->isInteractive() && $this->confirm('Run migrations now?', true));

        return $migrate ? $this->call('migrate') : self::SUCCESS;
    }

    protected function printColumnsNextSteps(string $table): void
    {
        $model = Str::studly(Str::singular($table));

        $this->newLine();
        $this->line(sprintf('  <options=bold>Next:</> add the trait to <comment>App\Models\%s</comment> (or whichever model uses the [%s] table):', $model, $table));
        $this->newLine();
        $this->line('      use Itxshakil\FormShield\Concerns\HasSpamVerdict;');
        $this->newLine();
        $this->line('  Then save each submission with its verdict:');
        $this->newLine();
        $this->line(sprintf('      %s::createWithVerdict($data, $verdict);', $model));
    }

    protected function printLogNextSteps(): void
    {
        $this->newLine();
        $this->line('  <options=bold>Next:</> record each submission after inspecting it:');
        $this->newLine();
        $this->line('      FormShield::record($request, $verdict);');
        $this->newLine();
        $this->line('  or set <comment>FORM_SHIELD_STORE=true</comment> to log every inspection automatically.');
        $this->newLine();
        $this->line('  Prune old unreviewed rows, in routes/console.php:');
        $this->newLine();
        $this->line('      Schedule::command(\'model:prune\', [');
        $this->line('          \'--model\' => [\Itxshakil\FormShield\Models\ShieldSubmission::class],');
        $this->line('      ])->daily();');
    }

    protected function relativePath(string $path): string
    {
        $base = rtrim(base_path(), '/').'/';

        return str_starts_with($path, $base) ? substr($path, strlen($base)) : $path;
    }

    /**
     * Write FORM_SHIELD_HASH_KEY into .env the way `key:generate` writes
     * APP_KEY, and only when it is missing or empty: replacing a key would
     * orphan every stored hash.
     */
    protected function ensureHashKey(bool $dryRun = false): void
    {
        $path = $this->laravel->environmentFilePath();
        $env = is_file($path) ? (string) file_get_contents($path) : '';

        if (preg_match('/^FORM_SHIELD_HASH_KEY=\s*\S/m', $env) === 1) {
            return;
        }

        if ($dryRun) {
            $this->components->info('Would generate FORM_SHIELD_HASH_KEY in .env.');

            return;
        }

        $line = 'FORM_SHIELD_HASH_KEY=base64:'.base64_encode(random_bytes(32));

        $env = preg_match('/^FORM_SHIELD_HASH_KEY=\s*$/m', $env) === 1
            ? (string) preg_replace('/^FORM_SHIELD_HASH_KEY=\s*$/m', $line, $env, 1)
            : $env.($env === '' || str_ends_with($env, "\n") ? '' : "\n").$line."\n";

        if (file_put_contents($path, $env) === false) {
            $this->components->warn('Could not write FORM_SHIELD_HASH_KEY to .env. Add it yourself: '.$line);

            return;
        }

        $this->components->info('Generated FORM_SHIELD_HASH_KEY in .env.');
    }
}
