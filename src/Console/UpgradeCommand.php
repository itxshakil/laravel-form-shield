<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Console\Concerns\InteractsWithSetup;
use Itxshakil\FormShield\Database\MigrationWriter;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Database\SpamColumns;
use Itxshakil\FormShield\Enums\ColumnsOutcome;
use Itxshakil\FormShield\Upgrade\CodeScanner;
use Itxshakil\FormShield\Upgrade\ConfigUpgrader;
use Throwable;
use UnexpectedValueException;

/**
 * php artisan form-shield:upgrade
 *
 * Moves a 1.x app to 2.0: the config, the hash key, the migrations, and a
 * list of the code that still uses 1.x names.
 */
final class UpgradeCommand extends Command
{
    use InteractsWithSetup;

    protected $signature = 'form-shield:upgrade
        {--dry-run : Print everything this would do, and write nothing}
        {--migrate : Run migrations at the end}
        {--force : Overwrite an existing storage/app/form-shield/form-shield.v1.php backup}';

    protected $description = 'Upgrade a Form Shield 1.x app: config, migrations, hash key, and a list of code to change';

    public function handle(MigrationWriter $writer, ConfigUpgrader $config, CodeScanner $scanner): int
    {
        $dry = (bool) $this->option('dry-run');

        if ($dry) {
            $this->components->warn('Dry run: nothing will be written.');
        }

        if (! $this->upgradeConfig($config, $dry)) {
            return self::FAILURE;
        }

        $this->ensureHashKey($dry);
        $wrote = $this->writeMigrations($writer, $scanner, $dry);
        $migrated = false;

        if (! $dry && $wrote && ((bool) $this->option('migrate') || ($this->input->isInteractive() && $this->confirm('Run migrations now?', true)))) {
            if ($this->call('migrate') !== self::SUCCESS) {
                return self::FAILURE;
            }

            $migrated = true;
        }

        $this->reportCode($scanner);

        $this->newLine();

        if ($dry) {
            $this->components->info('Dry run finished.');

            return self::SUCCESS;
        }

        $steps = ['`php artisan config:clear`', ...($wrote && ! $migrated ? ['`php artisan migrate`'] : []), '`php artisan form-shield:doctor`'];
        $this->components->info('Upgrade finished. Run '.implode(', then ', $steps).'.');

        return self::SUCCESS;
    }

    private function upgradeConfig(ConfigUpgrader $upgrader, bool $dry): bool
    {
        $path = config_path('form-shield.php');
        // Outside config/: every file there is loaded as config of its own.
        $backup = storage_path('app/form-shield/form-shield.v1.php');
        $overridesPath = base_path(ConfigUpgrader::OVERRIDES);

        if (! is_file($path)) {
            $this->components->info('No published config/form-shield.php: the package defaults apply, so there is no config to upgrade.');

            return true;
        }

        $source = (string) file_get_contents($path);

        try {
            $v1 = $this->evaluate($path);
        } catch (Throwable $e) {
            $this->components->error('Could not read config/form-shield.php: '.$e->getMessage());

            return false;
        }

        // A folded config no longer names the overrides file, so its shape
        // tells too. Either way the 1.x backup is never touched again.
        if (ConfigUpgrader::isUpgraded($source) || ConfigUpgrader::hasV2Shape($v1)) {
            $this->components->info('config/form-shield.php is already upgraded, skipped.');

            return true;
        }

        if (is_file($backup) && ! $this->option('force')) {
            $this->components->error('storage/app/form-shield/form-shield.v1.php already exists. Use --force to overwrite that backup.');

            return false;
        }

        try {
            $defaults = $this->evaluate(__DIR__.'/../../config/form-shield.php');
            $overrides = $upgrader->overrides($v1, $source, $defaults, time());
            $overridesSource = $upgrader->renderOverrides($overrides, $source);
            $configSource = $upgrader->renderConfig((string) file_get_contents(__DIR__.'/../../config/form-shield.php'));
        } catch (Throwable $e) {
            $this->components->error('Could not read config/form-shield.php: '.$e->getMessage());

            return false;
        }

        foreach ($upgrader->warnings() as $warning) {
            $this->components->warn($warning);
        }

        if ($dry) {
            $this->components->info('Would back up config/form-shield.php to storage/app/form-shield/form-shield.v1.php.');
            $this->components->info('Would write the 2.0 config/form-shield.php and '.ConfigUpgrader::OVERRIDES.':');
            $this->line($overridesSource);

            return true;
        }

        if ((! is_dir(dirname($backup)) && ! mkdir(dirname($backup), 0755, true))
            || file_put_contents($backup, $source) === false
            || file_put_contents($overridesPath, $overridesSource) === false
            || file_put_contents($path, $configSource) === false) {
            $this->components->error('Could not write the config files. Check the permissions on config/, storage/app/ and the project root.');

            return false;
        }

        $this->components->info('Backed up the 1.x config to [storage/app/form-shield/form-shield.v1.php].');
        $this->components->info('Wrote the 2.0 config with your 1.x settings in ['.ConfigUpgrader::OVERRIDES.'], beside composer.json.');
        $this->line('  Profiles keep their 1.x keys, which still work.');
        $this->line(sprintf('  Set %s when you deploy, to the deploy time plus max_age_seconds: forms rendered by 1.x keep submitting until then.', ConfigUpgrader::LEGACY_ENV));

        return true;
    }

    /** Whether the log's upgrade migration in database/migrations has yet to run. */
    private function upgradeMigrationWaiting(): bool
    {
        $repository = $this->laravel->make('migration.repository');
        $ran = $repository->repositoryExists() ? $repository->getRan() : [];

        foreach (glob(database_path('migrations').'/*_upgrade_form_shield_to_v2.php') ?: [] as $path) {
            if (! in_array(basename($path, '.php'), $ran, true)) {
                return true;
            }
        }

        return false;
    }

    /** @return array<array-key, mixed> */
    private function evaluate(string $path): array
    {
        $value = (static fn (): mixed => require $path)();

        if (! is_array($value)) {
            throw new UnexpectedValueException($path.' does not return an array.');
        }

        return $value;
    }

    private function writeMigrations(MigrationWriter $writer, CodeScanner $scanner, bool $dry): bool
    {
        $wrote = false;
        // The log's upgrade migration creates the reputation table too, so
        // the table gets a migration of its own only when no such upgrade is
        // waiting to run.
        $upgradeWaiting = false;

        if (Schema::hasTable(MigrationWriter::SUBMISSIONS_TABLE)) {
            if (($path = $writer->upgradeSubmissionsTable(pretend: $dry)) === null) {
                $upgradeWaiting = $this->upgradeMigrationWaiting();
                $this->components->warn('The form_shield_submissions upgrade migration is already in database/migrations.');
            } elseif ($dry) {
                $upgradeWaiting = true;
                $this->components->info('Would write the upgrade migration for [form_shield_submissions].');
            } else {
                $upgradeWaiting = true;
                $wrote = true;
                $this->components->info(sprintf('Created migration [%s].', $this->relativePath($path)));
            }
        }

        if (! $upgradeWaiting && ($path = $writer->reputationTable(pretend: $dry)) !== null) {
            if ($dry) {
                $this->components->info(sprintf('Would write the migration for [%s].', ReputationTable::NAME));
            } else {
                $wrote = true;
                $this->components->info(sprintf('Created migration [%s].', $this->relativePath($path)));
            }
        }

        $written = [];

        foreach ($scanner->modelTables(app_path()) as $model => $table) {
            if (isset($written[$table])) {
                continue;
            }

            $written[$table] = true;

            if (! Schema::hasTable($table)) {
                $this->components->warn(sprintf('[%s] uses HasSpamVerdict, but table [%s] does not exist, so no migration was written.', $model, $table));

                continue;
            }

            $result = $writer->upgradeSpamColumns($table, pretend: $dry);

            $wrote = $wrote || ($result->outcome === ColumnsOutcome::Written && ! $dry);

            match ($result->outcome) {
                ColumnsOutcome::Written => $dry
                    ? $this->components->info(sprintf('Would write the 2.0 columns migration for [%s] (%s).', $table, $model))
                    : $this->components->info(sprintf('Created migration [%s] (%s).', $this->relativePath((string) $result->path), $model)),
                ColumnsOutcome::AlreadyWritten => $this->components->warn(sprintf('The 2.0 columns migration for [%s] is already in database/migrations.', $table)),
                ColumnsOutcome::AlreadyHasColumns => $this->components->info(sprintf('[%s] already has the %d 2.0 columns.', $table, count(SpamColumns::V2_COLUMNS))),
                ColumnsOutcome::InvalidName => $this->components->error(sprintf('[%s] is not a valid table name.', $table)),
            };
        }

        return $wrote;
    }

    private function reportCode(CodeScanner $scanner): void
    {
        $all = $scanner->scan(base_path().'/', [app_path(), base_path('routes'), resource_path('views')], [resource_path('js')]);
        $found = array_values(array_filter($all, static fn (array $item): bool => ! $item['note']));
        $notes = array_values(array_filter($all, static fn (array $item): bool => $item['note']));

        $this->newLine();

        if ($found === []) {
            $this->components->info('No 1.x code found that needs changing.');
        } else {
            $this->components->warn(sprintf('%d place(s) in your code use 1.x names (or run `vendor/bin/rector` with FormShieldSetList::V2):', count($found)));

            foreach ($found as $item) {
                $this->line(sprintf('  <comment>%s:%d</comment>  %s', $item['file'], $item['line'], $item['hint']));
            }
        }

        if ($notes === []) {
            return;
        }

        $this->newLine();
        $this->components->info(sprintf('%d note(s): forms that do not name their policy. They keep working; naming it binds their tokens to it.', count($notes)));

        foreach ($notes as $item) {
            $this->line(sprintf('  <comment>%s:%d</comment>  %s', $item['file'], $item['line'], $item['hint']));
        }
    }
}
