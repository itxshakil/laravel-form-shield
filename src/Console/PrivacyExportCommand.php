<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Console\Concerns\ChecksVerdictModel;
use Itxshakil\FormShield\Privacy\PersonalData;
use Itxshakil\FormShield\Support\Value;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Everything Form Shield holds about one email address, as JSON: the built-in
 * log rows (payload decrypted), the spam columns of the app models named with
 * `--model`, and the address's reputation rows. Works when only hashes are
 * stored: the address is hashed with FORM_SHIELD_HASH_KEY to find them.
 */
final class PrivacyExportCommand extends Command
{
    use ChecksVerdictModel;

    protected $signature = 'form-shield:privacy:export
        {email : The email address to export}
        {--model=* : An app model using HasSpamVerdict to search too. Repeatable}
        {--column=* : The column holding the email on those models (default: the inputs.email keys). Repeatable}
        {--output= : Write the JSON to this file instead of printing it, readable by its owner only}
        {--force : Overwrite the --output file when it exists}';

    protected $description = 'Export what Form Shield holds about one email address, as JSON';

    public function handle(): int
    {
        $email = Value::string($this->argument('email'));

        if (trim($email) === '') {
            $this->error('Give the email address to export.');

            return self::FAILURE;
        }

        $data = PersonalData::for($email);
        $columns = Value::strings($this->option('column'));
        $models = [];

        foreach (Value::strings($this->option('model')) as $model) {
            $checked = $this->checkedVerdictModel($model);

            if ($checked === null) {
                return self::FAILURE;
            }

            $models[$checked] = $data->modelRows($checked, $columns);
        }

        $json = json_encode([
            'email_hash' => $data->hash(),
            'exported_at' => Carbon::now()->toIso8601String(),
            'log' => $data->logRows(),
            'models' => $models,
            'reputation' => $data->reputationRows(),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);

        $output = Value::string($this->option('output'));

        if ($output === '') {
            $this->output->writeln($json, OutputInterface::OUTPUT_RAW);

            return self::SUCCESS;
        }

        if (! (bool) $this->option('force') && file_exists($output)) {
            $this->error(sprintf('[%s] already exists. Pass --force to overwrite it.', $output));

            return self::FAILURE;
        }

        if (! $this->writePrivately($output, $json.PHP_EOL)) {
            $this->error(sprintf('Could not write [%s].', $output));

            return self::FAILURE;
        }

        $this->components->info(sprintf('Exported to [%s].', $output));

        return self::SUCCESS;
    }

    /**
     * Write personal data readable by its owner only (0600). The data goes
     * into a fresh file beside the target, which tempnam() creates as 0600,
     * and is then moved into place, so the target is never readable by
     * others, not even for a moment, and an existing file is replaced whole.
     */
    private function writePrivately(string $path, string $contents): bool
    {
        $temporary = @tempnam(dirname($path), '.form-shield-export-');

        if ($temporary === false) {
            return false;
        }

        if (! @chmod($temporary, 0600) || @file_put_contents($temporary, $contents) === false || ! @rename($temporary, $path)) {
            @unlink($temporary);

            return false;
        }

        return true;
    }
}
