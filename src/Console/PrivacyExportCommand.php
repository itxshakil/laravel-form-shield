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

        $force = (bool) $this->option('force');

        if (! $force && (file_exists($output) || is_link($output))) {
            $this->error(sprintf('[%s] already exists. Pass --force to overwrite it.', $output));

            return self::FAILURE;
        }

        if ($force && (file_exists($output) || is_link($output)) && ! @unlink($output)) {
            $this->error(sprintf('Could not replace [%s].', $output));

            return self::FAILURE;
        }

        $problem = $this->writePrivately($output, $json.PHP_EOL);

        if ($problem !== null) {
            $this->error($problem);

            return self::FAILURE;
        }

        $this->components->info(sprintf('Exported to [%s].', $output));

        return self::SUCCESS;
    }

    /**
     * Write personal data readable by its owner only (0600), into a file
     * this call creates: `x` mode creates it exclusively, so a file or link
     * that appears at the path meanwhile is never written through or over,
     * and the umask makes it 0600 from the start. A partial file is removed.
     *
     * @return string|null Why it could not be written, or null.
     */
    private function writePrivately(string $path, string $contents): ?string
    {
        $umask = umask(0077);

        try {
            $handle = @fopen($path, 'x');
        } finally {
            umask($umask);
        }

        if ($handle === false) {
            return file_exists($path) || is_link($path)
                ? sprintf('[%s] already exists. Pass --force to overwrite it.', $path)
                : sprintf('Could not write [%s].', $path);
        }

        $written = @fwrite($handle, $contents);
        $closed = @fclose($handle);

        if ($written !== strlen($contents) || ! $closed || ! @chmod($path, 0600)) {
            @unlink($path);

            return sprintf('Could not write [%s].', $path);
        }

        return null;
    }
}
