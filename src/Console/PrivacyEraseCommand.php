<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Itxshakil\FormShield\Console\Concerns\ChecksVerdictModel;
use Itxshakil\FormShield\Privacy\PersonalData;
use Itxshakil\FormShield\Support\Value;

/**
 * Erase what Form Shield holds about one email address: its built-in log rows
 * and its `email` reputation rows are deleted. On the app models named with
 * `--model`, only the spam columns are reset; the app's own records stay, and
 * erasing them is the app's call. Works when only hashes are stored.
 */
final class PrivacyEraseCommand extends Command
{
    use ChecksVerdictModel;

    protected $signature = 'form-shield:privacy:erase
        {email : The email address to erase}
        {--model=* : An app model using HasSpamVerdict whose spam columns to clear too. Repeatable}
        {--column=* : The column holding the email on those models (default: the inputs.email keys). Repeatable}
        {--force : Erase without asking}';

    protected $description = 'Erase what Form Shield holds about one email address';

    public function handle(): int
    {
        $email = Value::string($this->argument('email'));

        if (trim($email) === '') {
            $this->error('Give the email address to erase.');

            return self::FAILURE;
        }

        $models = [];

        foreach (Value::strings($this->option('model')) as $model) {
            $checked = $this->checkedVerdictModel($model);

            if ($checked === null) {
                return self::FAILURE;
            }

            $models[] = $checked;
        }

        if (! $this->option('force') && ! $this->confirm('Erase what Form Shield holds about this email?')) {
            $this->components->warn('Nothing erased.');

            return self::FAILURE;
        }

        $data = PersonalData::for($email);
        $columns = Value::strings($this->option('column'));

        $this->components->twoColumnDetail('Log rows deleted', (string) $data->eraseLog());

        foreach ($models as $model) {
            $this->components->twoColumnDetail(sprintf('[%s] rows cleared', $model), (string) $data->eraseModel($model, $columns));
        }

        $this->components->twoColumnDetail('Reputation rows deleted', (string) $data->eraseReputation());

        return self::SUCCESS;
    }
}
