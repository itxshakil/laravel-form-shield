<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console\Concerns;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;
use Itxshakil\FormShield\Storage\SubmissionRecorder;

/**
 * The `{model?}` argument shared by form-shield:report and form-shield:digest:
 * an Eloquent model using HasSpamVerdict, or the built-in log by default.
 *
 * @mixin Command
 */
trait ResolvesVerdictModel
{
    /**
     * The model to read, or null after printing why it can't be read.
     *
     * @return class-string<Model>|null
     */
    protected function verdictModel(): ?string
    {
        $argument = $this->argument('model');
        $model = is_string($argument) && $argument !== '' ? $argument : app(SubmissionRecorder::class)->modelClass();

        if (! class_exists($model) || ! is_subclass_of($model, Model::class)) {
            $this->error(sprintf('[%s] is not an Eloquent model.', $model));

            return null;
        }

        if (! in_array(HasSpamVerdict::class, class_uses_recursive($model), true)) {
            $this->error(sprintf('[%s] does not use %s.', $model, HasSpamVerdict::class));

            return null;
        }

        $instance = new $model;

        if (! Schema::connection($instance->getConnectionName())->hasTable($instance->getTable())) {
            $this->error(sprintf(
                'Table [%s] does not exist. Pass the model that stores your submissions, or run `php artisan form-shield:install` to set up the built-in log.',
                $instance->getTable(),
            ));

            return null;
        }

        return $model;
    }
}
