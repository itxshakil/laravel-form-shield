<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console\Concerns;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;

/**
 * Checks that a class names a model using HasSpamVerdict whose table exists,
 * for the commands that read verdicts from app models.
 *
 * @mixin Command
 */
trait ChecksVerdictModel
{
    /**
     * The given class when it is a model using HasSpamVerdict with a table,
     * or null after printing why it isn't.
     *
     * @return class-string<Model>|null
     */
    protected function checkedVerdictModel(string $model): ?string
    {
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
