<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console\Concerns;

use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Storage\SubmissionRecorder;

/**
 * The `{model?}` argument shared by form-shield:report and form-shield:digest:
 * an Eloquent model using HasSpamVerdict, or the built-in log by default.
 *
 * @mixin Command
 */
trait ResolvesVerdictModel
{
    use ChecksVerdictModel;

    /**
     * The model to read, or null after printing why it can't be read.
     *
     * @return class-string<Model>|null
     */
    protected function verdictModel(): ?string
    {
        $argument = $this->argument('model');

        return $this->checkedVerdictModel(is_string($argument) && $argument !== '' ? $argument : app(SubmissionRecorder::class)->modelClass());
    }
}
