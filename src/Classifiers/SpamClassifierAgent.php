<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\JsonSchema\JsonSchema;
use Laravel\Ai\Contracts\Agent;
use Laravel\Ai\Contracts\HasStructuredOutput;
use Laravel\Ai\Promptable;

/**
 * The Laravel AI SDK agent behind the `laravel_ai` driver. Load it only
 * when `laravel/ai` is installed (see LaravelAiClassifier::available()).
 *
 * Fake it in tests like any agent:
 *
 *     SpamClassifierAgent::fake([['spam_probability' => 0.9, 'injection' => false]]);
 */
final class SpamClassifierAgent implements Agent, HasStructuredOutput
{
    use Promptable;

    public function instructions(): string
    {
        return Prompt::INSTRUCTIONS;
    }

    public function schema(JsonSchema $schema): array
    {
        return [
            'spam_probability' => $schema->number()->min(0)->max(1)->required(),
            'injection' => $schema->boolean()->required(),
        ];
    }
}
