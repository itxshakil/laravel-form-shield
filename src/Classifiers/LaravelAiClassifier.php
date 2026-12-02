<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Contracts\Classifier;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Support\Value;
use Laravel\Ai\Ai;
use Laravel\Ai\Responses\AgentResponse;
use Laravel\Ai\Responses\StructuredAgentResponse;

/**
 * Classifies through the Laravel AI SDK (`laravel/ai`), with any provider
 * it supports, using structured output (see SpamClassifierAgent). The
 * package does not require the SDK: without it, every call fails with a
 * message saying to install it, and the verdict stays as it was.
 */
final class LaravelAiClassifier implements Classifier
{
    public function __construct(
        private readonly Config $config,
        private readonly Pricing $pricing,
    ) {}

    public static function available(): bool
    {
        return class_exists(Ai::class);
    }

    public function classify(string $redactedText, Policy $p): ClassifierResult
    {
        if (! self::available()) {
            throw new ClassifierFailed('The laravel_ai classifier driver needs the Laravel AI SDK: run `composer require laravel/ai`, or set form-shield.classifier.driver to openai_compatible.');
        }

        $response = $this->prompt($redactedText);
        $cost = $this->pricing->cost($response->usage->inputTokens, $response->usage->outputTokens);

        // The agent asks for structured output, so the SDK answers with a
        // StructuredAgentResponse; anything else, such as a hand-built fake,
        // is an unusable answer.
        if (! $response instanceof StructuredAgentResponse) {
            throw new ClassifierFailed('The Laravel AI SDK answered without structured output.', $cost);
        }

        return ClassifierResult::fromAnswer($response->structured, $response->meta->model ?? Value::string($this->config->get('form-shield.classifier.laravel_ai.model')), $cost);
    }

    private function prompt(string $text): AgentResponse
    {
        $provider = Value::string($this->config->get('form-shield.classifier.laravel_ai.provider'));
        $model = Value::string($this->config->get('form-shield.classifier.laravel_ai.model'));

        return (new SpamClassifierAgent)->prompt(
            $text,
            provider: $provider === '' ? null : $provider,
            model: $model === '' ? null : $model,
            timeout: max(1, Value::int($this->config->get('form-shield.classifier.timeout'), 15)),
        );
    }
}
