<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Facades\Http;
use Itxshakil\FormShield\Contracts\Classifier;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Support\Value;

/**
 * Any chat/completions endpoint that speaks the OpenAI format: OpenAI
 * itself, or a model server on your own machine. It asks for a JSON object
 * (`response_format: json_object`) and never retries: the re-score runs
 * once, and an error leaves the verdict as it was.
 */
final class OpenAiCompatibleClassifier implements Classifier
{
    public function __construct(
        private readonly Config $config,
        private readonly Pricing $pricing,
    ) {}

    public function classify(string $redactedText, Policy $p): ClassifierResult
    {
        $url = rtrim($this->setting('url'), '/');
        $model = $this->setting('model');

        if ($url === '' || $model === '') {
            throw new ClassifierFailed('Set form-shield.classifier.openai_compatible.url and .model to use the openai_compatible classifier.');
        }

        $timeout = max(1, Value::int($this->config->get('form-shield.classifier.timeout'), 15));
        $request = Http::timeout($timeout)->connectTimeout(min(5, $timeout))->acceptJson();
        $key = $this->setting('key');

        if ($key !== '') {
            $request = $request->withToken($key);
        }

        $response = $request->post($url.'/chat/completions', [
            'model' => $model,
            'temperature' => 0,
            'response_format' => ['type' => 'json_object'],
            'messages' => [
                ['role' => 'system', 'content' => Prompt::INSTRUCTIONS],
                ['role' => 'user', 'content' => $redactedText],
            ],
        ])->throw();

        $cost = $this->pricing->cost(
            Value::nullableInt($response->json('usage.prompt_tokens')),
            Value::nullableInt($response->json('usage.completion_tokens')),
        );
        $content = $response->json('choices.0.message.content');

        return ClassifierResult::fromAnswer(
            is_string($content) ? json_decode($content, true) : null,
            Value::string($response->json('model')) ?: $model,
            $cost,
        );
    }

    private function setting(string $key): string
    {
        return Value::string($this->config->get('form-shield.classifier.openai_compatible.'.$key));
    }
}
