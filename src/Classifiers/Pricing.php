<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Support\Value;

/**
 * What one classifier call cost, in micros: the tokens the provider
 * reported at the configured rates (per million tokens, so a cheap model
 * doesn't round to zero), rounded up, or the flat price per call when it
 * reported none.
 */
final class Pricing
{
    public function __construct(private readonly Config $config) {}

    public function cost(?int $inputTokens, ?int $outputTokens): int
    {
        $input = max(0, $inputTokens ?? 0);
        $output = max(0, $outputTokens ?? 0);

        if ($input + $output === 0) {
            return max(0, Value::int($this->config->get('form-shield.classifier.pricing.flat_micros_per_call')));
        }

        $micros = $input * Value::float($this->config->get('form-shield.classifier.pricing.input_micros_per_million_tokens'))
            + $output * Value::float($this->config->get('form-shield.classifier.pricing.output_micros_per_million_tokens'));

        return max(0, (int) ceil($micros / 1_000_000));
    }
}
