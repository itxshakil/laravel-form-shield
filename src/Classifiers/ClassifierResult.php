<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

/** What a classifier answered, and what the call cost in micros (millionths of your currency). */
final class ClassifierResult
{
    public function __construct(
        public readonly float $spamProbability,
        public readonly bool $injection,
        public readonly string $model,
        public readonly int $costMicros,
    ) {}

    /**
     * Read a model's JSON answer: `spam_probability` between 0 and 1, and
     * `injection` a boolean.
     *
     * @throws ClassifierFailed when the answer has another shape
     */
    public static function fromAnswer(mixed $answer, string $model, int $costMicros): self
    {
        $probability = is_array($answer) ? ($answer['spam_probability'] ?? null) : null;
        $injection = is_array($answer) ? ($answer['injection'] ?? null) : null;

        if ((! is_int($probability) && ! is_float($probability)) || $probability < 0 || $probability > 1 || ! is_bool($injection)) {
            throw new ClassifierFailed('The classifier answered without a spam_probability between 0 and 1 and a boolean injection.', $costMicros);
        }

        return new self((float) $probability, $injection, $model, $costMicros);
    }
}
