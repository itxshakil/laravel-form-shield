<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Contracts;

use Itxshakil\FormShield\Classifiers\ClassifierFailed;
use Itxshakil\FormShield\Classifiers\ClassifierResult;
use Itxshakil\FormShield\Policy;

/**
 * A language model's opinion of one message. It runs only in the queued
 * re-score, on text the Redactor already cleaned, and never sees the IP,
 * the user agent or the request headers.
 *
 * Bind your own to replace the configured driver:
 *
 *     $this->app->bind(Classifier::class, MyClassifier::class);
 */
interface Classifier
{
    /**
     * Throw when there is no usable answer. Throw a ClassifierFailed with
     * the call's cost when the provider answered but the answer was
     * unusable, so the cost still counts toward the monthly cap.
     *
     * @throws ClassifierFailed
     */
    public function classify(string $redactedText, Policy $p): ClassifierResult;
}
