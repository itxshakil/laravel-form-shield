<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Contracts\Classifier;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Redactor;
use Itxshakil\FormShield\Support\Value;
use Throwable;

/**
 * When the AI classifier runs, and what its answer adds to a verdict.
 *
 * It runs in the queued re-score only, after the deferred signals, and only
 * while all of these hold:
 *
 *   - `classifier.enabled` is on, and the profile's `signals.classifier`
 *     block is not turned off;
 *   - no hard finding decided the verdict;
 *   - the score is under the quarantine threshold by at most `grey_zone`.
 *     At or over the threshold the classifier could only agree, so the call
 *     would be spend for nothing;
 *   - this month's spend is under `monthly_cap_micros`.
 *
 * A spam probability of `spam_above` or more adds the `classifier` finding
 * at the profile's `signals.classifier` weight and mode. `injection` adds
 * to `injection_like` (weight 0), with `classifier` among its patterns.
 * Any error adds nothing, is logged as a warning and is not retried.
 *
 * @internal
 */
final class Classification
{
    public const SIGNAL = 'classifier';

    private const INJECTION = 'injection_like';

    public function __construct(
        private readonly Container $container,
        private readonly Config $config,
        private readonly MonthlyBudget $budget,
    ) {}

    /** Whether a verdict with this score is one the classifier looks at: the budget aside. */
    public function wants(Policy $profile, int $score, bool $hard): bool
    {
        if ($hard || ! $this->enabled() || ! $profile->enabled(self::SIGNAL)) {
            return false;
        }

        $threshold = $profile->quarantineThreshold();
        $greyZone = max(0, Value::int($this->config->get('form-shield.classifier.grey_zone'), 2));

        return $score < $threshold && $score >= $threshold - $greyZone;
    }

    /**
     * Ask the classifier about a grey-zone submission and add what it found.
     *
     * @param  list<Finding>  $findings
     */
    public function classify(Submission $submission, Policy $profile, array &$findings): void
    {
        if (! $this->wants($profile, Finding::scoreOf($findings), Finding::decidingHard($findings) !== null)) {
            return;
        }

        // Everything past the gate fails open, the cache included: an error
        // here must never fail the job, which would lose the deferred
        // signals' findings and pay for the call again on a retry.
        try {
            $result = $this->ask($submission, $profile);
        } catch (Throwable $e) {
            $this->chargeQuietly($e instanceof ClassifierFailed ? $e->costMicros : 0);
            $this->warn($e, $profile);

            return;
        }

        if ($result === null) {
            return;
        }

        if ($result->spamProbability >= Value::float($this->config->get('form-shield.classifier.spam_above'), 0.8)) {
            $findings[] = new Finding(self::SIGNAL, $profile->weight(self::SIGNAL), evidence: [
                'probability' => round($result->spamProbability, 3),
                'model' => $result->model,
            ], mode: $this->mode($profile, self::SIGNAL));
        }

        if ($result->injection && $profile->enabled(self::INJECTION)) {
            $this->labelInjection($profile, $findings);
        }
    }

    public function enabled(): bool
    {
        return Value::bool($this->config->get('form-shield.classifier.enabled'));
    }

    /** The classifier's answer, charged to the month's budget, or null when the cap is reached or there is no text. */
    private function ask(Submission $submission, Policy $profile): ?ClassifierResult
    {
        if ($this->budget->reached()) {
            return null;
        }

        $text = Redactor::classifierText($submission, $profile);

        if (trim($text) === '') {
            return null;
        }

        $result = $this->container->make(Classifier::class)->classify($text, $profile);
        $this->budget->charge($result->costMicros);

        return $result;
    }

    /** Charge a failed call's cost; a cache error then is logged with the call's own error. */
    private function chargeQuietly(int $micros): void
    {
        try {
            $this->budget->charge($micros);
        } catch (Throwable $e) {
            report($e);
        }
    }

    /**
     * Add `classifier` to the heuristic `injection_like` finding's patterns,
     * or add the finding when the heuristics found nothing.
     *
     * @param  list<Finding>  $findings
     */
    private function labelInjection(Policy $profile, array &$findings): void
    {
        foreach ($findings as $index => $finding) {
            if ($finding->signal === self::INJECTION) {
                $patterns = Value::strings($finding->evidence['patterns'] ?? null);
                $findings[$index] = new Finding(self::INJECTION, 0, false, [
                    ...$finding->evidence,
                    'patterns' => array_values(array_unique([...$patterns, self::SIGNAL])),
                ], $finding->mode);

                return;
            }
        }

        $findings[] = new Finding(self::INJECTION, 0, false, ['patterns' => [self::SIGNAL]], $this->mode($profile, self::INJECTION));
    }

    private function mode(Policy $profile, string $signal): string
    {
        return $profile->mode($signal) === SignalMode::Report ? Finding::REPORT : Finding::ENFORCE;
    }

    /** The class and, for an HTTP error, the status: never the text sent or the body returned. */
    private function warn(Throwable $error, Policy $profile): void
    {
        Log::warning('Form Shield AI classifier failed, so the verdict is left as it was.', [
            'policy' => $profile->name,
            'driver' => Value::string($this->config->get('form-shield.classifier.driver')),
            'error' => $error::class,
            ...($error instanceof RequestException
                ? ['status' => $error->response->status()]
                : ['message' => $error->getMessage()]),
        ]);
    }
}
