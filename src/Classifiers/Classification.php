<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Classifiers;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Container\Container;
use Illuminate\Http\Client\ConnectionException;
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
 *   - `classifier.enabled` is on, and the profile runs the `classifier`
 *     signal (its block is not turned off, and a 1.x `signals` list names it);
 *   - no hard finding decided the verdict;
 *   - the score is under the quarantine threshold by at most `grey_zone`.
 *     At or over the threshold the classifier could only agree, so the call
 *     would be spend for nothing;
 *   - this month's spend is under `monthly_cap_micros`.
 *
 * A spam probability of `spam_above` or more adds the `classifier` finding
 * at the profile's `signals.classifier` weight and mode. `injection` adds
 * `classifier` to the patterns of `injection_like`, keeping its weight, or
 * adds the finding at the profile's `injection_like` weight (0 by default).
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
        if ($hard || ! $this->enabled() || ! $profile->runsSignal(self::SIGNAL)) {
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

        if ($result->injection && $profile->runsSignal(self::INJECTION)) {
            $this->labelInjection($profile, $findings);
        }
    }

    public function enabled(): bool
    {
        return Value::bool($this->config->get('form-shield.classifier.enabled'));
    }

    /**
     * The classifier's answer, or null when there is no text or the call
     * would pass the month's cap. The flat price per call is reserved
     * before the call and settled to its real cost after it.
     */
    private function ask(Submission $submission, Policy $profile): ?ClassifierResult
    {
        $text = Redactor::classifierText($submission, $profile);

        if (trim($text) === '') {
            return null;
        }

        $estimate = $this->budget->estimate();
        $reservation = $this->budget->reserve($estimate);

        if ($reservation === null) {
            return null;
        }

        try {
            $result = $this->container->make(Classifier::class)->classify($text, $profile);
        } catch (Throwable $e) {
            $this->settleQuietly($reservation, $estimate, $this->failedCost($e, $estimate));

            throw $e;
        }

        $this->settleQuietly($reservation, $estimate, $result->costMicros);

        return $result;
    }

    /**
     * What a failed call cost: what the classifier reported, or the flat
     * price for a timeout or lost connection, which the provider may have
     * billed. An error answer costs nothing.
     */
    private function failedCost(Throwable $e, int $flat): int
    {
        if ($e instanceof ClassifierFailed) {
            return $e->costMicros;
        }

        for ($cause = $e; $cause !== null; $cause = $cause->getPrevious()) {
            if ($cause instanceof ConnectionException) {
                return $flat;
            }
        }

        return 0;
    }

    /** Settle a reservation; a cache error then is reported, never thrown over the call's own outcome. */
    private function settleQuietly(string $reservation, int $reserved, int $actual): void
    {
        try {
            $this->budget->settle($reservation, $reserved, $actual);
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
                $findings[$index] = new Finding(self::INJECTION, $finding->weight, false, [
                    ...$finding->evidence,
                    'patterns' => array_values(array_unique([...$patterns, self::SIGNAL])),
                ], $finding->mode);

                return;
            }
        }

        $findings[] = new Finding(self::INJECTION, $profile->weight(self::INJECTION), false, ['patterns' => [self::SIGNAL]], $this->mode($profile, self::INJECTION));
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
