<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\Inspector as InspectorContract;
use Itxshakil\FormShield\Contracts\SenderExemption;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Events\SignalFailed;
use Itxshakil\FormShield\Events\SubmissionThrottled;
use Itxshakil\FormShield\RateLimiting\SubmissionLimiter;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Tokens\TokenFailure;
use Throwable;

/**
 * Decides whether a form submission came from a bot, without a CAPTCHA.
 *
 * The order is deliberate:
 *
 *   1. Rate caps. A flood is answered before any work is spent on it.
 *   2. Hard signals: honeypot, missing or forged token, expiry, too fast, then
 *      any custom hard signals. Each one decides on its own, but none stops
 *      the soft signals from being recorded as findings. A profile with
 *      `requires_token` off skips the token, expiry and too-fast checks, for
 *      forms the app cannot render; the honeypot still applies.
 *
 *      The honeypot is hard only when the shield script didn't run. Password
 *      managers and browser autofill ignore autocomplete="off" and can fill
 *      it for a real person whose browser ran the script; that case scores
 *      as the soft signal `honeypot_with_js` instead of being dropped silently.
 *   3. The known-sender exemption. It comes after the hard signals because
 *      customer email addresses are cheap to scrape. If it came first, any
 *      bot with a scraped address would skip every check. For the same
 *      reason each address gets `exemption.max_per_day` exemptions a day;
 *      after that, its submissions are scored like anyone else's.
 *   4. Soft signals add their weights. Deferred (networked) signals run only
 *      while the score is still under the threshold.
 *
 * A signal that is disabled for the profile doesn't run. One in `report` mode
 * is recorded but never counts toward the score or the action. One that throws
 * fails open: it adds nothing, the verdict records a `signal_failed` finding,
 * and the error is reported and announced with a SignalFailed event.
 *
 * The inspector announces SignalFailed and SubmissionThrottled itself. The
 * SubmissionInspected and SubmissionQuarantined events come from
 * FormShield::inspect(), after the row is stored.
 *
 * The verdict always carries every finding and the actor. Store it whether the
 * submission is spam or not, so the report can measure each signal against
 * real traffic.
 */
final class Inspector implements InspectorContract
{
    /**
     * The soft signal for a filled honeypot on a submission whose shield
     * script ran. Named apart from the hard `honeypot` reason so the report
     * measures its precision separately.
     */
    public const HONEYPOT_WITH_JS = 'honeypot_with_js';

    public function __construct(
        private readonly Config $config,
        private readonly SignalRegistry $signals,
        private readonly Token $token,
        private readonly SubmissionLimiter $limiter,
        private readonly SenderExemption $exemption,
        private readonly Dispatcher $events,
        private readonly PolicyRegistry $policies,
    ) {}

    public function inspect(Submission $submission, string $profile = 'default'): Verdict
    {
        $resolved = $this->policies->resolve($profile, Value::map($this->config->get('form-shield')));

        return $this->decide($submission, $resolved);
    }

    private function decide(Submission $submission, Policy $profile): Verdict
    {
        $retryAfter = $submission->attemptCounted() ? null : $this->limiter->hit($submission, $profile);

        if ($retryAfter !== null) {
            if ($this->config->get('form-shield.events', true)) {
                $this->events->dispatch(new SubmissionThrottled($profile->name, $retryAfter, Hasher::ipOrNull($submission->ip())));
            }

            return Verdict::rateLimited($retryAfter, $profile->name);
        }

        $honeypotFilled = $submission->filled($profile->field('honeypot'));
        $scriptRan = $profile->scriptRan($submission);
        $findings = [];
        $tokenValid = false;

        if ($honeypotFilled && ! $scriptRan) {
            $findings[] = new Finding(Reason::Honeypot->value, 0, true);
        }

        if ($profile->bool('requires_token', true)) {
            $token = $this->token->verify($submission->string($profile->field('timestamp')), $profile->name);
            $tokenValid = $token->valid;

            if ($token->failure === TokenFailure::KeyRotated && $findings === []) {
                return Verdict::expired($profile->name);
            }

            if (! $token->valid || $token->issuedAt === null) {
                $findings[] = new Finding(Reason::NoToken->value, 0, true);
            } else {
                $elapsed = Carbon::now()->getTimestamp() - $token->issuedAt;

                if ($elapsed > $profile->int('max_age_seconds', 43200) && $findings === []) {
                    return Verdict::expired($profile->name);
                }

                if ($elapsed < $profile->int('min_seconds', 3)) {
                    $findings[] = new Finding(Reason::TooFast->value, 0, true);
                }
            }
        }

        $actor = $tokenValid && $scriptRan ? Actor::human() : Actor::unknown();

        foreach ($this->signals->hard() as $name => $signal) {
            if ($profile->enabled($name)) {
                $this->evaluate($name, $signal, $submission, $profile, $findings, hard: true);
            }
        }

        $hard = $this->hasEnforcedHard($findings);

        if (! $hard && $this->exemption->exempts($submission, $profile) && $this->limiter->spendExemption($submission, $profile)) {
            // Weight zero: a bypass marker, kept out of the report's precision table.
            return Verdict::make(Action::Allow, $actor, [new Finding($this->exemption->name(), 0)], $profile->name, threshold: $profile->threshold());
        }

        $threshold = $profile->threshold();

        // The fallback covers a published config whose `weights` predate this
        // signal: the published array replaces the package's, key and all.
        if ($honeypotFilled && $scriptRan) {
            $findings[] = new Finding(
                self::HONEYPOT_WITH_JS,
                $profile->configuredWeight(self::HONEYPOT_WITH_JS) ?? 3,
                mode: $profile->mode(self::HONEYPOT_WITH_JS)->value,
            );
        }

        foreach ($this->signals->soft() as $name => $signal) {
            if ($profile->runsSignal($name)) {
                $this->evaluate($name, $signal, $submission, $profile, $findings);
            }
        }

        foreach ($this->signals->deferred() as $name => $signal) {
            if ($hard || $this->score($findings) >= $threshold) {
                break;
            }

            if ($profile->runsSignal($name)) {
                $this->evaluate($name, $signal, $submission, $profile, $findings);
            }
        }

        $action = $hard || $this->score($findings) >= $threshold ? Action::Quarantine : Action::Allow;

        return Verdict::make($action, $actor, $findings, $profile->name, threshold: $threshold);
    }

    /** @param list<Finding> $findings */
    private function score(array $findings): int
    {
        $score = 0;

        foreach ($findings as $finding) {
            if (! $finding->hard && $finding->enforced()) {
                $score += $finding->weight;
            }
        }

        return $score;
    }

    /** @param list<Finding> $findings */
    private function hasEnforcedHard(array $findings): bool
    {
        foreach ($findings as $finding) {
            if ($finding->hard && $finding->enforced()) {
                return true;
            }
        }

        return false;
    }

    /**
     * Run one signal and record what it found. The signal's own settings
     * decide the mode; a hard finding never carries weight.
     *
     * @param  list<Finding>  $findings
     */
    private function evaluate(string $name, Evaluates $signal, Submission $submission, Policy $profile, array &$findings, bool $hard = false): void
    {
        try {
            $finding = $signal->evaluate($submission, $profile);
        } catch (Throwable $e) {
            $this->failed($name, $e, $profile, $findings);

            return;
        }

        if ($finding === null) {
            return;
        }

        $mode = $profile->mode($name) === SignalMode::Report || ! $finding->enforced() ? Finding::REPORT : Finding::ENFORCE;

        $findings[] = new Finding($name, $hard ? 0 : $finding->weight, $hard, $finding->evidence, $mode);
    }

    /** @param list<Finding> $findings */
    private function failed(string $name, Throwable $error, Policy $profile, array &$findings): void
    {
        report($error);

        $findings[] = new Finding('signal_failed', 0, false, ['signal' => $name, 'error' => $error::class], Finding::REPORT);

        if ($this->config->get('form-shield.events', true)) {
            $this->events->dispatch(new SignalFailed($name, $error, $profile->name));
        }
    }
}
