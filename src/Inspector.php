<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Classifiers\Classification;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\Inspector as InspectorContract;
use Itxshakil\FormShield\Contracts\SenderExemption;
use Itxshakil\FormShield\Edge\CloudflareSignals;
use Itxshakil\FormShield\Edge\VercelBotId;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\BuiltInSignal;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Events\SignalFailed;
use Itxshakil\FormShield\Events\SubmissionThrottled;
use Itxshakil\FormShield\RateLimiting\BanList;
use Itxshakil\FormShield\RateLimiting\SubmissionLimiter;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Throwable;

/**
 * Decides whether a form submission came from a bot, without a CAPTCHA.
 *
 * The order is deliberate:
 *
 *   0. Bans. A banned sender is counted against the rate caps like anyone,
 *      so it gets the same 429 over a cap and a ban can't be told from the
 *      outside, then answered with `Action::Ban`: no signal runs.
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
 *   4. Soft signals add their weights. Deferred (networked) signals never run
 *      before the response: while the score is still under the threshold,
 *      the verdict carries a redacted snapshot for the queued re-score that
 *      runs them once it is saved on a record (see rescore()). A deferred
 *      signal with `options.inline` on runs here instead, as in 1.x.
 *
 * A verified agent (a Web Bot Auth signature, else a bot the edge verified)
 * is the actor, and the policy's agent rule shapes steps 2 to 4: `block`
 * quarantines it right after the caps. A known agent (listed in
 * `allowed_agents`, or the well-known directory of an `agents.origins`
 * origin) skips `too_fast` and `no_js` under `score`; under `allow`, which
 * applies only to listed agents, it also skips the token checks,
 * `header_mismatch` and `behaviour`. An unknown verified agent is scored
 * like anyone else. Caps, bans, the honeypot and the content signals
 * always apply.
 *
 * A submission marked `withChallengeSolved()` (the replay of a challenge the
 * sender solved) skips the token checks, which its first pass already made,
 * and counts as `human`. Solving waives the challenge band and nothing else:
 * a score in the quarantine band, or a hard finding, still quarantines.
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
 * A signal that groups the submission with others puts the campaign id in its
 * finding's evidence, under `Finding::CAMPAIGN`; the verdict carries the first
 * enforced one as `$campaign`.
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

    /** The name agent verification fails under, in a `signal_failed` finding and the SignalFailed event. */
    public const AGENTS = 'agents';

    /**
     * The soft signals a verified agent skips, by its policy's rule. An agent
     * runs no shield script, so `no_js` says nothing about it; an allowed one
     * also skips the signals that judge a browser's headers and typing.
     */
    private const AGENT_SKIPS = [
        Policy::AGENTS_SCORE => [BuiltInSignal::NoJavaScript],
        Policy::AGENTS_ALLOW => [BuiltInSignal::NoJavaScript, BuiltInSignal::HeaderMismatch, BuiltInSignal::Behaviour],
    ];

    public function __construct(
        private readonly Config $config,
        private readonly SignalRegistry $signals,
        private readonly Token $token,
        private readonly SubmissionLimiter $limiter,
        private readonly SenderExemption $exemption,
        private readonly Dispatcher $events,
        private readonly PolicyRegistry $policies,
        private readonly BanList $bans,
        private readonly Classification $classification,
    ) {}

    public function inspect(Submission $submission, string $profile = 'default'): Verdict
    {
        $resolved = $this->policies->resolve($profile, Value::map($this->config->get('form-shield')));

        $would = [];
        $left = $this->banLeft($submission, $resolved);

        if ($left !== null && ! $resolved->reportsOnly('ban')) {
            return $this->capped($submission, $resolved, $would) ?? $this->bannedVerdict($left, $resolved, $would);
        }

        if ($left !== null) {
            $would[] = new Finding(Finding::WOULD_BAN, 0, false, ['seconds_left' => $left], Finding::REPORT);
        }

        $verdict = $this->decide($submission, $resolved);

        $struck = $this->strike($submission, $resolved, $verdict);

        if ($struck !== null) {
            $would[] = $struck;
        }

        return $would === [] ? $verdict : $verdict->withFindings(...$would);
    }

    /**
     * A verified agent: one whose Web Bot Auth signature verified, else a bot
     * the edge verified (Cloudflare or Vercel). The signature names the agent
     * more precisely, so it wins. A verifier that failed is recorded as a
     * `signal_failed` finding, and the request reads as unsigned.
     *
     * @param  list<Finding>  $findings
     */
    private function agentActor(Submission $submission, Policy $profile, array &$findings): ?Actor
    {
        $context = $submission->context();

        if ($context === null) {
            return null;
        }

        if ($context->agentFailure !== null) {
            // The context reported it when it caught it.
            $this->failed(self::AGENTS, $context->agentFailure, $profile, $findings, report: false);
        }

        $identity = $context->agent->identity
            ?? CloudflareSignals::from($context, $this->config)->verifiedIdentity()
            ?? VercelBotId::from($context, $this->config)->verifiedIdentity();

        return $identity === null ? null : Actor::agent($identity);
    }

    /** @return list<string> The hosts of `agents.origins`, whose well-known directories are known agents. */
    private function agentOriginHosts(): array
    {
        $hosts = [];

        foreach (Value::strings($this->config->get('form-shield.agents.origins')) as $origin) {
            $normalised = KeyDirectory::origin($origin);

            if ($normalised !== null) {
                $hosts[] = substr($normalised, strlen('https://'));
            }
        }

        return $hosts;
    }

    /**
     * Count the submission against the caps, unless the middleware already
     * did. Returns the rate-limited verdict when it is over an enforced cap;
     * a report-only cap adds its `would_rate_limit` finding to `$would`.
     *
     * @param  list<Finding>  $would
     */
    private function capped(Submission $submission, Policy $profile, array &$would): ?Verdict
    {
        $retryAfter = $submission->attemptCounted() ? null : $this->limiter->hit($submission, $profile);

        if ($retryAfter === null) {
            return null;
        }

        if ($profile->reportsOnly('rate_limit')) {
            $would[] = new Finding(Finding::WOULD_RATE_LIMIT, 0, false, ['retry_after' => $retryAfter], Finding::REPORT);

            return null;
        }

        if (Value::bool($this->config->get('form-shield.events', true), true)) {
            $this->events->dispatch(new SubmissionThrottled($profile->name, $retryAfter, Hasher::ipOrNull($submission->ip())));
        }

        return Verdict::make(Action::RateLimited, Actor::unknown(), [], $profile->name, $retryAfter, threat: $profile->threat());
    }

    private function decide(Submission $submission, Policy $profile): Verdict
    {
        // Report-only decisions: recorded on the verdict, never applied.
        $would = [];
        $limited = $this->capped($submission, $profile, $would);

        if ($limited !== null) {
            return $limited;
        }

        $findings = [];
        $agent = $this->agentActor($submission, $profile, $findings);
        $rule = $agent === null ? null : $profile->agentRule($agent);
        // Only a known agent is spared the timing and JavaScript penalties:
        // anyone with a domain can publish keys and verify.
        $known = $agent !== null && $profile->knowsAgent($agent, $this->agentOriginHosts());

        // A blocked agent is quarantined like any spam, with the same
        // response. The block is this form's choice, so it is no strike.
        if ($agent !== null && $rule === Policy::AGENTS_BLOCK) {
            return Verdict::make(Action::Quarantine, $agent, [new Finding(Reason::AgentBlocked->value, 0, true), ...$findings, ...$would], $profile->name, threat: $profile->threat(), threshold: $profile->quarantineThreshold());
        }

        $honeypotFilled = $submission->filled($profile->field('honeypot'));
        $scriptRan = $profile->scriptRan($submission);
        $tokenValid = false;

        if ($honeypotFilled && ! $scriptRan) {
            $findings[] = new Finding(Reason::Honeypot->value, 0, true);
        }

        // A solved challenge: the first pass already checked the token (and
        // spent it), and the visitor has since proved they run a browser.
        $solved = $submission->challengeSolved();

        // An allowed agent never ran the page, so it has no token to check.
        if (! $solved && $rule !== Policy::AGENTS_ALLOW && $profile->bool('requires_token', true)) {
            // A token minted for `default` (an unbound form) is accepted by
            // any policy, and labelled so the report shows which forms are unbound.
            $token = $this->token->verify($submission->string($profile->field('timestamp')), $profile->name);
            $tokenValid = $token->valid;

            $unbound = $token->unboundFor($profile->name);

            if (! $token->valid || $token->issuedAt === null) {
                $findings[] = new Finding(Reason::NoToken->value, 0, true);
            } else {
                $elapsed = Carbon::now()->getTimestamp() - $token->issuedAt;

                if ($elapsed > $profile->int('max_age_seconds', 43200) && $findings === []) {
                    return Verdict::make(Action::Expired, Actor::unknown(), [], $profile->name, threat: $profile->threat());
                }

                // A known agent fills a form at machine speed: timing says nothing about it.
                if (! $known && $elapsed < $profile->int('min_seconds', 3)) {
                    $findings[] = new Finding(Reason::TooFast->value, 0, true);
                }
            }

            // After the expiry check, which applies only while nothing was found.
            if ($unbound) {
                $findings[] = new Finding(Finding::UNBOUND_TOKEN, 0);
            }
        }

        $actor = $agent ?? ($solved || ($tokenValid && $scriptRan) ? Actor::human() : Actor::unknown());
        $skips = array_map(static fn (BuiltInSignal $signal): string => $signal->value, $rule === null || ! $known ? [] : self::AGENT_SKIPS[$rule] ?? []);

        foreach ($this->signals->hard() as $name => $signal) {
            if ($profile->enabled($name)) {
                $this->evaluate($name, $signal, $submission, $profile, $findings, hard: true);
            }
        }

        $hard = $this->hasEnforcedHard($findings);

        if (! $hard && $this->exemption->exempts($submission, $profile) && $this->limiter->spendExemption($submission, $profile)) {
            // Weight zero: a bypass marker, kept out of the report's precision
            // table. The findings so far (report-mode hard signals, failures) stay.
            return Verdict::make(Action::Allow, $actor, [...$findings, new Finding($this->exemption->name(), 0), ...$would], $profile->name, threat: $profile->threat(), threshold: $profile->quarantineThreshold());
        }

        $threshold = $profile->quarantineThreshold();

        // The fallback covers a published config whose `weights` predate this
        // signal: the published array replaces the package's, key and all.
        if ($honeypotFilled && $scriptRan && $profile->runsSignal(self::HONEYPOT_WITH_JS)) {
            $findings[] = new Finding(
                self::HONEYPOT_WITH_JS,
                $profile->configuredWeight(self::HONEYPOT_WITH_JS) ?? 3,
                mode: $profile->mode(self::HONEYPOT_WITH_JS)->value,
            );
        }

        foreach ($this->signals->soft() as $name => $signal) {
            if ($profile->runsSignal($name) && ! in_array($name, $skips, true)) {
                $this->evaluate($name, $signal, $submission, $profile, $findings);
            }
        }

        $this->runDeferred($submission, $profile, $findings, $hard, inline: true);

        // The re-score is queued for the deferred signals left, or for the
        // classifier when the score is already in its grey zone.
        $waiting = ! $hard && $this->score($findings) < $threshold
            ? [
                ...$this->pendingDeferred($profile),
                ...($this->classification->wants($profile, $this->score($findings), $hard) ? ['classifier'] : []),
            ]
            : [];
        $pending = $waiting !== []
            ? SubmissionSnapshot::forRescore($submission, $profile, $waiting, Carbon::now()->format('U.u'))
            : null;

        $action = $profile->actionFor($this->score($findings), $hard);

        // The sender already solved this policy's challenge for this input.
        if ($solved && $action === Action::Challenge) {
            $action = Action::Allow;
        }

        $would = [...$would, ...$this->wouldChallenge($profile, $this->score($findings), $hard)];

        return Verdict::make($action, $actor, [...$findings, ...$would], $profile->name, campaign: Finding::campaignOf($findings), threat: $profile->threat(), threshold: $threshold, pending: $pending);
    }

    /**
     * Run the deferred signals a first pass left out, then the AI classifier
     * on a grey-zone score (see Classification), and fold their findings
     * into the verdict. Used by the queued re-score, whose submission is
     * rebuilt from a redacted snapshot without the address: a quarantine
     * found here is no strike toward a ban.
     *
     * A re-score run again on its own result gives the same verdict: what
     * an earlier re-score added (the queued deferred signals and the
     * classifier) is dropped before they run again. The stored
     * `injection_like` stays as it was.
     *
     * A re-score never challenges: the visitor already has their response.
     * A score in the challenge band keeps the stored action (Allow for a
     * stored challenge) and records `would_challenge`.
     *
     * @param  Verdict  $before  The stored verdict, from `Verdict::fromRecord()`.
     * @param  string  $policy  The policy the re-score was queued for.
     */
    public function rescore(Submission $submission, Verdict $before, string $policy): Verdict
    {
        $profile = $this->policies->resolve($policy, Value::map($this->config->get('form-shield')));
        $rerun = [Classification::SIGNAL, ...array_values(array_filter(
            array_keys($this->signals->deferred()),
            static fn (string $name): bool => ! self::inline($profile, $name),
        ))];
        // The first pass judged the band on a partial score: judge it again.
        $findings = array_values(array_filter(
            $before->findings,
            static fn (Finding $finding): bool => $finding->signal !== Finding::WOULD_CHALLENGE
                && ! in_array($finding->signal, $rerun, true),
        ));
        $this->runDeferred($submission, $profile, $findings, $this->hasEnforcedHard($findings), inline: false);
        $this->classification->classify($submission, $profile, $findings);
        $hard = $this->hasEnforcedHard($findings);
        $score = $this->score($findings);
        $action = $profile->actionFor($score, $hard);
        $would = $this->wouldChallenge($profile, $score, $hard);

        // The visitor has had their response: nobody is left to solve a
        // challenge. Keep what they got, and record what would have been.
        if ($action === Action::Challenge) {
            $action = $before->action === Action::Challenge ? Action::Allow : $before->action;
            $would = [$this->challengeFinding($profile, $score)];
        }

        return Verdict::make(
            $action,
            $before->actor,
            [...$findings, ...$would],
            $profile->name,
            campaign: $before->campaign,
            threat: $profile->threat(),
            threshold: $profile->quarantineThreshold(),
        );
    }

    /** Seconds left on the sender's ban, or null when it is not banned. An allowlisted address is never banned. */
    private function banLeft(Submission $submission, Policy $profile): ?int
    {
        $ip = $this->limiter->trackedIp($submission, $profile);

        return $ip === null ? null : $this->bans->banned(Hasher::ip($ip), Hasher::network($ip, $profile));
    }

    /** @param list<Finding> $would */
    private function bannedVerdict(int $left, Policy $profile, array $would): Verdict
    {
        return Verdict::make(
            Action::Ban,
            Actor::unknown(),
            [new Finding('banned', 0, true, ['seconds_left' => $left]), ...$would],
            $profile->name,
            threat: $profile->threat(),
            threshold: $profile->quarantineThreshold(),
        );
    }

    /**
     * A quarantine is a strike against the sender. Challenges, allows and other outcomes are not.
     *
     * Returns the `would_ban` finding when a report-only ban rule was reached.
     */
    private function strike(Submission $submission, Policy $profile, Verdict $verdict): ?Finding
    {
        $ip = $verdict->action === Action::Quarantine && $verdict->reason !== Reason::AgentBlocked->value ? $this->limiter->trackedIp($submission, $profile) : null;

        if ($ip === null) {
            return null;
        }

        $ban = $this->bans->strike(Hasher::ip($ip), Hasher::network($ip, $profile), $profile);

        return $ban !== null && $profile->reportsOnly('ban')
            ? new Finding(Finding::WOULD_BAN, 0, false, $ban, Finding::REPORT)
            : null;
    }

    /** @return list<Finding> The `would_challenge` finding, when a report-only challenge band was reached. */
    private function wouldChallenge(Policy $profile, int $score, bool $hard): array
    {
        if (! $profile->reportsOnly('challenge') || ! $profile->wouldChallenge($score, $hard)) {
            return [];
        }

        return [$this->challengeFinding($profile, $score)];
    }

    private function challengeFinding(Policy $profile, int $score): Finding
    {
        return new Finding(Finding::WOULD_CHALLENGE, 0, false, ['score' => $score, 'challenge_above' => $profile->challengeThreshold()], Finding::REPORT);
    }

    /**
     * Deferred signals run after the soft ones, and only while the score is
     * still under the threshold. `$inline` picks the ones that opted in with
     * `options.inline` (during inspection) or the others (the re-score).
     *
     * @param  list<Finding>  $findings
     */
    private function runDeferred(Submission $submission, Policy $profile, array &$findings, bool $hard, bool $inline): void
    {
        $threshold = $profile->quarantineThreshold();

        foreach ($this->signals->deferred() as $name => $signal) {
            if ($hard || $this->score($findings) >= $threshold) {
                break;
            }

            if ($profile->runsSignal($name) && self::inline($profile, $name) === $inline) {
                $this->evaluate($name, $signal, $submission, $profile, $findings);
            }
        }
    }

    /** @return list<string> The deferred signals left for the re-score: enabled, and not inline. */
    private function pendingDeferred(Policy $profile): array
    {
        return array_values(array_filter(
            array_keys($this->signals->deferred()),
            static fn (string $name): bool => $profile->runsSignal($name) && ! self::inline($profile, $name),
        ));
    }

    /** Whether a deferred signal opted in to run before the response, as in 1.x. */
    private static function inline(Policy $profile, string $name): bool
    {
        return Value::bool($profile->option($name, 'inline'));
    }

    /** @param list<Finding> $findings */
    private function score(array $findings): int
    {
        return Finding::scoreOf($findings);
    }

    /** @param list<Finding> $findings */
    private function hasEnforcedHard(array $findings): bool
    {
        return Finding::decidingHard($findings) !== null;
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
    private function failed(string $name, Throwable $error, Policy $profile, array &$findings, bool $report = true): void
    {
        if ($report) {
            report($error);
        }

        $findings[] = new Finding(Finding::SIGNAL_FAILED, 0, false, ['signal' => $name, 'error' => $error::class], Finding::REPORT);

        if (Value::bool($this->config->get('form-shield.events', true), true)) {
            $this->events->dispatch(new SignalFailed($name, $error, $profile->name));
        }
    }
}
