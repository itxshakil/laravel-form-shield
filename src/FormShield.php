<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Closure;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\HtmlString;
use Itxshakil\FormShield\Agents\FormDescription;
use Itxshakil\FormShield\Challenges\SolvedChallenges;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\Inspector as InspectorContract;
use Itxshakil\FormShield\Contracts\Recorder;
use Itxshakil\FormShield\Contracts\Signal;
use Itxshakil\FormShield\Events\SubmissionInspected;
use Itxshakil\FormShield\Events\SubmissionQuarantined;
use Itxshakil\FormShield\Events\SubmissionThrottled;
use Itxshakil\FormShield\Http\Responder;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\RateLimiting\SubmissionLimiter;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Testing\FormShieldFake;
use Symfony\Component\HttpFoundation\Response;

/**
 * The package's entry point, behind the FormShield facade.
 */
final class FormShield
{
    public const REQUEST_ATTRIBUTE = 'form_shield.verdict';

    public const PROFILE_ATTRIBUTE = 'form_shield.profile';

    public const COUNTED_ATTRIBUTE = 'form_shield.counted';

    public const RECORD_ATTRIBUTE = 'form_shield.record';

    public const SOLVED_ATTRIBUTE = 'form_shield.solved';

    /** Seconds a report-only cap would have made the sender wait, found when the middleware counted the request. */
    public const WOULD_RATE_LIMIT_ATTRIBUTE = 'form_shield.would_rate_limit';

    /** Set by the challenge endpoint on the request it replays: `['policy' => string, 'parked' => string]`. */
    public const REPLAY_ATTRIBUTE = 'form_shield.replay';

    public function __construct(
        private readonly Container $container,
        private readonly Config $config,
        private readonly SignalRegistry $signals,
        private readonly Token $token,
        private readonly SubmissionLimiter $limiter,
        private readonly Recorder $recorder,
        private readonly PolicyRegistry $policies,
    ) {}

    /**
     * Inspect a request or a prepared submission against a profile.
     *
     * Inspecting the same request twice with the same profile returns the
     * first verdict. A second pass would see its own fingerprint and fire
     * `duplicate`, and would count against the rate caps again.
     */
    public function inspect(Request|Submission $submission, string $profile = 'default'): Verdict
    {
        if ($submission instanceof Request) {
            $request = $submission;
            $profile = $this->policyName($request, $profile);
            $cached = $this->cachedVerdict($request);

            if ($cached !== null && $cached->profile === $profile) {
                return $cached;
            }

            $submission = Submission::fromRequest($request);

            if ($request->attributes->get(self::COUNTED_ATTRIBUTE) === true) {
                $submission = $submission->withAttemptCounted();
            }

            // The replay of a solved challenge: its first pass was already
            // counted against the caps, and already had its token checked.
            if ($this->challengeSolved($request, $profile)) {
                $submission = $submission->withAttemptCounted()->withChallengeSolved();
            }
        }

        $inspector = $this->container->make(InspectorContract::class);
        $verdict = $inspector->inspect($submission, $profile);

        // The middleware counted this request against a report-only cap the
        // sender was over: the inspector never saw that count, so add it here.
        $wouldWait = isset($request) ? $request->attributes->get(self::WOULD_RATE_LIMIT_ATTRIBUTE) : null;

        if (is_int($wouldWait)) {
            $verdict = $verdict->withFindings(new Finding(Finding::WOULD_RATE_LIMIT, 0, false, ['retry_after' => $wouldWait], Finding::REPORT));
        }

        if (isset($request)) {
            $request->attributes->set(self::REQUEST_ATTRIBUTE, $verdict);
        }

        $record = null;

        if (Value::bool($this->config->get('form-shield.store.auto')) && $this->recorder->shouldRecord($verdict)) {
            $record = $this->recorder->record($submission, $verdict, $this->profile($profile));

            if (isset($request) && $record !== null) {
                $request->attributes->set(self::RECORD_ATTRIBUTE, $record);
            }
        }

        if (! $inspector instanceof FormShieldFake && Value::bool($this->config->get('form-shield.events', true), true)) {
            $this->announce($submission, $verdict, $record);
        }

        return $verdict;
    }

    private function announce(Submission $submission, Verdict $verdict, ?Model $record): void
    {
        $snapshot = SubmissionSnapshot::fromSubmission($submission, $this->profile($verdict->profile));
        $events = $this->container->make(Dispatcher::class);

        $events->dispatch(new SubmissionInspected($verdict, $snapshot, $record));

        if ($verdict->isSpam) {
            $events->dispatch(new SubmissionQuarantined($verdict, $snapshot, $record));
        }
    }

    /**
     * Save a submission and its verdict to the built-in log
     * (`form_shield_submissions`), optionally linked to the record your app
     * created from it. Use this when the form has no table of its own, or when
     * you want every form's verdicts in one place for the report.
     *
     * With `store.auto` on, inspect() records for you; then use recorded().
     *
     * Actions held with `unlessSpam()` stay on the subject when it holds them
     * (it gets them from `createWithVerdict()`), else they are kept on the log
     * row: release that row to run them.
     */
    public function record(Request|Submission $submission, Verdict $verdict, ?Model $subject = null): ?Model
    {
        $request = $submission instanceof Request ? $submission : null;
        $existing = $request !== null ? $this->recorded($request) : null;

        if ($existing !== null && $subject !== null) {
            if ($verdict->heldActions() !== [] && ! HeldActions::areWith($subject)) {
                HeldActions::attach($existing, $verdict);
                $existing->save();
            }

            return $existing instanceof ShieldSubmission ? $existing->attachTo($subject) : $existing;
        }

        // The row inspect() stored has no held actions yet: they were added after.
        if ($existing !== null) {
            if ($verdict->heldActions() !== []) {
                HeldActions::attach($existing, $verdict);
                $existing->save();
            }

            return $existing;
        }

        $record = $this->recorder->record(
            $submission instanceof Request ? Submission::fromRequest($submission) : $submission,
            $verdict,
            $this->profile($verdict->profile),
            $subject,
        );

        if ($request !== null && $record !== null) {
            $request->attributes->set(self::RECORD_ATTRIBUTE, $record);
        }

        return $record;
    }

    /**
     * The response the package has for a verdict, or null when your app
     * answers it.
     *
     *  - Challenge: the submission is parked and the visitor gets a challenge,
     *    an HTML page, a 409 `{"form_shield": {"challenge": {...}}}` for JSON
     *    and Inertia, or null on a Livewire request, where the WithFormShield
     *    trait dispatches the browser event. Once solved, the parked
     *    submission is replayed to your route and passes.
     *  - RateLimited: a 429 with Retry-After.
     *  - Allow, Quarantine, Ban and Expired: null. Quarantine and Ban get your
     *    normal success response, so a bot can't tell it was caught.
     *
     * The middleware calls this for you. A controller that inspects without
     * the middleware calls it itself, before any side effect:
     *
     *     $verdict = FormShield::inspect($request, 'contact');
     *
     *     if ($response = FormShield::respond($verdict, $request)) {
     *         return $response;
     *     }
     */
    public function respond(Verdict $verdict, Request $request): ?Response
    {
        return $this->container->make(Responder::class)->respond($verdict, $request);
    }

    /**
     * Whether this request is the replay of a challenge its sender solved for
     * the policy, or resubmits the same input after solving one (an upload,
     * or a Livewire action re-run). Solving waives only the challenge band.
     *
     * `$input` is the input that is scored, when it isn't the request body
     * (Livewire). A resubmission's single-use pass is spent on the first
     * call; later calls for the same request, policy and input return the
     * same answer.
     *
     * @param  array<array-key, mixed>|null  $input
     */
    public function challengeSolved(Request $request, string $profile, ?array $input = null): bool
    {
        // Set in-process by the challenge endpoint on the request it rebuilt:
        // no header or client state can claim it.
        $replay = $request->attributes->get(self::REPLAY_ATTRIBUTE);

        if (is_array($replay)) {
            return ($replay['policy'] ?? null) === $profile;
        }

        $passes = $this->container->make(SolvedChallenges::class);
        $hash = $passes->inputHash($input ?? SolvedChallenges::body($request), $profile);
        $known = Value::map($request->attributes->get(self::SOLVED_ATTRIBUTE));
        $key = $profile.'|'.$hash;

        if (is_bool($known[$key] ?? null)) {
            return $known[$key];
        }

        $sessionId = $request->hasSession() ? $request->session()->getId() : null;
        $known[$key] = $passes->consume($profile, $hash, $sessionId);

        $request->attributes->set(self::SOLVED_ATTRIBUTE, $known);

        return $known[$key];
    }

    /** The log row written for this request, if any. */
    public function recorded(Request $request): ?Model
    {
        $record = $request->attributes->get(self::RECORD_ATTRIBUTE);

        return $record instanceof Model ? $record : null;
    }

    /**
     * The request's verdict. On a route behind the `form-shield` middleware,
     * the first call runs the inspection, so call it after validation: a
     * visitor who fixes a typo and resubmits mustn't trip `duplicate`.
     */
    public function verdict(Request $request): ?Verdict
    {
        $cached = $this->cachedVerdict($request);

        if ($cached !== null) {
            return $cached;
        }

        $profile = $request->attributes->get(self::PROFILE_ATTRIBUTE);

        return is_string($profile) ? $this->inspect($request, $profile) : null;
    }

    /**
     * Count the request against the rate caps without inspecting it. Returns
     * the seconds until the sender may retry when over a cap. Used by the
     * middleware, so caps apply before any controller work.
     *
     * Every sender is counted, banned ones included, so a banned sender over
     * a cap gets the same 429 as anyone. A cap in report-only mode never
     * returns a wait: it is recorded on the verdict as `would_rate_limit`.
     */
    public function throttle(Request $request, string $profile = 'default'): ?int
    {
        $profile = $this->policyName($request, $profile);
        $policy = $this->profile($profile);

        $retryAfter = $this->limiter->hit(Submission::fromRequest($request), $policy);

        $request->attributes->set(self::COUNTED_ATTRIBUTE, true);

        if ($retryAfter !== null && $policy->reportsOnly('rate_limit')) {
            $request->attributes->set(self::WOULD_RATE_LIMIT_ATTRIBUTE, $retryAfter);

            return null;
        }

        if ($retryAfter !== null) {
            $request->attributes->set(self::REQUEST_ATTRIBUTE, Verdict::rateLimited($retryAfter, $profile));

            if (Value::bool($this->config->get('form-shield.events', true), true)) {
                $this->container->make(Dispatcher::class)->dispatch(new SubmissionThrottled($profile, $retryAfter, Hasher::ipOrNull($request->ip())));
            }
        }

        return $retryAfter;
    }

    /** Whether the request carries a valid token older than the profile allows. */
    public function isExpired(Request $request, string $profile = 'default'): bool
    {
        $profile = $this->policyName($request, $profile);
        $resolved = $this->profile($profile);
        $token = $this->token->verify(Submission::fromRequest($request)->string($resolved->field('timestamp')), $profile, consume: false);

        return $token->valid
            && $token->issuedAt !== null
            && Carbon::now()->getTimestamp() - $token->issuedAt > $resolved->int('max_age_seconds', 43200);
    }

    private function cachedVerdict(Request $request): ?Verdict
    {
        $verdict = $request->attributes->get(self::REQUEST_ATTRIBUTE);

        return $verdict instanceof Verdict ? $verdict : null;
    }

    /**
     * Freshly minted shield inputs, keyed by field name, for SPAs, Inertia
     * props, Livewire state and JSON clients. The token is bound to `$profile`;
     * without one, to the policy `policyUsing()` picks for the current request,
     * so the form and its submission agree.
     *
     * @return array<string, string>
     */
    public function fields(?string $profile = null): array
    {
        $profile ??= $this->currentPolicy();
        $names = $this->fieldNames($profile);

        return [
            $names['honeypot'] => '',
            $names['timestamp'] => $this->token->mint($profile),
            $names['js'] => '',
            $names['behaviour'] => '',
        ];
    }

    /**
     * What the fields endpoint returns: the names, the values keyed by name,
     * and the unix time the token stops being accepted.
     *
     * @return array{names: array{honeypot: string, timestamp: string, js: string, behaviour: string}, values: array<string, string>, expires_at: int}
     */
    public function fieldSet(?string $profile = null): array
    {
        $profile ??= $this->currentPolicy();
        $values = $this->fields($profile);
        $names = $this->fieldNames($profile);
        $issuedAt = Token::issuedAt($values[$names['timestamp']]) ?? Carbon::now()->getTimestamp();

        return [
            'names' => $names,
            'values' => $values,
            'expires_at' => $issuedAt + $this->profile($profile)->int('max_age_seconds', 43200),
        ];
    }

    /**
     * The shield inputs: the honeypot, the token, the JS marker and the
     * behaviour summary. None of them is stored, scored as form input or
     * bound to a challenge pass.
     *
     * With a profile, the names its forms use: a config profile can rename
     * them under `profiles.<name>.fields`. Without one, the top-level names.
     *
     * @return array{honeypot: string, timestamp: string, js: string, behaviour: string}
     */
    public function fieldNames(?string $profile = null): array
    {
        if ($profile !== null) {
            return $this->profile($profile)->fieldNames();
        }

        return [
            'honeypot' => Value::string($this->config->get('form-shield.fields.honeypot'), Policy::FIELDS['honeypot']),
            'timestamp' => Value::string($this->config->get('form-shield.fields.timestamp'), Policy::FIELDS['timestamp']),
            'js' => Value::string($this->config->get('form-shield.fields.js'), Policy::FIELDS['js']),
            'behaviour' => Value::string($this->config->get('form-shield.fields.behaviour'), Policy::FIELDS['behaviour']),
        ];
    }

    /**
     * Register a soft signal. Its weight comes from `signals.<name>.weight` in
     * the config (or a profile), and falls back to the one you pass here.
     *
     * @param  class-string<Evaluates|Signal>|Evaluates|Signal|Closure(Submission, Policy): (bool|Finding|null)  $signal
     */
    public function extend(string $name, string|Evaluates|Signal|Closure $signal, ?int $weight = null): void
    {
        $this->signals->extend($name, $signal, weight: $weight);
    }

    /**
     * Register a hard signal: it quarantines on its own and runs before the
     * known-sender exemption.
     *
     * @param  class-string<Evaluates|Signal>|Evaluates|Signal|Closure(Submission, Policy): (bool|Finding|null)  $signal
     */
    public function extendHard(string $name, string|Evaluates|Signal|Closure $signal): void
    {
        $this->signals->extend($name, $signal, hard: true);
    }

    /** Stop running a signal everywhere. To drop it for one form, disable it in the profile's `signals` block. */
    public function forget(string $name): void
    {
        $this->signals->forget($name);
    }

    public function signals(): SignalRegistry
    {
        return $this->signals;
    }

    /**
     * The settings of a named policy: package defaults, config, config
     * profile, then the code overrides set through policy().
     */
    public function profile(string $name = 'default'): Policy
    {
        return $this->policies->resolve($name, Value::map($this->config->get('form-shield')));
    }

    /**
     * The fluent builder for one form's policy, starting from the config
     * profile of the same name if there is one.
     *
     *     FormShield::policy('contact')->threshold(6)->signal('no_js', weight: 3);
     *
     * Call it in a service provider's `boot()`, like extend(): the registry is a
     * singleton that outlives the request under Octane.
     */
    public function policy(string $name): Policy
    {
        return $this->policies->policy($name, Value::map($this->config->get('form-shield')));
    }

    /**
     * The agent-facing description of a policy, or null when it has none. A
     * name that is neither declared with policy() nor a config profile is
     * never resolved, so probing names logs nothing and reveals nothing. A
     * malformed config description is null too, with a warning logged.
     */
    public function description(string $name): ?FormDescription
    {
        $profiles = Value::map($this->config->get('form-shield.profiles'));

        if ($name !== 'default' && ! array_key_exists($name, $profiles) && ! in_array($name, $this->policies->names(), true)) {
            return null;
        }

        return $this->profile($name)->servedDescription();
    }

    /**
     * The WebMCP declarative attributes for a described policy's `<form>`:
     * `toolname` and `tooldescription`, and `toolautosubmit` when asked. Empty
     * when the policy has no description. Behind `@formShieldTool`.
     */
    public function toolAttributes(string $policy, bool $autosubmit = false): HtmlString
    {
        $description = $this->description($policy);

        if ($description === null) {
            return new HtmlString('');
        }

        return new HtmlString(sprintf('toolname="%s" tooldescription="%s"%s', e($policy), e($description->purpose), $autosubmit ? ' toolautosubmit' : ''));
    }

    /**
     * The WebMCP `toolparamdescription` attribute for one field of a described
     * policy, from that field's `description`. Empty when there is none, and
     * always for the shield fields. Behind `@formShieldToolParam`.
     */
    public function toolParamAttribute(string $policy, string $field): HtmlString
    {
        $text = in_array($field, $this->fieldNames($policy), true) ? null : $this->description($policy)?->fieldDescription($field);

        return new HtmlString($text === null ? '' : sprintf('toolparamdescription="%s"', e($text)));
    }

    /**
     * Pick the policy per request, for requests that name none: `inspect()` and
     * the middleware without a profile argument. An explicit name always wins.
     *
     * @param  Closure(Request): string  $resolver
     */
    public function policyUsing(Closure $resolver): void
    {
        $this->policies->usePolicy($resolver);
    }

    /**
     * Prefix every cache key the package writes (rate limits, duplicate and MX
     * caches, exemption counts, token nonces), to separate tenants.
     *
     * @param  Closure(): string  $resolver
     */
    public function cachePrefixUsing(Closure $resolver): void
    {
        $this->policies->useCachePrefix($resolver);
    }

    /** The policy name this request uses when it names none. */
    public function policyName(Request $request, string $profile = 'default'): string
    {
        return $this->policies->nameFor($request, $profile);
    }

    /** The policy the current request uses when it names none: what the resolver picks, else `default`. */
    private function currentPolicy(): string
    {
        $request = $this->container->bound('request') ? $this->container->make('request') : null;

        return $request instanceof Request ? $this->policies->nameFor($request, 'default') : 'default';
    }

    /** Swap the inspector for a fake that records inspections and returns a fixed verdict. */
    public function fake(?Verdict $verdict = null): FormShieldFake
    {
        $fake = new FormShieldFake($verdict);

        $this->container->instance(InspectorContract::class, $fake);

        return $fake;
    }
}
