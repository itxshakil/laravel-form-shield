<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Closure;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\Reason;
use Itxshakil\FormShield\Enums\SpamSource;
use Itxshakil\FormShield\Enums\VerdictStatus;
use Itxshakil\FormShield\Support\Value;
use JsonSerializable;

/**
 * What the inspector concluded about one submission.
 *
 * The primary outcome is `$action`, backed by the `$findings` that led to it
 * and the `$actor` who submitted. Expired and rate limited aren't kinds of
 * spam: the form sat open too long, or the sender went over a cap, and how to
 * tell the visitor is the caller's call, because only the caller knows
 * whether it serves HTML or JSON.
 *
 * The findings and score are kept even on an allowed verdict. Store them
 * either way: flagged rows alone give you no negatives to measure a signal's
 * precision against.
 *
 * The 1.x accessors (`$status`, `$reason`, `$signals`, `$isSpam`, `$isExpired`,
 * `$isRateLimited` and the static constructors) remain as shims over the
 * action and findings.
 */
final class Verdict implements JsonSerializable
{
    /** Sum of the enforced soft finding weights. */
    public readonly int $score;

    /** How sure the verdict is, from 0.0 to 1.0. */
    public readonly float $confidence;

    /**
     * @deprecated 1.x accessor. Use `$action`.
     */
    public readonly VerdictStatus $status;

    /**
     * @deprecated 1.x accessor. Use `$action` and `$findings`.
     */
    public readonly ?string $reason;

    /**
     * Enforced soft findings, name => weight.
     *
     * @deprecated 1.x accessor. Use `$findings`.
     *
     * @var array<string, int>
     */
    public readonly array $signals;

    /** @deprecated 1.x accessor. Use `$action`. */
    public readonly bool $isSpam;

    /** @deprecated 1.x accessor. Use `$action`. */
    public readonly bool $isExpired;

    /** @deprecated 1.x accessor. Use `$action`. */
    public readonly bool $isRateLimited;

    /** @var list<Closure(): mixed|ShouldQueue> Actions waiting for a release, stored with the record. */
    private array $heldActions = [];

    /**
     * @param  list<Finding>  $findings
     * @param  SubmissionSnapshot|null  $pending  Null when no deferred signal is waiting; otherwise what the queued re-score checks.
     */
    private function __construct(
        public readonly Action $action,
        public readonly Actor $actor,
        public readonly array $findings,
        public readonly string $profile,
        public readonly ?int $retryAfter,
        public readonly ?string $campaign,
        public readonly ?string $threat,
        int $score,
        private readonly int $threshold,
        public readonly ?SubmissionSnapshot $pending = null,
    ) {
        $signals = [];
        $hard = Finding::decidingHard($findings);

        foreach ($findings as $finding) {
            if ($finding->enforced() && ! $finding->hard) {
                $signals[$finding->signal] = $finding->weight;
            }
        }

        $this->score = $score;
        $this->signals = $signals;
        $this->confidence = match (true) {
            $hard !== null => 1.0,
            $score <= 0 => 0.0,
            default => min(1.0, $score / max(1, $threshold)),
        };
        $this->status = VerdictStatus::fromAction($action);
        $this->reason = match (true) {
            $action === Action::Expired => Reason::Expired->value,
            $action === Action::RateLimited => Reason::RateLimited->value,
            $hard !== null && $action !== Action::Allow => $hard,
            $action === Action::Quarantine => Reason::Score->value,
            default => null,
        };
        $this->isSpam = $action->isQuarantinedOrBanned();
        $this->isExpired = $action === Action::Expired;
        $this->isRateLimited = $action === Action::RateLimited;
    }

    /**
     * @param  list<Finding>  $findings
     * @param  int  $threshold  The profile's score threshold, which `confidence` is measured against.
     * @param  SubmissionSnapshot|null  $pending  Set by the inspector when deferred signals were left for a queued re-score.
     */
    public static function make(
        Action $action,
        Actor $actor,
        array $findings,
        string $profile,
        ?int $retryAfter = null,
        ?string $campaign = null,
        ?string $threat = null,
        int $threshold = 4,
        ?SubmissionSnapshot $pending = null,
    ): self {
        return new self($action, $actor, $findings, $profile, $retryAfter, $campaign, $threat, Finding::scoreOf($findings), $threshold, $pending);
    }

    /**
     * The same verdict with more findings. They are recorded, not scored, so
     * the action, score and confidence stay as they were: used for the
     * `would_*` findings of report-only rules. Held actions are kept.
     */
    public function withFindings(Finding ...$extra): self
    {
        $copy = new self($this->action, $this->actor, array_values([...$this->findings, ...$extra]), $this->profile, $this->retryAfter, $this->campaign, $this->threat, $this->score, $this->threshold, $this->pending);
        $copy->heldActions = $this->heldActions;

        return $copy;
    }

    /**
     * The same verdict without its held actions, for a second record of one
     * submission: the actions belong to the record the app created.
     *
     * @internal
     */
    public function withoutHeldActions(): self
    {
        $copy = clone $this;
        $copy->heldActions = [];

        return $copy;
    }

    /**
     * @deprecated 1.x constructor. Use `make(Action::Allow, ...)`.
     *
     * @param  array<string, int>  $signals
     */
    public static function clean(array $signals = [], int $score = 0, string $profile = 'default'): self
    {
        return new self(Action::Allow, Actor::unknown(), self::findingsFrom($signals), $profile, null, null, null, $score, 4);
    }

    /**
     * @deprecated 1.x constructor. Use `make(Action::Quarantine, ...)`.
     *
     * @param  array<string, int>  $signals
     */
    public static function flagged(Reason|string $reason, array $signals = [], int $score = 0, string $profile = 'default'): self
    {
        $reason = $reason instanceof Reason ? $reason->value : $reason;
        $findings = self::findingsFrom($signals);

        if ($reason !== Reason::Score->value) {
            array_unshift($findings, new Finding($reason, 0, true));
        }

        return new self(Action::Quarantine, Actor::unknown(), $findings, $profile, null, null, null, $score, 4);
    }

    /** @deprecated 1.x constructor. Use `make(Action::Expired, ...)`. */
    public static function expired(string $profile = 'default'): self
    {
        return self::make(Action::Expired, Actor::unknown(), [], $profile);
    }

    /** @deprecated 1.x constructor. Use `make(Action::RateLimited, ...)`. */
    public static function rateLimited(int $retryAfter, string $profile = 'default'): self
    {
        return self::make(Action::RateLimited, Actor::unknown(), [], $profile, $retryAfter);
    }

    /**
     * A report-only rule's `would_*` name is its finding, another
     * `would_<signal>` is that signal in report mode, and any other name is
     * an enforced soft signal.
     */
    private static function findingFor(string $name, int $weight): Finding
    {
        if (in_array($name, Finding::WOULD_HAVE, true)) {
            return new Finding($name, 0, mode: Finding::REPORT);
        }

        $reported = Finding::reportedSignal($name);

        return $reported === null
            ? new Finding($name, $weight)
            : new Finding($reported, $weight, mode: Finding::REPORT);
    }

    /**
     * @param  array<string, int>  $signals
     * @return list<Finding>
     */
    private static function findingsFrom(array $signals): array
    {
        $findings = [];

        foreach ($signals as $name => $weight) {
            $findings[] = self::findingFor((string) $name, $weight);
        }

        return $findings;
    }

    /**
     * Whether a re-score is still waiting: deferred signals, or the AI
     * classifier for a grey-zone score. It runs in a queued job once the
     * verdict is saved on a record; without one, it doesn't run (unless a
     * deferred signal opted in with `options.inline`).
     */
    public function hasDeferredPending(): bool
    {
        return $this->pending !== null;
    }

    /**
     * Do something only when the submission turns out not to be spam.
     *
     * Allowed: runs now. Quarantined or banned: held on the record and run
     * when `markAsHam()` releases it (a closure is called, a job is
     * dispatched); `markAsSpam()` discards it. Challenged, rate limited and
     * expired: neither run nor kept. A verdict is immutable, so keep the
     * return value:
     *
     *     $verdict = $verdict->unlessSpam(fn () => Mail::to($admin)->send(...));
     *     $record = Inquiry::createWithVerdict($data, $verdict);
     *
     * The action is stored when the verdict is applied to a model
     * (`createWithVerdict()`, `applyVerdict()`) or logged with
     * `FormShield::record()`. Held actions need the `spam_held` column; with
     * no record to keep them on, or without the column, a quarantined action
     * is dropped, as in 1.x. Each held action is serialised and signed with a
     * key derived from FORM_SHIELD_HASH_KEY, so keep what a closure captures
     * small (ids rather than models). Released actions run once the review
     * is committed.
     *
     * @param  Closure(): mixed|ShouldQueue  $action
     */
    public function unlessSpam(Closure|ShouldQueue $action): self
    {
        switch ($this->action) {
            case Action::Allow:
                $action instanceof Closure ? $action() : dispatch($action);

                return $this;
            case Action::Quarantine:
            case Action::Ban:
                $held = clone $this;
                $held->heldActions[] = $action;

                return $held;
            default:
                return $this;
        }
    }

    /** @return list<Closure(): mixed|ShouldQueue> */
    public function heldActions(): array
    {
        return $this->heldActions;
    }

    /** Safe to process normally: not spam, not expired, not over a cap. */
    public function passes(): bool
    {
        return $this->action === Action::Allow;
    }

    public function hasReason(Reason|string $reason): bool
    {
        return $this->reason === ($reason instanceof Reason ? $reason->value : $reason);
    }

    /**
     * Whether the message reads like an attempt to steer a language model
     * (OWASP LLM01). A label for pipelines that pass submissions to a model:
     * it says nothing about spam, and never changes the action or score.
     */
    public function injectionLike(): bool
    {
        foreach ($this->findings as $finding) {
            if ($finding->signal === 'injection_like') {
                return true;
            }
        }

        return false;
    }

    /** The built-in reason, or null when there is none or a custom hard signal decided. */
    public function knownReason(): ?Reason
    {
        return $this->reason === null ? null : Reason::tryFrom($this->reason);
    }

    /** True when a hard signal decided the verdict on its own, rather than the score. */
    public function isHardFlag(): bool
    {
        return $this->isSpam && ! $this->hasReason(Reason::Score);
    }

    /**
     * Column values for a model using HasSpamVerdict.
     *
     * Don't spread these into Model::create(): models with `$fillable` drop
     * them silently. Use `Model::createWithVerdict($data, $verdict)` or
     * `$model->applyVerdict($verdict)`, which bypass mass-assignment.
     *
     * `spam_signals` holds the enforced soft signals with their weights, then
     * the report-mode findings: each soft signal in report mode as
     * `would_<signal>` with the weight it would have added, and the `would_*`
     * findings of report-only rules at 0. They are kept so the report can
     * measure them, and never count toward the score.
     *
     * @return array{is_spam: bool, spam_reason: ?string, spam_score: int, spam_signals: array<string, int>, spam_source: string}
     */
    public function toAttributes(): array
    {
        return [
            'is_spam' => $this->isSpam,
            'spam_reason' => $this->reason,
            'spam_score' => $this->score,
            'spam_signals' => $this->signals + $this->wouldHave(),
            'spam_source' => SpamSource::Detector->value,
        ];
    }

    /**
     * Column values for the v2 spam columns. Written beside `toAttributes()`
     * only when the table has them.
     *
     * @return array{spam_action: string, spam_actor: string, spam_profile: string, spam_campaign: ?string}
     */
    public function toV2Attributes(): array
    {
        return [
            'spam_action' => $this->action->value,
            'spam_actor' => mb_substr((string) $this->actor, 0, 128),
            'spam_profile' => mb_substr($this->profile, 0, 64),
            'spam_campaign' => $this->campaign === null ? null : mb_substr($this->campaign, 0, 32),
        ];
    }

    /**
     * The report-mode findings as they are stored: `would_<signal>` at its
     * weight for a soft signal in report mode, a rule's `would_*` at 0.
     *
     * @return array<string, int>
     */
    private function wouldHave(): array
    {
        $would = [];

        foreach ($this->findings as $finding) {
            if ($finding->isWouldHave()) {
                $would[$finding->signal] = 0;
            } elseif ($finding->isReportedSignal()) {
                $would[Finding::WOULD_PREFIX.$finding->signal] = $finding->weight;
            }
        }

        return $would;
    }

    /**
     * The enforced findings as they are stored, in that order: the hard
     * reason that flagged the submission, then the enforced soft signals
     * that added weight. Weight-0 labels (`injection_like`, `known_sender`,
     * `unbound_token`), report-mode findings and the `would_*` findings are
     * left out, as in form-shield:report and the digest. A verdict rebuilt
     * with `fromRecord()` gives the same reasons. Their order
     * then follows the stored `spam_signals`: MySQL's JSON type re-sorts
     * object keys (shortest first), so there the soft signals may come back
     * in another order.
     *
     * @return list<string>
     */
    public function reasons(): array
    {
        $reasons = [];

        if ($this->reason !== null && $this->reason !== Reason::Score->value && Reason::flagsSpam($this->reason)) {
            $reasons[] = $this->reason;
        }

        foreach ($this->signals as $signal => $weight) {
            if ($weight > 0) {
                $reasons[] = (string) $signal;
            }
        }

        return $reasons;
    }

    /**
     * Rebuild a verdict from the columns of a stored row.
     *
     * The stored columns hold the soft signals and the hard reason that
     * decided, the soft signals in report mode (as `would_<signal>`, which
     * come back as report-mode findings), and the names of the report-only
     * rules' `would_*` findings. A hard signal in report mode, a failed
     * signal, and all evidence aren't kept, so they don't come back.
     */
    public static function fromRecord(Model $record): self
    {
        $isSpam = (bool) $record->getAttribute('is_spam');
        $action = Action::tryFrom(Value::string($record->getAttribute('spam_action')))
            ?? ($isSpam ? Action::Quarantine : Action::Allow);

        $signals = $record->getAttribute('spam_signals');

        if (is_string($signals)) {
            $signals = json_decode($signals, true);
        }

        $findings = [];

        foreach (is_array($signals) ? $signals : [] as $name => $weight) {
            $findings[] = self::findingFor((string) $name, Value::int($weight));
        }

        $reason = Value::string($record->getAttribute('spam_reason'));

        if ($reason !== '' && $reason !== Reason::Score->value && Reason::flagsSpam($reason)) {
            array_unshift($findings, new Finding($reason, 0, true));
        }

        $profile = Value::string($record->getAttribute('spam_profile'))
            ?: Value::string($record->getAttribute('profile'), 'default');
        $campaign = Value::string($record->getAttribute('spam_campaign'));

        return self::make(
            $action,
            Actor::fromString(Value::string($record->getAttribute('spam_actor')) ?: null),
            $findings,
            $profile,
            campaign: $campaign === '' ? null : $campaign,
        );
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [
            'status' => $this->status->value,
            'is_spam' => $this->isSpam,
            'is_expired' => $this->isExpired,
            'is_rate_limited' => $this->isRateLimited,
            'reason' => $this->reason,
            'score' => $this->score,
            'signals' => $this->signals,
            'profile' => $this->profile,
            'retry_after' => $this->retryAfter,
            'action' => $this->action->value,
            'actor' => (string) $this->actor,
            'findings' => array_map(static fn (Finding $finding): array => $finding->toArray(), $this->findings),
            'confidence' => $this->confidence,
            'campaign' => $this->campaign,
            'threat' => $this->threat,
        ];
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        return $this->toArray();
    }
}
