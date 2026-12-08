<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

/**
 * One signal's contribution to a verdict.
 *
 * A hard finding decides on its own. A soft finding adds its weight to the
 * score. A finding in `report` mode is recorded but never counts.
 */
final class Finding
{
    public const ENFORCE = 'enforce';

    public const REPORT = 'report';

    /** Findings for a rule that is in report-only mode: what it would have done, never done. */
    public const WOULD_CHALLENGE = 'would_challenge';

    public const WOULD_BAN = 'would_ban';

    public const WOULD_RATE_LIMIT = 'would_rate_limit';

    public const WOULD_HAVE = [self::WOULD_CHALLENGE, self::WOULD_BAN, self::WOULD_RATE_LIMIT];

    /**
     * The prefix a report-mode soft signal is stored under in `spam_signals`:
     * `would_no_js` is `no_js` in report mode, kept with the weight it would
     * have added.
     */
    public const WOULD_PREFIX = 'would_';

    /** The report-mode finding recorded when a signal throws. */
    public const SIGNAL_FAILED = 'signal_failed';

    /**
     * A weight-0 label: the token was minted for `default` (an unbound form)
     * and accepted by another policy. form-shield:report shows which forms
     * post unbound tokens, so they can be given their policy's name.
     */
    public const UNBOUND_TOKEN = 'unbound_token';

    /** The evidence key a signal puts a campaign id under, for the inspector to lift onto the verdict. */
    public const CAMPAIGN = 'campaign';

    /** @param array<string, mixed> $evidence */
    public function __construct(
        public readonly string $signal,
        public readonly int $weight,
        public readonly bool $hard = false,
        public readonly array $evidence = [],
        public readonly string $mode = self::ENFORCE,
    ) {}

    /** Whether this records what a report-only rule would have done. */
    public function isWouldHave(): bool
    {
        return in_array($this->signal, self::WOULD_HAVE, true);
    }

    public function enforced(): bool
    {
        return $this->mode === self::ENFORCE;
    }

    /**
     * Whether this is a soft signal in report mode: kept on the record as
     * `would_<signal>` so its precision can be measured before it is
     * enforced. A report-only rule's finding and a failed signal are not.
     */
    public function isReportedSignal(): bool
    {
        return ! $this->enforced()
            && ! $this->hard
            && ! $this->isWouldHave()
            && $this->signal !== self::SIGNAL_FAILED
            && ! in_array(self::WOULD_PREFIX.$this->signal, self::WOULD_HAVE, true);
    }

    /**
     * The signal a stored `would_<signal>` key names, or null when the key is
     * not one: an enforced signal, or a report-only rule's finding.
     *
     * @internal
     */
    public static function reportedSignal(string $stored): ?string
    {
        if (! str_starts_with($stored, self::WOULD_PREFIX) || in_array($stored, self::WOULD_HAVE, true)) {
            return null;
        }

        $signal = substr($stored, strlen(self::WOULD_PREFIX));

        return $signal === '' ? null : $signal;
    }

    /** @return array{signal: string, weight: int, hard: bool, evidence: array<string, mixed>, mode: string} */
    public function toArray(): array
    {
        return [
            'signal' => $this->signal,
            'weight' => $this->weight,
            'hard' => $this->hard,
            'evidence' => $this->evidence,
            'mode' => $this->mode,
        ];
    }

    /**
     * The score of a set of findings: the weights of the enforced soft ones.
     *
     * @internal
     *
     * @param  list<self>  $findings
     */
    public static function scoreOf(array $findings): int
    {
        $score = 0;

        foreach ($findings as $finding) {
            if (! $finding->hard && $finding->enforced()) {
                $score += $finding->weight;
            }
        }

        return $score;
    }

    /**
     * The campaign id of the first enforced finding that carries one. A
     * finding in report mode never names the verdict's campaign.
     *
     * @internal
     *
     * @param  list<self>  $findings
     */
    public static function campaignOf(array $findings): ?string
    {
        foreach ($findings as $finding) {
            $campaign = $finding->evidence[self::CAMPAIGN] ?? null;

            if ($finding->enforced() && is_string($campaign) && $campaign !== '') {
                return $campaign;
            }
        }

        return null;
    }

    /**
     * The first enforced hard finding's signal: the one that decides.
     *
     * @internal
     *
     * @param  list<self>  $findings
     */
    public static function decidingHard(array $findings): ?string
    {
        foreach ($findings as $finding) {
            if ($finding->hard && $finding->enforced()) {
                return $finding->signal;
            }
        }

        return null;
    }
}
