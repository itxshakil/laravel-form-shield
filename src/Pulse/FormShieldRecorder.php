<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Pulse;

use Itxshakil\FormShield\Events\SubmissionInspected;
use Laravel\Pulse\Pulse;

/**
 * Counts what Form Shield decided, for the Pulse card.
 *
 * Only names are recorded: the policy, the action, the reasons and the
 * campaign id. No input, address or message text reaches Pulse.
 */
final class FormShieldRecorder
{
    public const ACTION = 'form_shield_action';

    public const REASON = 'form_shield_reason';

    public const CAMPAIGN = 'form_shield_campaign';

    /** The event Pulse listens for on this recorder's behalf. */
    public string $listen = SubmissionInspected::class;

    public function __construct(private readonly Pulse $pulse) {}

    public function record(SubmissionInspected $event): void
    {
        $verdict = $event->verdict;

        $this->pulse->record(self::ACTION, $verdict->profile.':'.$verdict->action->value)->count();

        foreach ($verdict->reasons() as $reason) {
            $this->pulse->record(self::REASON, $reason)->count();
        }

        if ($verdict->campaign !== null) {
            $this->pulse->record(self::CAMPAIGN, $verdict->campaign)->count();
        }
    }
}
