<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Enums;

/**
 * What to do with a submission. The verdict's primary outcome.
 *
 *     return match ($verdict->action) {
 *         Action::Allow => to_route('contact.thanks'),
 *         Action::Challenge => back()->withErrors(['form' => 'Please confirm you are human.']),
 *         Action::Quarantine, Action::Ban => to_route('contact.thanks'),
 *         Action::Expired => back()->withErrors(['form' => __('form-shield::messages.expired')]),
 *         Action::RateLimited => abort(429),
 *     };
 */
enum Action: string
{
    case Allow = 'allow';
    case Challenge = 'challenge';
    case Quarantine = 'quarantine';
    case Ban = 'ban';
    case RateLimited = 'rate_limited';
    case Expired = 'expired';

    /** What the 1.x `isSpam` flag meant: held back, or banned. */
    public function isQuarantinedOrBanned(): bool
    {
        return $this === self::Quarantine || $this === self::Ban;
    }
}
