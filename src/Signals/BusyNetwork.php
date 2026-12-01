<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Signal;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\RateLimiting\SubmissionLimiter;
use Itxshakil\FormShield\Submission;

/**
 * More than `busy_network_after` attempts on this profile today from the
 * sender's network (/24 or /64 by default). Bot networks rotate through
 * addresses in one network to stay under per-IP caps, and the count includes
 * their hard-flagged attempts, so a flood shows up here.
 *
 * It's soft on purpose. Offices, campuses and carrier NAT put many real
 * people behind one network, and so does a proxy setup whose real client
 * IPs aren't trusted.
 */
final class BusyNetwork implements Signal
{
    public function __construct(private readonly SubmissionLimiter $limiter) {}

    public function name(): string
    {
        return 'busy_network';
    }

    public function fires(Submission $submission, Profile $profile): bool
    {
        // The limiter counts this attempt before any signal runs, so with the
        // default of 5 the sixth attempt is the first to fire.
        return $this->limiter->networkAttempts($submission, $profile) > $profile->int('busy_network_after', 5);
    }
}
