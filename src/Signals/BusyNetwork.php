<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\RateLimiting\SubmissionLimiter;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;

/**
 * More than the `after` option (5 by default) attempts on this profile today from the
 * sender's network (/24 or /64 by default). Bot networks rotate through
 * addresses in one network to stay under per-IP caps, and the count includes
 * their hard-flagged attempts, so a flood shows up here.
 *
 * It's soft on purpose. Offices, campuses and carrier NAT put many real
 * people behind one network, and so does a proxy setup whose real client
 * IPs aren't trusted.
 */
final class BusyNetwork implements Evaluates
{
    public function __construct(private readonly SubmissionLimiter $limiter) {}

    public function name(): string
    {
        return 'busy_network';
    }

    public function evaluate(Submission $submission, Profile $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Profile $profile): bool
    {
        // The limiter counts this attempt before any signal runs, so with the
        // default of 5 the sixth attempt is the first to fire.
        return $this->limiter->networkAttempts($submission, $profile) > Value::int($profile->option('busy_network', 'after'), 5);
    }
}
