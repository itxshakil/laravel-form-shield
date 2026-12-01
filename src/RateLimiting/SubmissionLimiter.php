<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\RateLimiting;

use Illuminate\Cache\RateLimiter;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Network;
use Itxshakil\FormShield\Support\Value;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Per-profile daily and site-wide hourly caps per IP, and a per-profile daily
 * count per network (/24 and /64 by default).
 *
 * Every inspection counts as an attempt, clean or not: a flood is a flood
 * whether or not its messages look like spam. The network is always counted,
 * because bots rotating through addresses in one network slip under per-IP
 * caps; the `busy_network` signal reads that count, and
 * `per_network_per_day` caps it when set.
 */
final class SubmissionLimiter
{
    private const DAY = 86400;

    public function __construct(private readonly RateLimiter $limiter) {}

    /** Seconds until the sender may submit again, or null when under every cap. */
    public function hit(Submission $submission, Profile $profile): ?int
    {
        $ip = $submission->ip();

        if ($ip === null || $ip === '' || $this->isAllowlisted($ip, $profile)) {
            return null;
        }

        // [key, cap or null, decay seconds, counted even without a cap]
        $counters = [
            ['form-shield:day:'.$profile->name.':'.$ip, $this->cap($profile, 'per_ip_per_day'), self::DAY, false],
            ['form-shield:hour:'.$ip, $this->cap($profile, 'global_per_ip_per_hour'), 3600, false],
            [$this->networkKey($ip, $profile), $this->cap($profile, 'per_network_per_day'), self::DAY, true],
        ];

        foreach ($counters as [$key, $cap]) {
            if ($cap !== null && $this->limiter->tooManyAttempts($key, $cap)) {
                return max(1, $this->limiter->availableIn($key));
            }
        }

        foreach ($counters as [$key, $cap, $decay, $always]) {
            if ($cap !== null || $always) {
                $this->limiter->hit($key, $decay);
            }
        }

        return null;
    }

    /** Attempts from the sender's network for this profile in the current day. */
    public function networkAttempts(Submission $submission, Profile $profile): int
    {
        $ip = $submission->ip();

        if ($ip === null || $ip === '' || $this->isAllowlisted($ip, $profile)) {
            return 0;
        }

        return Value::int($this->limiter->attempts($this->networkKey($ip, $profile)));
    }

    public function isAllowlisted(string $ip, Profile $profile): bool
    {
        $allowlist = array_values(array_filter(
            array_map(trim(...), $profile->strings('rate_limits.allowlist')),
            static fn (string $entry): bool => $entry !== '',
        ));

        return $allowlist !== [] && IpUtils::checkIp($ip, $allowlist);
    }

    public function clear(Submission $submission, Profile $profile): void
    {
        $ip = (string) $submission->ip();

        $this->limiter->clear('form-shield:day:'.$profile->name.':'.$ip);
        $this->limiter->clear('form-shield:hour:'.$ip);
        $this->limiter->clear($this->networkKey($ip, $profile));
    }

    /** A positive cap, or null when it is off. */
    private function cap(Profile $profile, string $name): ?int
    {
        $cap = Value::nullableInt($profile->get('rate_limits.'.$name));

        return $cap !== null && $cap > 0 ? $cap : null;
    }

    private function networkKey(string $ip, Profile $profile): string
    {
        // Read key by key: `rate_limits` merges one level deep, so a profile
        // that sets only `ipv4` would otherwise lose the `ipv6` default.
        return 'form-shield:net:'.$profile->name.':'.Network::of(
            $ip,
            $profile->int('rate_limits.network_prefix.ipv4', 24),
            $profile->int('rate_limits.network_prefix.ipv6', 64),
        );
    }
}
