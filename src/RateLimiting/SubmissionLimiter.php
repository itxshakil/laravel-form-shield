<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\RateLimiting;

use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Per-profile daily and site-wide hourly caps per IP, a per-profile daily
 * count per network (/24 and /64 by default), and a per-profile per-minute cap
 * on the form as a whole, whoever sends.
 *
 * Every inspection counts as an attempt, clean or not: a flood is a flood
 * whether or not its messages look like spam. The network is always counted,
 * because bots rotating through addresses in one network slip under per-IP
 * caps; the `busy_network` signal reads that count, and
 * `per_network_per_day` caps it when set.
 *
 * Keys hold keyed hashes (see Hasher), never an address or an email. The
 * counts live in `form-shield.cache_store` when it is set, else in the
 * app's rate limiter store.
 */
final class SubmissionLimiter
{
    private const DAY = 86400;

    public function __construct(
        private readonly RateLimiter $limiter,
        private readonly CacheFactory $cache,
        private readonly Config $config,
    ) {}

    /**
     * Seconds until the sender may submit again, or null when under every cap.
     *
     * A profile in report-only mode for `rate_limit` still gets the answer,
     * but the attempt is counted like any other: nothing is taken back, and
     * every counter is hit even after one is over.
     */
    public function hit(Submission $submission, Policy $profile): ?int
    {
        $ip = $submission->ip();
        $known = $ip !== null && $ip !== '';

        if ($known && $this->isAllowlisted($ip, $profile)) {
            return null;
        }

        // [key, cap or null, decay seconds, counted even without a cap]
        $counters = [];

        if ($known) {
            $counters = [
                [CacheKey::make('day', $profile->name, Hasher::ip($ip)), $this->cap($profile, 'per_ip_per_day'), self::DAY, false],
                [CacheKey::make('hour', Hasher::ip($ip)), $this->cap($profile, 'global_per_ip_per_hour'), 3600, false],
                [$this->networkKey($ip, $profile), $this->cap($profile, 'per_network_per_day'), self::DAY, true],
            ];
        }

        // Every sender counts toward the form's own cap, even one with no address.
        $counters[] = [CacheKey::make('form', $profile->name), $this->cap($profile, 'per_form_per_minute'), 60, false];

        // Count first, then compare: hit() increments and returns the new count
        // in one step, so two concurrent requests can't both take the last
        // slot, as they could by reading the count and writing it separately.
        $counted = [];
        $reportOnly = $profile->reportsOnly('rate_limit');
        $retryAfter = null;
        $limiter = $this->limiter();

        foreach ($counters as [$key, $cap, $decay, $always]) {
            if ($cap === null && ! $always) {
                continue;
            }

            $count = $limiter->hit($key, $decay);
            $counted[] = [$key, $decay];

            if ($cap !== null && $count > $cap && $reportOnly) {
                $retryAfter ??= max(1, $limiter->availableIn($key));
            } elseif ($cap !== null && $count > $cap) {
                // A rejected request isn't an attempt: take back its counts.
                foreach ($counted as [$countedKey, $countedDecay]) {
                    $limiter->decrement($countedKey, $countedDecay);
                }

                return max(1, $limiter->availableIn($key));
            }
        }

        return $retryAfter;
    }

    /** Attempts from the sender's network for this profile in the current day. */
    public function networkAttempts(Submission $submission, Policy $profile): int
    {
        $ip = $this->trackedIp($submission, $profile);

        return $ip === null ? 0 : Value::int($this->limiter()->attempts($this->networkKey($ip, $profile)));
    }

    /**
     * Spends one of the sender's known-sender exemptions for today. False once
     * `exemption.max_per_day` is used up, so a scraped customer address can't
     * carry unlimited submissions past scoring. Unlimited without a cap or an
     * email.
     */
    public function spendExemption(Submission $submission, Policy $profile): bool
    {
        $max = Value::nullableInt($profile->get('exemption.max_per_day'));
        $email = $profile->email($submission);

        if ($max === null || $max <= 0 || $email === '') {
            return true;
        }

        // hit() increments and returns the new count in one step, so two
        // concurrent requests can't both spend the last exemption.
        return $this->limiter()->hit($this->exemptionKey($email, $profile), self::DAY) <= $max;
    }

    /** The sender's address, or null when it has none or is allowlisted: the address counts and bans apply to. */
    public function trackedIp(Submission $submission, Policy $profile): ?string
    {
        $ip = $submission->ip();

        return $ip === null || $ip === '' || $this->isAllowlisted($ip, $profile) ? null : $ip;
    }

    public function isAllowlisted(string $ip, Policy $profile): bool
    {
        $allowlist = array_values(array_filter(
            array_map(trim(...), $profile->strings('rate_limits.allowlist')),
            static fn (string $entry): bool => $entry !== '',
        ));

        return $allowlist !== [] && IpUtils::checkIp($ip, $allowlist);
    }

    public function clear(Submission $submission, Policy $profile): void
    {
        $ip = (string) $submission->ip();
        $limiter = $this->limiter();

        $limiter->clear(CacheKey::make('day', $profile->name, Hasher::ip($ip)));
        $limiter->clear(CacheKey::make('hour', Hasher::ip($ip)));
        $limiter->clear($this->networkKey($ip, $profile));
    }

    /** The package's cache store when `form-shield.cache_store` names one, else the app's rate limiter. */
    private function limiter(): RateLimiter
    {
        $store = Value::string($this->config->get('form-shield.cache_store'));

        return $store === '' ? $this->limiter : new RateLimiter($this->cache->store($store));
    }

    /** A positive cap, or null when it is off. */
    private function cap(Policy $profile, string $name): ?int
    {
        $cap = Value::nullableInt($profile->get('rate_limits.'.$name));

        return $cap !== null && $cap > 0 ? $cap : null;
    }

    private function exemptionKey(string $email, Policy $profile): string
    {
        return CacheKey::make('exempt', $profile->name, Hasher::email($email));
    }

    private function networkKey(string $ip, Policy $profile): string
    {
        return CacheKey::make('net', $profile->name, Hasher::network($ip, $profile));
    }
}
