<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as Cache;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\MxResolver;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\EmailDomain;

/**
 * The email's domain has no MX record, so nobody can receive mail there.
 *
 * Deferred because it's the only check that blocks on the network, and PHP's
 * resolver has no timeout. A dead nameserver mustn't stall a submission that
 * is already over the threshold. Cached per domain, otherwise every
 * gmail.com submission would resolve gmail.com again. A lookup that fails
 * throws, so it is neither scored nor cached: a short DNS outage must not
 * count against every sender of a domain.
 */
final class NoMxRecord implements Evaluates
{
    private const FOUND_SECONDS = 86400;

    /** Shorter: a new domain gets its records, and a custom resolver may not tell a failure apart. */
    private const MISSING_SECONDS = 3600;

    public function __construct(
        private readonly MxResolver $resolver,
        private readonly CacheFactory $cache,
    ) {}

    public function name(): string
    {
        return 'no_mx';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        return $this->fires($submission, $profile) ? new Finding($this->name(), $profile->weight($this->name())) : null;
    }

    private function fires(Submission $submission, Policy $profile): bool
    {
        $store = $profile->string('cache_store');
        $cache = $this->cache->store($store === '' ? null : $store);

        foreach ($profile->emails($submission) as $email) {
            $domain = EmailDomain::of($email);

            if ($domain !== null && ! $this->receivesMail($cache, $domain)) {
                return true;
            }
        }

        return false;
    }

    private function receivesMail(Cache $cache, string $domain): bool
    {
        // Hashed: a domain can be 253 characters, past a database cache key column.
        $key = CacheKey::make('mx', hash('xxh128', $domain));
        $known = $cache->get($key);

        if ($known !== null) {
            return (bool) $known;
        }

        $found = $this->resolver->hasMxRecord($domain);
        $cache->put($key, $found, $found ? self::FOUND_SECONDS : self::MISSING_SECONDS);

        return $found;
    }
}
