<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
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
 * gmail.com submission would resolve gmail.com again.
 */
final class NoMxRecord implements Evaluates
{
    private const CACHE_SECONDS = 86400;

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

            // Hashed: a domain can be 253 characters, past a database cache key column.
            if ($domain !== null && ! $cache->remember(
                CacheKey::make('mx', hash('xxh128', $domain)),
                self::CACHE_SECONDS,
                fn (): bool => $this->resolver->hasMxRecord($domain),
            )) {
                return true;
            }
        }

        return false;
    }
}
