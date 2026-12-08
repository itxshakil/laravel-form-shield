<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\PolicyRegistry;
use Itxshakil\FormShield\Support\Value;

/**
 * Picks the challenge driver: `challenge.driver`, which a profile can
 * override. A driver selected without its keys, or with the provider's
 * always-pass test secret in production, is a configuration error
 * (`form-shield:doctor` fails on it); at runtime the visitor still gets a
 * challenge, from the proof-of-work driver, and the app logs one warning.
 */
final class ChallengeManager
{
    /** @var array<string, class-string<ChallengeDriver>> */
    private const DRIVERS = [
        ProofOfWork::NAME => ProofOfWork::class,
        Turnstile::NAME => Turnstile::class,
        HCaptcha::NAME => HCaptcha::class,
        FriendlyCaptcha::NAME => FriendlyCaptcha::class,
    ];

    /** @var array<string, true> */
    private array $warned = [];

    public function __construct(
        private readonly Container $container,
        private readonly Config $config,
        private readonly PolicyRegistry $policies,
    ) {}

    /** The driver a policy uses, after the missing-keys fallback. */
    public function forPolicy(string $policy = 'default'): ChallengeDriver
    {
        $name = $this->selected($policy);
        $problem = $this->problem($name);

        if ($problem !== null) {
            $this->warnOnce($name, $problem);
            $name = ProofOfWork::NAME;
        }

        return $this->container->make(self::DRIVERS[$name]);
    }

    /** The driver name a policy selects, before any fallback. */
    public function selected(string $policy = 'default'): string
    {
        $resolved = $this->policies->resolve($policy, Value::map($this->config->get('form-shield')));
        $name = Value::string($resolved->get('challenge.driver'));

        return $name === '' ? ProofOfWork::NAME : $name;
    }

    /** Why the driver can't run as configured, or null when it can. */
    public function problem(string $name): ?string
    {
        if (! isset(self::DRIVERS[$name])) {
            return sprintf('challenge.driver [%s] is not one of %s.', $name, implode(', ', array_keys(self::DRIVERS)));
        }

        $driver = $this->container->make(self::DRIVERS[$name]);

        if (! $driver instanceof SiteverifyDriver) {
            return null;
        }

        return match (true) {
            ! $driver->configured() => sprintf('challenge.driver is [%s] but challenge.%s.site_key and challenge.%s.secret are not both set.', $name, $name, $name),
            $driver->testSecretInProduction() => sprintf('challenge.%s.secret is the provider\'s always-pass test secret, which passes any solution, and app.env is production. Set your real secret.', $name),
            default => null,
        };
    }

    private function warnOnce(string $name, string $problem): void
    {
        if (isset($this->warned[$name])) {
            return;
        }

        $this->warned[$name] = true;

        Log::warning('Form Shield: '.$problem.' Falling back to the proof-of-work challenge.');
    }
}
