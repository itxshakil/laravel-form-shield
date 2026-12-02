<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Request;
use Itxshakil\FormShield\Support\Value;

/**
 * The hosts this app answers for, which a Web Bot Auth signature must have
 * been made for. A signature binds `@authority` (or `@target-uri`) to the
 * host the agent visited; one made while visiting another site and relayed
 * here must not verify.
 *
 * The first source that is set wins:
 *
 *   1. `agents.hosts`: host names, matched exactly, case-insensitively.
 *   2. The trusted host patterns (Laravel's TrustHosts middleware, or
 *      `Request::setTrustedHosts()`), as regular expressions.
 *   3. The host of `app.url`.
 *
 * With none, no host is the app's, so every request reads as unsigned.
 *
 * @internal
 */
final readonly class AppHosts
{
    public const string CONFIG = 'agents.hosts';

    public const string TRUSTED_HOSTS = 'trusted hosts';

    public const string APP_URL = 'app.url';

    /**
     * @param  string  $source  One of CONFIG, TRUSTED_HOSTS and APP_URL.
     * @param  list<string>  $hosts  Normalised host names, for CONFIG and APP_URL.
     * @param  list<string>  $patterns  Regular expressions, for TRUSTED_HOSTS.
     */
    private function __construct(
        public string $source,
        public array $hosts,
        private array $patterns = [],
    ) {}

    /** The app's hosts, or null when no source names any. */
    public static function resolve(Config $config): ?self
    {
        $configured = array_values(array_unique(array_filter(array_map(self::normalise(...), Value::strings($config->get('form-shield.agents.hosts'))))));

        if ($configured !== []) {
            return new self(self::CONFIG, $configured);
        }

        $patterns = Request::getTrustedHosts();

        if ($patterns !== []) {
            return new self(self::TRUSTED_HOSTS, [], array_values($patterns));
        }

        $url = Value::string($config->get('app.url'));
        $host = self::normalise((string) parse_url($url, PHP_URL_HOST));

        return $host === '' ? null : new self(self::APP_URL, [$host]);
    }

    /** Whether a request host (without its port) is one of the app's. */
    public function matches(string $host): bool
    {
        $host = self::normalise($host);

        if ($host === '') {
            return false;
        }

        if ($this->source !== self::TRUSTED_HOSTS) {
            return in_array($host, $this->hosts, true);
        }

        foreach ($this->patterns as $pattern) {
            if (preg_match($pattern, $host) === 1) {
                return true;
            }
        }

        return false;
    }

    /** Whether the only host is a local one (localhost or an IP address), which no agent visits. */
    public function isLocal(): bool
    {
        foreach ($this->hosts as $host) {
            $literal = str_starts_with($host, '[') ? substr($host, 1, -1) : $host;

            if ($host !== 'localhost' && ! str_ends_with($host, '.localhost') && filter_var($literal, FILTER_VALIDATE_IP) === false) {
                return false;
            }
        }

        return $this->hosts !== [];
    }

    private static function normalise(string $host): string
    {
        return strtolower(rtrim(trim($host), '.'));
    }
}
