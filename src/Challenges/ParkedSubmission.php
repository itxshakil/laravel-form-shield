<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository as Cache;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Http\Request;
use Illuminate\Routing\Route;
use Illuminate\Support\Arr;
use Illuminate\Support\Str;
use Itxshakil\FormShield\Edge\EdgeHeaders;
use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\CacheStore;
use Itxshakil\FormShield\Support\Value;
use Symfony\Component\HttpFoundation\HeaderUtils;

/**
 * A challenged submission, held while the visitor solves the challenge.
 *
 * It is stored encrypted in the cache for `challenge.park_seconds`, and taken
 * out exactly once to be replayed. Uploaded files can't be held, so a parked
 * upload only remembers that it had files: the visitor submits it again.
 *
 * It also keeps a hash of the input that was scored (see
 * SolvedChallenges::inputHash()), which binds the pass a solved Livewire or
 * upload challenge earns to that same input.
 *
 * @internal
 */
final readonly class ParkedSubmission
{
    /** The request headers kept for the replay. Nothing that authenticates. */
    public const HEADERS = ['Accept', 'Content-Type', 'X-Inertia', 'X-Livewire', 'Accept-Language', 'User-Agent', 'Referer'];

    /** Headers the live request passes to the replay: the CSRF token and the browser's own origin report. */
    private const LIVE_HEADERS = ['X-CSRF-TOKEN', 'X-XSRF-TOKEN', 'Sec-Fetch-Site'];

    /**
     * Forwarding headers passed as they came, only from a trusted proxy. The
     * address is never among them: the replay gets the one the live request
     * resolved (see toRequest()).
     */
    private const FORWARDED_HEADERS = ['X-Forwarded-Host', 'X-Forwarded-Port', 'X-Forwarded-Proto', 'X-Forwarded-Prefix'];

    /**
     * @param  array<array-key, mixed>  $input  Without the shield fields and files.
     * @param  array<string, string>  $headers
     */
    public function __construct(
        public string $id,
        public string $method,
        public string $url,
        public ?string $routeName,
        public array $input,
        public array $headers,
        public ?string $sessionId,
        public string $policy,
        public bool $filesPresent,
        public string $inputHash = '',
    ) {}

    /**
     * Park the request and return its id.
     *
     * @param  array<array-key, mixed>|null  $scored  The input that was scored, when it isn't the request body (Livewire).
     */
    public static function park(Request $request, string $policy, ?array $scored = null): string
    {
        $id = Str::random(40);
        $headers = [];

        foreach (self::HEADERS as $name) {
            $value = $request->headers->get($name);

            // Livewire sends X-Livewire with an empty value: keep presence too.
            if (is_string($value)) {
                $headers[$name] = $value;
            }
        }

        $route = $request->route();
        // A Livewire component re-runs its own action from its own state, so
        // its update payload (the component snapshot) isn't worth holding.
        $livewire = isset($headers['X-Livewire']);

        $payload = [
            'method' => $request->getRealMethod(),
            'url' => $request->fullUrl(),
            'route' => $route instanceof Route ? $route->getName() : null,
            // The body only: a query string travels in the URL. Files are never in it.
            'input' => $livewire ? [] : Arr::except(
                SolvedChallenges::body($request),
                [...array_values(app(FormShield::class)->fieldNames()), ...array_values(app(FormShield::class)->fieldNames($policy))],
            ),
            'input_hash' => app(SolvedChallenges::class)->inputHash($scored ?? SolvedChallenges::body($request), $policy),
            'headers' => $headers,
            'session' => $request->hasSession() ? $request->session()->getId() : null,
            'policy' => $policy,
            'files_present' => $request->allFiles() !== [],
        ];

        self::cache()->put(self::key($id), app(Encrypter::class)->encrypt($payload), self::ttl());

        return $id;
    }

    /** The parked submission, left in place. */
    public static function find(string $id): ?self
    {
        return self::decode($id, self::cache()->get(self::key($id)));
    }

    /** The parked submission, removed so it can be replayed only once. */
    public static function pull(string $id): ?self
    {
        return self::decode($id, self::cache()->pull(self::key($id)));
    }

    /** Whether it came from a Livewire component, which re-runs its own action instead of being replayed. */
    public function isLivewire(): bool
    {
        return isset($this->headers['X-Livewire']);
    }

    /** Whether the client sent JSON, so the replay must carry a JSON body. */
    public function isJson(): bool
    {
        return Str::contains($this->headers['Content-Type'] ?? '', ['/json', '+json']);
    }

    /**
     * The original request, rebuilt for the HTTP kernel.
     *
     * It travels with the live request's client details (cookies, CSRF
     * headers, and the client address the live request resolved, with the
     * forwarding headers of a trusted proxy), so the route's own middleware
     * sees the same visitor: the session, the CSRF check, the rate caps and
     * bans apply as they would have.
     */
    public function toRequest(Request $live): Request
    {
        $server = array_filter(
            $live->server->all(),
            static fn (string $key): bool => ! str_starts_with($key, 'HTTP_') && $key !== 'CONTENT_TYPE' && $key !== 'CONTENT_LENGTH',
            ARRAY_FILTER_USE_KEY,
        );

        foreach ($this->headers as $name => $value) {
            $server[self::serverKey($name)] = $value;
        }

        $proxied = $live->isFromTrustedProxy();
        $config = app(Config::class);

        // The edge headers (bot score and the like) travel like the forwarding
        // headers: only from a trusted proxy, as they came, with the edge's
        // secret, so the replay is judged as the edge request it was.
        $passed = $proxied
            ? [...self::LIVE_HEADERS, ...self::FORWARDED_HEADERS, ...EdgeHeaders::configured($config), ...array_filter([EdgeHeaders::secretHeader($config)])]
            : self::LIVE_HEADERS;

        foreach ($passed as $name) {
            $value = $live->headers->get($name);

            if (is_string($value) && $value !== '') {
                $server[self::serverKey($name)] = $value;
            }
        }

        $ip = $live->ip();

        if (is_string($ip) && $ip !== '') {
            // Behind a trusted proxy the replay comes from that proxy again, and
            // names only the address the live request resolved: a client's own
            // leftmost X-Forwarded-For or Forwarded entry never reaches it, even
            // when every proxy is trusted. Without one, the address is the client's.
            if (! $proxied) {
                $server['REMOTE_ADDR'] = $ip;
            } else {
                $forwarded = $live->headers->get('Forwarded');

                if (is_string($forwarded) && $forwarded !== '') {
                    $server['HTTP_FORWARDED'] = self::forwarded($forwarded, $ip);
                }

                // Both are written when both came, so a proxy trusted for both
                // sees them agree.
                if (! isset($server['HTTP_FORWARDED']) || $live->headers->has('X-Forwarded-For')) {
                    $server['HTTP_X_FORWARDED_FOR'] = $ip;
                }
            }
        }

        $json = $this->isJson();

        return Request::create(
            $this->url,
            $this->method,
            $json ? [] : $this->input,
            $live->cookies->all(),
            [],
            $server,
            $json ? (string) json_encode($this->input) : null,
        );
    }

    /** The page the visitor came from, for a "back to the form" link. Only same-host http(s) URLs. */
    public function referer(Request $live): ?string
    {
        $referer = $this->headers['Referer'] ?? '';
        $scheme = parse_url($referer, PHP_URL_SCHEME);

        return in_array($scheme, ['http', 'https'], true) && parse_url($referer, PHP_URL_HOST) === $live->getHost() ? $referer : null;
    }

    /**
     * An RFC 7239 `Forwarded` header naming only the resolved client address,
     * with the first `proto` and `host` the live header carried, as they came.
     */
    private static function forwarded(string $header, string $ip): string
    {
        $for = '"'.(str_contains($ip, ':') ? '['.$ip.']' : $ip).'"';
        $extra = [];

        foreach (HeaderUtils::split($header, ',;=') as $element) {
            foreach (is_array($element) ? $element : [] as $pair) {
                $name = is_array($pair) && is_string($pair[0] ?? null) ? strtolower($pair[0]) : '';
                $value = is_array($pair) ? ($pair[1] ?? null) : null;

                if (in_array($name, ['proto', 'host'], true) && is_string($value) && ! isset($extra[$name])) {
                    $extra[$name] = $name.'="'.addcslashes($value, '"\\').'"';
                }
            }
        }

        return implode(';', ['for='.$for, ...array_values($extra)]);
    }

    private static function serverKey(string $header): string
    {
        return $header === 'Content-Type' ? 'CONTENT_TYPE' : 'HTTP_'.strtoupper(str_replace('-', '_', $header));
    }

    private static function decode(string $id, mixed $stored): ?self
    {
        if (! is_string($stored)) {
            return null;
        }

        try {
            $data = Value::map(app(Encrypter::class)->decrypt($stored));
        } catch (DecryptException) {
            // Written under a key that has since rotated: it can't be replayed.
            return null;
        }

        $headers = [];

        foreach (Value::map($data['headers'] ?? null) as $name => $value) {
            if (is_string($value)) {
                $headers[(string) $name] = $value;
            }
        }

        $route = Value::string($data['route'] ?? null);
        $session = Value::string($data['session'] ?? null);

        return new self(
            $id,
            Value::string($data['method'] ?? null, 'POST'),
            Value::string($data['url'] ?? null),
            $route === '' ? null : $route,
            Value::map($data['input'] ?? null),
            $headers,
            $session === '' ? null : $session,
            Value::string($data['policy'] ?? null, 'default'),
            ($data['files_present'] ?? false) === true,
            Value::string($data['input_hash'] ?? null),
        );
    }

    private static function key(string $id): string
    {
        return CacheKey::make('parked', hash('sha256', $id));
    }

    private static function ttl(): int
    {
        return max(1, Value::int(app(Config::class)->get('form-shield.challenge.park_seconds'), 600));
    }

    private static function cache(): Cache
    {
        return CacheStore::resolve(app(CacheFactory::class), app(Config::class));
    }
}
