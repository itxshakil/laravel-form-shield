<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Handler\CurlHandler;
use GuzzleHttp\HandlerStack;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Cache\Repository;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Contracts\HostResolver;
use Itxshakil\FormShield\Jobs\WarmKeyDirectory;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\CacheStore;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;
use JsonException;
use Psr\Http\Message\ResponseInterface;
use RuntimeException;

/**
 * The Ed25519 keys a Web Bot Auth agent publishes at its Signature-Agent
 * URL: that URL itself when it has a path, else
 * `<origin>/.well-known/http-message-signatures-directory`. The query and
 * fragment are dropped, so one key set has one URL.
 *
 * The request names the URL, so the fetch is treated as hostile:
 *
 *   - Off unless `agents.enabled`; with `agents.origins` set, only URLs on
 *     those origins.
 *   - HTTPS on port 443 only, no user info.
 *   - The host is resolved first, and every address must be public. The
 *     fetch is pinned to the checked address (CURLOPT_RESOLVE), so a DNS
 *     answer can't change between the check and the connection, and no
 *     proxy is used, so nothing else resolves the host. The pin needs
 *     Guzzle's cURL handler: without ext-curl nothing is fetched.
 *   - No redirects, a 3 second timeout, and a 64 KB cap enforced as the
 *     body streams in.
 *   - Only a 200 with the directory media type and a JWKS of at most 32
 *     keys is read (application/json too, on the well-known path only); only OKP Ed25519 signing keys are
 *     kept, indexed by their RFC 7638 thumbprint. A `kid` is never trusted:
 *     one that is not the thumbprint drops the key.
 *
 * keys() never fetches. It reads the cache; on a miss it queues one warm-up
 * job per URL (deduplicated by a lock that lasts as long as a failure is
 * cached) and returns no keys, so the request is treated as unsigned.
 * Fetched keys are fresh for an hour, then served stale for up to a day
 * while a warm-up refreshes them. A failure is cached for five minutes,
 * without evicting keys already cached. At most `agents.max_warmups_per_hour`
 * warm-ups are queued per hour, across all URLs: past that, the request is
 * unsigned.
 *
 * The directory's own response signature (tag
 * `http-message-signatures-directory`) is not checked.
 */
final class KeyDirectory
{
    public const string PATH = '/.well-known/http-message-signatures-directory';

    public const string MEDIA_TYPE = 'application/http-message-signatures-directory+json';

    private const int FRESH_SECONDS = 3600;

    private const int STALE_SECONDS = 86400;

    private const int FAILURE_TTL_SECONDS = 300;

    private const int TIMEOUT_SECONDS = 3;

    private const int MAX_BYTES = 65536;

    private const int MAX_KEYS = 32;

    private const int MAX_URI_LENGTH = 2048;

    /** An RFC 3986 path-abempty: unreserved, sub-delims, ':', '@' and percent-encodings. */
    private const string PATH_PATTERN = '~^(?:/(?:[A-Za-z0-9\-._\~!$&\'()*+,;=:@]|%[0-9A-Fa-f]{2})*)+$~';

    private readonly bool $curl;

    /** @param  bool|null  $curl  Whether ext-curl is loaded; null asks PHP. */
    public function __construct(
        private readonly CacheFactory $cache,
        private readonly Config $config,
        private readonly HostResolver $resolver,
        private readonly ClientInterface $http,
        ?bool $curl = null,
    ) {
        $this->curl = $curl ?? extension_loaded('curl');
    }

    /**
     * The HTTP client for directory fetches: Guzzle on its cURL handler,
     * chosen explicitly, since the stream handler would ignore the cURL
     * options and so the DNS pin. Without ext-curl the client is never used:
     * fetch() refuses first.
     */
    public static function client(): ClientInterface
    {
        return extension_loaded('curl') ? new Client(['handler' => HandlerStack::create(new CurlHandler)]) : new Client;
    }

    /** Whether directories can be fetched safely: ext-curl is loaded, so the DNS pin holds. form-shield:doctor reports it. */
    public function canFetch(): bool
    {
        return $this->curl;
    }

    /**
     * The `https://host` origin of an agent URL, or null when it is not an
     * HTTPS URL on the default port with a valid host and no user info.
     */
    public static function origin(string $uri): ?string
    {
        if (strlen($uri) > self::MAX_URI_LENGTH) {
            return null;
        }

        $parts = parse_url($uri);

        if ($parts === false
            || strtolower($parts['scheme'] ?? '') !== 'https'
            || isset($parts['user']) || isset($parts['pass'])
            || (isset($parts['port']) && $parts['port'] !== 443)) {
            return null;
        }

        $host = strtolower(rtrim($parts['host'] ?? '', '.'));

        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            return filter_var(substr($host, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? null : 'https://'.$host;
        }

        if ($host === '' || filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false) {
            return null;
        }

        // A numeric last label (127.1, 0x7f.1) is an IPv4 address to cURL and
        // browsers: it would bypass the DNS pin. A real IPv4 literal is fine.
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false && preg_match('/(?:^|\.)(?:0x[0-9a-f]*|[0-9]+)$/', $host) === 1) {
            return null;
        }

        return 'https://'.$host;
    }

    /**
     * The directory URL of an agent URL: the URL itself, without query and
     * fragment, when it has a path; else the origin's well-known URL. Null
     * when the origin is refused or the path is not a valid URI path.
     */
    public static function url(string $uri): ?string
    {
        $origin = self::origin($uri);

        if ($origin === null) {
            return null;
        }

        $path = parse_url($uri, PHP_URL_PATH) ?? '';

        if ($path === '' || $path === '/') {
            return $origin.self::PATH;
        }

        return is_string($path) && preg_match(self::PATH_PATTERN, $path) === 1 ? $origin.$path : null;
    }

    /**
     * The agent identity a directory URL vouches for: the host alone for the
     * well-known path, else the host and the path, such as
     * `agent.example/keys.json`. The host is lowercase; the path is kept as
     * sent, since another path on the same host may belong to someone else.
     * Null when the URL is refused.
     */
    public static function identity(string $uri): ?string
    {
        $url = self::url($uri);

        if ($url === null) {
            return null;
        }

        $host = substr((string) self::origin($url), strlen('https://'));
        $path = substr($url, strlen('https://'.$host));

        return $path === self::PATH ? $host : $host.$path;
    }

    /**
     * The cached keys at an agent's directory URL, by thumbprint. On a cold
     * cache, queues the fetch and returns none; on a stale one, queues a
     * refresh and returns the stale keys.
     *
     * @return array<string, non-empty-string> Raw 32-byte Ed25519 public keys.
     */
    public function keys(string $agent): array
    {
        $url = $this->allowedUrl($agent);

        if ($url === null) {
            return [];
        }

        $cached = $this->store()->get($this->cacheKey($url));

        if ($cached === null) {
            $this->warm($url);

            return [];
        }

        if (! is_array($cached)) {
            return [];
        }

        if (Carbon::now()->getTimestamp() - Value::int($cached['fetched_at'] ?? null) >= self::FRESH_SECONDS) {
            $this->warm($url);
        }

        $keys = [];

        foreach (Value::map($cached['keys'] ?? null) as $id => $x) {
            $key = is_string($x) ? base64_decode(strtr($x, '-_', '+/'), true) : false;

            if ($key !== false && strlen($key) === SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                $keys[$id] = $key;
            }
        }

        return $keys;
    }

    /** Fetches an agent's directory and caches the outcome. Runs in the warm-up job. */
    public function refresh(string $agent): void
    {
        $url = $this->allowedUrl($agent);

        if ($url === null) {
            return;
        }

        $keys = $this->fetch($url);
        $store = $this->store();
        $cacheKey = $this->cacheKey($url);

        if ($keys !== null) {
            $store->put($cacheKey, ['fetched_at' => Carbon::now()->getTimestamp(), 'keys' => $keys], self::FRESH_SECONDS + self::STALE_SECONDS);

            return;
        }

        // A failed fetch is no evidence against keys already held.
        if (! is_array($store->get($cacheKey))) {
            $store->put($cacheKey, false, self::FAILURE_TTL_SECONDS);
        }
    }

    private function allowedUrl(string $agent): ?string
    {
        if (! Value::bool($this->config->get('form-shield.agents.enabled'))) {
            return null;
        }

        $url = self::url($agent);

        if ($url === null) {
            return null;
        }

        $allowed = array_filter(array_map(self::origin(...), Value::strings($this->config->get('form-shield.agents.origins'))));

        return $allowed === [] || in_array(self::origin($url), $allowed, true) ? $url : null;
    }

    private function warm(string $url): void
    {
        $store = $this->store();
        $lock = $this->cacheKey($url).':warming';

        if (! $store->add($lock, true, self::FAILURE_TTL_SECONDS)) {
            return;
        }

        // A fresh, well-formed signature can name any URL: cap the warm-ups across all of them.
        $counter = CacheKey::make('agent-keys-warmups', (string) intdiv(Carbon::now()->getTimestamp(), 3600));
        $store->add($counter, 0, 3600);

        if (Value::int($store->increment($counter)) > max(0, Value::int($this->config->get('form-shield.agents.max_warmups_per_hour'), 60))) {
            $store->forget($lock);
            Log::debug(sprintf('Form Shield skipped fetching the agent key directory %s: agents.max_warmups_per_hour is reached.', $url));

            return;
        }

        // On the sync queue a dispatch would fetch inside the request.
        $connection = Value::string($this->config->get('queue.default'));

        if (Value::string($this->config->get('queue.connections.'.$connection.'.driver')) === 'sync') {
            WarmKeyDirectory::dispatchAfterResponse($url);

            return;
        }

        WarmKeyDirectory::dispatch($url);
    }

    /** @return array<string, string>|null Each key's base64url `x` by thumbprint, or null on any failure. */
    private function fetch(string $url): ?array
    {
        // Checked first: without ext-curl the CURLOPT_* constants don't exist, and no handler pins the address.
        if (! $this->curl) {
            return $this->failed($url, 'ext-curl is not loaded, so the checked address cannot be pinned');
        }

        $host = substr((string) self::origin($url), strlen('https://'));
        $literal = str_starts_with($host, '[') ? substr($host, 1, -1) : $host;
        $isLiteral = filter_var($literal, FILTER_VALIDATE_IP) !== false;
        $addresses = $isLiteral ? [$literal] : $this->resolver->addresses($host);

        if ($addresses === []) {
            return $this->failed($url, 'the host did not resolve');
        }

        foreach ($addresses as $address) {
            if (! PublicAddress::check($address)) {
                return $this->failed($url, 'the host resolves to a non-public address');
            }
        }

        $sink = new LimitedSink(self::MAX_BYTES);

        try {
            $response = $this->http->request('GET', $url, [
                'allow_redirects' => false,
                'http_errors' => false,
                'timeout' => self::TIMEOUT_SECONDS,
                'connect_timeout' => self::TIMEOUT_SECONDS,
                'proxy' => ['no' => ['*']],
                'headers' => ['Accept' => self::MEDIA_TYPE],
                'sink' => $sink,
                'on_headers' => static function (ResponseInterface $response): void {
                    $length = $response->getHeaderLine('Content-Length');

                    if ($length !== '' && (! ctype_digit($length) || (int) $length > self::MAX_BYTES)) {
                        throw new RuntimeException('The directory is larger than 64 KB.');
                    }
                },
                'curl' => $this->curl($isLiteral ? null : $host, $addresses[0]),
            ]);
        } catch (GuzzleException $e) {
            return $this->failed($url, $e->getMessage());
        }

        if ($sink->exceeded()) {
            return $this->failed($url, 'the directory is larger than 64 KB');
        }

        if ($response->getStatusCode() !== 200) {
            return $this->failed($url, 'status '.$response->getStatusCode());
        }

        $type = strtolower(trim(explode(';', $response->getHeaderLine('Content-Type'))[0]));

        // Any file host serves application/json, so off the well-known path
        // only the directory's own media type says the file is a key set.
        $wellKnown = parse_url($url, PHP_URL_PATH) === self::PATH;

        if ($type !== self::MEDIA_TYPE && ($type !== 'application/json' || ! $wellKnown)) {
            return $this->failed($url, 'media type '.$type);
        }

        return $this->parse((string) $sink) ?? $this->failed($url, 'not a JWKS');
    }

    /**
     * cURL options: a host name is pinned to the address that was checked
     * (an IP literal needs no lookup), and no proxy reads the environment.
     *
     * @return array<int, mixed>
     */
    private function curl(?string $host, string $address): array
    {
        $pin = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? $address : '['.$address.']';
        $curl = $host === null ? [] : [CURLOPT_RESOLVE => [$host.':443:'.$pin]];

        // Guzzle 7 leaves cURL to read proxy variables from the environment.
        if (Value::int(constant(ClientInterface::class.'::MAJOR_VERSION')) < 8) {
            $curl[CURLOPT_NOPROXY] = '*';
        }

        return $curl;
    }

    /** @return array<string, string>|null */
    private function parse(string $body): ?array
    {
        try {
            $jwks = json_decode($body, true, 8, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        if (! is_array($jwks) || ! is_array($jwks['keys'] ?? null) || ! array_is_list($jwks['keys']) || count($jwks['keys']) > self::MAX_KEYS) {
            return null;
        }

        $keys = [];

        foreach ($jwks['keys'] as $jwk) {
            $key = is_array($jwk) ? self::ed25519($jwk) : null;

            if ($key !== null) {
                $keys[self::thumbprint($key)] = self::base64url($key);
            }
        }

        return $keys;
    }

    /**
     * The raw public key of an OKP Ed25519 signing JWK (RFC 8037), or null.
     *
     * @param  array<mixed>  $jwk
     */
    private static function ed25519(array $jwk): ?string
    {
        $x = $jwk['x'] ?? null;

        if (($jwk['kty'] ?? null) !== 'OKP' || ($jwk['crv'] ?? null) !== 'Ed25519' || ! is_string($x)
            || array_key_exists('d', $jwk)
            || (array_key_exists('use', $jwk) && $jwk['use'] !== 'sig')
            || (array_key_exists('alg', $jwk) && $jwk['alg'] !== 'EdDSA' && $jwk['alg'] !== 'Ed25519')) {
            return null;
        }

        $key = base64_decode(strtr($x, '-_', '+/'), true);

        // Canonical unpadded base64url of exactly 32 bytes, so the thumbprint is the signer's.
        if ($key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES || self::base64url($key) !== $x) {
            return null;
        }

        if (array_key_exists('kid', $jwk) && $jwk['kid'] !== self::thumbprint($key)) {
            return null;
        }

        return $key;
    }

    /** The RFC 7638 SHA-256 thumbprint of an Ed25519 key (RFC 8037 appendix A.3). */
    public static function thumbprint(string $publicKey): string
    {
        return self::base64url(hash('sha256', '{"crv":"Ed25519","kty":"OKP","x":"'.self::base64url($publicKey).'"}', true));
    }

    private static function base64url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }

    private function failed(string $url, string $why): null
    {
        Log::debug(sprintf('Form Shield could not read the agent key directory %s: %s.', $url, $why));

        return null;
    }

    private function store(): Repository
    {
        return CacheStore::resolve($this->cache, $this->config);
    }

    private function cacheKey(string $url): string
    {
        return CacheKey::make('agent-keys', Hasher::mac($url, 'agent-keys'));
    }
}
