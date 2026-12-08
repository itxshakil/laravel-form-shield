<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Http;

use Illuminate\Container\Container;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Request;
use Itxshakil\FormShield\Agents\SignatureVerifier;
use Itxshakil\FormShield\Agents\VerifiedAgent;
use Itxshakil\FormShield\Edge\EdgeHeaders;
use Itxshakil\FormShield\Support\Value;
use Throwable;

/**
 * The few request facts the header-consistency signal reads, captured when a
 * submission is built from a live request. A submission rebuilt later (a
 * re-score, one built from an array) has none, so nothing is judged on
 * headers it never saw.
 *
 * Only these headers are kept, and never stored. The edge headers named in
 * `edge.*` are kept only when the request came from the edge (a trusted
 * proxy that sent `edge.secret`, see EdgeHeaders::trusted()): from anyone
 * else they are the client's own words. The secret itself is never kept.
 *
 * With `agents.enabled` on, the request's Web Bot Auth signature is verified
 * here, once per request, since the signature covers the request itself. A
 * verifier that throws (its cache is down, say) fails open: the request
 * reads as unsigned, and the error is kept for the inspector to record.
 */
final class RequestContext
{
    private const HEADERS = ['accept-language', 'origin', 'sec-ch-ua', 'sec-fetch-mode', 'sec-fetch-site'];

    /** The request attribute that holds the verification result, so it runs once per request. */
    private const AGENT_ATTRIBUTE = 'form-shield.agent';

    /** Hosts browsers treat as secure over plain HTTP. */
    private const LOOPBACK = ['localhost', '127.0.0.1', '[::1]', '::1'];

    /**
     * @param  string  $origin  The request's own scheme, host and port, as an Origin header spells it.
     * @param  bool  $secure  Whether the browser sees a secure origin: HTTPS or a loopback host.
     * @param  bool  $form  Whether the body is an HTML form POST (urlencoded or multipart).
     * @param  array<string, string>  $headers  Lowercase names.
     * @param  VerifiedAgent|null  $agent  The agent whose Web Bot Auth signature verified.
     * @param  Throwable|null  $agentFailure  What the verifier threw, when it failed.
     */
    public function __construct(
        public readonly string $origin,
        public readonly bool $secure,
        public readonly bool $form,
        private readonly array $headers,
        public readonly ?VerifiedAgent $agent = null,
        public readonly ?Throwable $agentFailure = null,
    ) {}

    public static function fromRequest(Request $request): self
    {
        $headers = [];

        $names = self::HEADERS;

        // Only a trusted proxy can be the edge; asked first, so a bare unit test needs no config.
        if ($request->isFromTrustedProxy() && EdgeHeaders::trusted($request, $config = app(Config::class))) {
            $names = [...$names, ...EdgeHeaders::configured($config)];
        }

        foreach ($names as $name) {
            $value = $request->headers->get($name);

            if (is_string($value)) {
                $headers[$name] = $value;
            }
        }

        return new self(
            $request->getSchemeAndHttpHost(),
            $request->isSecure() || in_array(strtolower($request->getHost()), self::LOOPBACK, true),
            $request->getRealMethod() === 'POST' && $request->getContentTypeFormat() === 'form',
            $headers,
            ...self::verify($request),
        );
    }

    /**
     * Verify the request's agent signature once, when agents are enabled.
     *
     * @return array{agent: VerifiedAgent|null, agentFailure: Throwable|null}
     */
    private static function verify(Request $request): array
    {
        $container = Container::getInstance();

        // Outside an app (a bare unit test) there is nothing to verify with.
        if (! $container->bound('config') || ! Value::bool($container->make(Config::class)->get('form-shield.agents.enabled'))) {
            return ['agent' => null, 'agentFailure' => null];
        }

        $memo = $request->attributes->get(self::AGENT_ATTRIBUTE);

        if (is_array($memo)) {
            return [
                'agent' => ($memo['agent'] ?? null) instanceof VerifiedAgent ? $memo['agent'] : null,
                'agentFailure' => ($memo['agentFailure'] ?? null) instanceof Throwable ? $memo['agentFailure'] : null,
            ];
        }

        try {
            $result = ['agent' => $container->make(SignatureVerifier::class)->verify($request), 'agentFailure' => null];
        } catch (Throwable $e) {
            report($e);
            $result = ['agent' => null, 'agentFailure' => $e];
        }

        $request->attributes->set(self::AGENT_ATTRIBUTE, $result);

        return $result;
    }

    /** The trimmed header value, or null when it is absent or blank. */
    public function header(string $name): ?string
    {
        $value = trim($this->headers[strtolower($name)] ?? '');

        return $value === '' ? null : $value;
    }
}
