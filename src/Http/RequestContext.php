<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Http;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Request;
use Itxshakil\FormShield\Edge\EdgeHeaders;

/**
 * The few request facts the header-consistency signal reads, captured when a
 * submission is built from a live request. A submission rebuilt later (a
 * re-score, one built from an array) has none, so nothing is judged on
 * headers it never saw.
 *
 * Only these headers are kept, and never stored. The edge headers named in
 * `edge.*` are kept only when the request came through a trusted proxy: from
 * anyone else they are the client's own words.
 */
final class RequestContext
{
    private const HEADERS = ['accept-language', 'origin', 'sec-ch-ua', 'sec-fetch-mode', 'sec-fetch-site'];

    /** Hosts browsers treat as secure over plain HTTP. */
    private const LOOPBACK = ['localhost', '127.0.0.1', '[::1]', '::1'];

    /**
     * @param  string  $origin  The request's own scheme, host and port, as an Origin header spells it.
     * @param  bool  $secure  Whether the browser sees a secure origin: HTTPS or a loopback host.
     * @param  bool  $form  Whether the body is an HTML form POST (urlencoded or multipart).
     * @param  array<string, string>  $headers  Lowercase names.
     */
    public function __construct(
        public readonly string $origin,
        public readonly bool $secure,
        public readonly bool $form,
        private readonly array $headers,
    ) {}

    public static function fromRequest(Request $request): self
    {
        $headers = [];

        $names = self::HEADERS;

        if ($request->isFromTrustedProxy()) {
            $names = [...$names, ...EdgeHeaders::configured(app(Config::class))];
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
        );
    }

    /** The trimmed header value, or null when it is absent or blank. */
    public function header(string $name): ?string
    {
        $value = trim($this->headers[strtolower($name)] ?? '');

        return $value === '' ? null : $value;
    }
}
