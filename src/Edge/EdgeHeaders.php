<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Edge;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Request;
use Itxshakil\FormShield\Support\Value;

/**
 * The header names the edge adapters read, from `edge.*` in the config. A name
 * left at null leaves its adapter inactive.
 *
 * Edge headers are read only from a request that came from the edge: through
 * a trusted proxy, and carrying `edge.secret` in the `edge.secret_header`
 * header, which the edge adds. A trusted address alone is not enough: cloud
 * egress ranges are shared, and under trustProxies('*') every client is
 * trusted. With no secret configured, no edge header is read.
 */
final class EdgeHeaders
{
    private const PROVIDERS = ['cloudflare', 'vercel'];

    /** Whether the request came from the edge: a trusted proxy that sent the shared secret. */
    public static function trusted(Request $request, Config $config): bool
    {
        $name = self::secretHeader($config);
        $secret = Value::string($config->get('form-shield.edge.secret'));

        if ($name === null || $secret === '' || ! $request->isFromTrustedProxy()) {
            return false;
        }

        $sent = $request->headers->get($name);

        return is_string($sent) && hash_equals($secret, $sent);
    }

    /** The lowercase name of the header that carries the edge secret, or null when unset. */
    public static function secretHeader(Config $config): ?string
    {
        $name = strtolower(trim(Value::string($config->get('form-shield.edge.secret_header'))));

        return $name === '' ? null : $name;
    }

    /** @return list<string> Lowercase names of every header an active adapter reads. */
    public static function configured(Config $config): array
    {
        $names = [];

        foreach (self::PROVIDERS as $provider) {
            foreach (Value::map($config->get('form-shield.edge.'.$provider)) as $name) {
                if (is_string($name) && trim($name) !== '') {
                    $names[] = strtolower(trim($name));
                }
            }
        }

        return array_values(array_unique($names));
    }

    /** A header value as an identity: lowercase `[a-z0-9-]`, at most 40 characters, or 'unknown' when nothing is left. */
    public static function slug(?string $value): string
    {
        $slug = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower((string) $value)), '-');

        return $slug === '' ? 'unknown' : rtrim(substr($slug, 0, 40), '-');
    }
}
