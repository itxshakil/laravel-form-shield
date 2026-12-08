<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use Illuminate\Http\Request;
use Itxshakil\FormShield\Agents\StructuredFields\InnerList;
use Itxshakil\FormShield\Agents\StructuredFields\Item;
use Itxshakil\FormShield\Agents\StructuredFields\Parser;
use Symfony\Component\HttpFoundation\Exception\SuspiciousOperationException;

/**
 * Rebuilds the RFC 9421 signature base (section 2.5) of a request, from the
 * covered components and parameters of one Signature-Input member.
 *
 * The request is read as received. Scheme and host honour trusted proxies,
 * as Laravel's Request does; the path and query are the raw request target,
 * never re-encoded or re-ordered, and a fragment is never part of it.
 *
 * Supported components: `@method`, `@target-uri`, `@authority`, `@scheme`,
 * `@request-target`, `@path`, `@query`, and header fields, with the `key`
 * parameter for a dictionary member. Anything else (`@query-param`,
 * `@status`, the `sf`, `bs`, `req` and `tr` parameters) makes the base
 * unbuildable, and so the signature unverifiable.
 *
 * @internal
 */
final class SignatureBase
{
    /** The base, or null when a component is missing, repeated or not supported. */
    public static function build(Request $request, InnerList $signature): ?string
    {
        $lines = [];

        foreach ($signature->items as $component) {
            $identifier = $component->serialize();

            if (array_key_exists($identifier, $lines)) {
                return null;
            }

            $value = self::value($request, $component);

            if ($value === null) {
                return null;
            }

            $lines[$identifier] = $identifier.': '.$value;
        }

        $lines[] = '"@signature-params": '.$signature->serialize();

        return implode("\n", $lines);
    }

    private static function value(Request $request, Item $component): ?string
    {
        $name = $component->value;

        if (! is_string($name) || $name === '' || $name !== strtolower($name)) {
            return null;
        }

        if (str_starts_with($name, '@')) {
            return $component->params === [] ? self::derived($request, $name) : null;
        }

        return self::field($request, $name, $component->params);
    }

    private static function derived(Request $request, string $name): ?string
    {
        if (in_array($name, ['@authority', '@target-uri', '@scheme'], true)) {
            try {
                $authority = strtolower($request->getHttpHost());
            } catch (SuspiciousOperationException) {
                return null;
            }

            $scheme = strtolower($request->getScheme());

            return match ($name) {
                '@authority' => $authority,
                '@scheme' => $scheme,
                default => $scheme.'://'.$authority.self::requestTarget($request),
            };
        }

        $target = self::requestTarget($request);
        $query = strpos($target, '?');
        $path = $query === false ? $target : substr($target, 0, $query);

        return match ($name) {
            '@method' => $request->getRealMethod(),
            '@request-target' => $target,
            '@path' => $path,
            '@query' => $query === false ? '?' : substr($target, $query),
            default => null,
        };
    }

    /** The path and query as received, without a fragment. */
    private static function requestTarget(Request $request): string
    {
        $uri = $request->getRequestUri();
        $fragment = strpos($uri, '#');

        if ($fragment !== false) {
            $uri = substr($uri, 0, $fragment);
        }

        return str_starts_with($uri, '/') ? $uri : '/'.$uri;
    }

    /**
     * A header field's value: its lines trimmed and joined with ", ", or the
     * re-serialized dictionary member named by `key`.
     *
     * @param  array<string, mixed>  $params
     */
    private static function field(Request $request, string $name, array $params): ?string
    {
        if (preg_match('/^[a-z0-9!#$%&\'*+.^_`|~-]+$/', $name) !== 1 || array_diff_key($params, ['key' => true]) !== []) {
            return null;
        }

        $lines = $request->headers->all($name);

        if ($lines === []) {
            return null;
        }

        $value = implode(', ', array_map(static fn (?string $line): string => trim((string) $line, " \t"), $lines));

        if (strpbrk($value, "\r\n") !== false) {
            return null;
        }

        if (! array_key_exists('key', $params)) {
            return $value;
        }

        if (! is_string($params['key'])) {
            return null;
        }

        $member = (Parser::dictionary($value) ?? [])[$params['key']] ?? null;

        return $member?->serialize();
    }
}
