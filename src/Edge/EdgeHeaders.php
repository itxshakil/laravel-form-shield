<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Edge;

use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Support\Value;

/**
 * The header names the edge adapters read, from `edge.*` in the config. A name
 * left at null leaves its adapter inactive.
 */
final class EdgeHeaders
{
    /** @return list<string> Lowercase names of every header an active adapter reads. */
    public static function configured(Config $config): array
    {
        $names = [];

        foreach (['cloudflare', 'vercel'] as $provider) {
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
