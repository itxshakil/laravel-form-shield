<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Config;

use Itxshakil\FormShield\Support\Value;

/**
 * Reads the 1.x per-signal settings into the v2 `signals` block.
 *
 * The v2 shape is one block per signal:
 *
 *     'signals' => ['no_js' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => []]]
 *
 * and these 1.x keys still work, mapped onto it:
 *
 *   - `weights.X`                           -> `signals.X.weight`
 *   - `allowed_scripts`                     -> `foreign_script.options.scripts` (null or [] turns it off)
 *   - `busy_network_after`                  -> `busy_network.options.after`
 *   - `email_dns_check`                     -> `no_mx.enabled`
 *   - `disposable_domains(_file)`           -> `disposable_email.options.domains` / `.file`
 *   - `content.signals`                     -> `enabled` of `excessive_links`, `link_markup`, `blocked_phrase`
 *   - `content.max_links` / `content.phrases` -> those signals' options
 *
 * A profile's `signals` key is a map in v2 but was a list in 1.x. A list names
 * the soft signals that profile runs; the others do not run for it.
 *
 * Precedence, lowest to highest: the top-level block, the top-level 1.x keys,
 * the profile's 1.x keys, the profile's block. A top-level block value counts
 * as set only when it differs from the package default, because the package
 * default block is always merged in and a 1.x key beside it must still win
 * over that default.
 *
 * @internal
 */
final class LegacyConfig
{
    private const FIELDS = ['enabled', 'weight', 'mode'];

    private const CONTENT_SIGNALS = ['excessive_links', 'link_markup', 'blocked_phrase'];

    /** The soft signals 1.x had: the names a 1.x profile `signals` list could hold. */
    public const SIGNALS = [
        'honeypot_with_js', 'no_js', 'duplicate', 'disposable_email', 'no_mx', 'foreign_script', 'no_user_agent',
        'url_in_name', 'gibberish', 'unexpected_fields', 'excessive_links', 'link_markup', 'blocked_phrase', 'busy_network',
    ];

    /** @var array<string, array<string, mixed>>|null */
    private static ?array $defaults = null;

    /**
     * @param  array<array-key, mixed>  $config  The top-level config.
     * @param  array<array-key, mixed>  $overrides  The profile's raw overrides.
     * @return array{signals: array<string, array<string, mixed>>, only: list<string>|null}
     */
    public static function resolve(array $config, array $overrides = []): array
    {
        $only = null;
        $signals = [];

        $top = $config['signals'] ?? null;

        if (is_array($top)) {
            if (array_is_list($top)) {
                $only = Value::strings($top);
            } else {
                $signals = self::block($top);
            }
        }

        $signals = self::apply($signals, self::fromLegacy($config), guarded: true);
        $signals = self::apply($signals, self::fromLegacy($overrides));

        $profile = $overrides['signals'] ?? null;

        if (is_array($profile)) {
            if (array_is_list($profile)) {
                $only = Value::strings($profile);
            } else {
                $signals = self::apply($signals, self::block($profile));
            }
        }

        return ['signals' => $signals, 'only' => $only];
    }

    /**
     * The 1.x keys of one config level, as a signal block.
     *
     * @param  array<array-key, mixed>  $config
     * @return array<string, array<string, mixed>>
     */
    public static function fromLegacy(array $config): array
    {
        $block = [];

        foreach (Value::map($config['weights'] ?? null) as $name => $weight) {
            $weight = Value::nullableInt($weight);

            if ($weight !== null) {
                self::put($block, $name, 'weight', $weight);
            }
        }

        if (array_key_exists('allowed_scripts', $config)) {
            $scripts = Value::strings($config['allowed_scripts']);

            self::put($block, 'foreign_script', 'enabled', $scripts !== []);
            self::option($block, 'foreign_script', 'scripts', $scripts);
        }

        if (array_key_exists('busy_network_after', $config)) {
            self::option($block, 'busy_network', 'after', Value::int($config['busy_network_after'], 5));
        }

        if (array_key_exists('email_dns_check', $config)) {
            self::put($block, 'no_mx', 'enabled', Value::bool($config['email_dns_check'], true));
        }

        if (array_key_exists('disposable_domains', $config)) {
            self::option($block, 'disposable_email', 'domains', Value::strings($config['disposable_domains']));
        }

        if (array_key_exists('disposable_domains_file', $config)) {
            self::option($block, 'disposable_email', 'file', $config['disposable_domains_file']);
        }

        $content = Value::map($config['content'] ?? null);

        if (array_key_exists('signals', $content)) {
            foreach (self::CONTENT_SIGNALS as $name) {
                self::put($block, $name, 'enabled', Value::bool($content['signals']));
            }
        }

        if (array_key_exists('max_links', $content)) {
            self::option($block, 'excessive_links', 'max_links', Value::int($content['max_links'], 2));
        }

        if (array_key_exists('phrases', $content)) {
            self::option($block, 'blocked_phrase', 'phrases', Value::strings($content['phrases']));
        }

        return $block;
    }

    /**
     * The settings one config level gives twice: through a 1.x key and through
     * its `signals` block. The block wins, so the 1.x key does nothing. At the
     * top level a block value counts as set only when it differs from the
     * package default, which is always merged in.
     *
     * @param  array<array-key, mixed>  $level  The top-level config, or one profile's overrides.
     * @return list<string> Paths such as `signals.no_js.weight`.
     */
    public static function doubleSet(array $level, bool $top = false): array
    {
        $block = $level['signals'] ?? null;

        if (! is_array($block) || array_is_list($block)) {
            return [];
        }

        $block = self::block($block);
        $defaults = $top ? self::defaults() : [];
        $paths = [];

        $set = static fn (mixed $value, mixed $default): bool => $value !== null && (! $top || $value !== $default);

        foreach (self::fromLegacy($level) as $name => $entry) {
            $current = $block[$name] ?? [];
            $default = $defaults[$name] ?? [];

            foreach (self::FIELDS as $field) {
                if (array_key_exists($field, $entry) && $set($current[$field] ?? null, $default[$field] ?? null)) {
                    $paths[] = sprintf('signals.%s.%s', $name, $field);
                }
            }

            $options = Value::map($current['options'] ?? null);
            $defaultOptions = Value::map($default['options'] ?? null);

            foreach (array_keys(Value::map($entry['options'] ?? null)) as $key) {
                if ($set($options[$key] ?? null, $defaultOptions[$key] ?? null)) {
                    $paths[] = sprintf('signals.%s.options.%s', $name, $key);
                }
            }
        }

        return $paths;
    }

    /** @param array<string, array<string, mixed>> $block */
    private static function put(array &$block, string $name, string $field, mixed $value): void
    {
        $entry = $block[$name] ?? [];
        $entry[$field] = $value;
        $block[$name] = $entry;
    }

    /** @param array<string, array<string, mixed>> $block */
    private static function option(array &$block, string $name, string $key, mixed $value): void
    {
        $options = Value::map(($block[$name] ?? [])['options'] ?? null);
        $options[$key] = $value;

        self::put($block, $name, 'options', $options);
    }

    /**
     * A v2 block cleaned to the known fields.
     *
     * @param  array<array-key, mixed>  $block
     * @return array<string, array<string, mixed>>
     */
    private static function block(array $block): array
    {
        $clean = [];

        foreach ($block as $name => $entry) {
            if (! is_array($entry)) {
                continue;
            }

            $name = (string) $name;
            $clean[$name] = [];

            if (array_key_exists('enabled', $entry)) {
                $clean[$name]['enabled'] = Value::bool($entry['enabled'], true);
            }

            if (array_key_exists('weight', $entry) && ($weight = Value::nullableInt($entry['weight'])) !== null) {
                $clean[$name]['weight'] = $weight;
            }

            if (array_key_exists('mode', $entry)) {
                $clean[$name]['mode'] = Value::string($entry['mode'], 'enforce');
            }

            if (is_array($entry['options'] ?? null)) {
                $clean[$name]['options'] = $entry['options'];
            }
        }

        return $clean;
    }

    /**
     * Lay one level over the signals below it, field by field. With `$guarded`,
     * a field the block below already customised away from the package default
     * keeps its value.
     *
     * @param  array<string, array<string, mixed>>  $signals
     * @param  array<string, array<string, mixed>>  $layer
     * @return array<string, array<string, mixed>>
     */
    private static function apply(array $signals, array $layer, bool $guarded = false): array
    {
        $defaults = $guarded ? self::defaults() : [];

        foreach ($layer as $name => $entry) {
            $name = (string) $name;

            $current = $signals[$name] ?? [];
            $default = $defaults[$name] ?? [];

            foreach (self::FIELDS as $field) {
                if (! array_key_exists($field, $entry) || ($guarded && self::customised($current[$field] ?? null, $default[$field] ?? null))) {
                    continue;
                }

                $current[$field] = $entry[$field];
            }

            $options = Value::map($current['options'] ?? null);
            $defaultOptions = Value::map($default['options'] ?? null);

            foreach (Value::map($entry['options'] ?? null) as $key => $value) {
                if ($guarded && self::customised($options[$key] ?? null, $defaultOptions[$key] ?? null)) {
                    continue;
                }

                $options[$key] = $value;
            }

            if ($options !== []) {
                $current['options'] = $options;
            }

            $signals[$name] = $current;
        }

        return $signals;
    }

    private static function customised(mixed $current, mixed $default): bool
    {
        return $current !== null && $current !== $default;
    }

    /** @return array<string, array<string, mixed>> */
    private static function defaults(): array
    {
        if (self::$defaults === null) {
            $package = Value::map(require __DIR__.'/../../config/form-shield.php');

            self::$defaults = self::block(Value::map($package['signals'] ?? null));
        }

        return self::$defaults;
    }
}
