<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Upgrade;

use Itxshakil\FormShield\Config\LegacyConfig;
use Itxshakil\FormShield\Support\Value;
use RuntimeException;

/**
 * Turns an app's 1.x config into the 2.0 files.
 *
 * The v2 config is the package's own file, comments and all, with one change
 * at the bottom: it merges `form-shield.v1-overrides.php` over itself. That
 * overrides file holds only what the app's 1.x config set differently from the
 * 2.0 defaults, with the 1.x per-signal keys translated into the `signals`
 * block, and `env()` calls kept where the 1.x file used one.
 *
 * @internal
 */
final class ConfigUpgrader
{
    public const OVERRIDES = 'form-shield.v1-overrides.php';

    /** Top-level 1.x keys that now live in the `signals` block. */
    private const LEGACY_KEYS = ['weights', 'allowed_scripts', 'busy_network_after', 'email_dns_check', 'disposable_domains', 'disposable_domains_file', 'content'];

    /** @var list<string> */
    private array $warnings = [];

    /** @return list<string> */
    public function warnings(): array
    {
        return $this->warnings;
    }

    public static function isUpgraded(string $source): bool
    {
        return str_contains($source, self::OVERRIDES);
    }

    /**
     * @param  array<array-key, mixed>  $v1  The evaluated 1.x config.
     * @param  string  $v1Source  The 1.x file's source, searched for `env()` calls.
     * @param  array<array-key, mixed>  $defaults  The package's 2.0 config.
     * @return array<array-key, mixed>
     */
    public function overrides(array $v1, string $v1Source, array $defaults, int $now): array
    {
        $this->warnings = [];

        $signals = LegacyConfig::resolve($v1)['signals'];

        if (is_array($v1['signals'] ?? null) && array_is_list($v1['signals'])) {
            $this->warnings[] = "The top-level 'signals' list was not carried over: v2 turns signals off with 'enabled' => false in the signals block.";
        }

        $kept = array_diff_key($v1, array_flip([...self::LEGACY_KEYS, 'signals']));
        $env = $this->envCalls($v1Source);

        /** @var array<array-key, mixed> $overrides */
        $overrides = $this->diff($kept, $defaults, $env, '');

        $signals = $this->diff($signals, Value::map($defaults['signals'] ?? null), [], 'signals');

        if ($signals !== []) {
            $overrides['signals'] = $signals;
        }

        $maxAge = Value::int($v1['max_age_seconds'] ?? null, Value::int($defaults['max_age_seconds'] ?? null, 43200));
        $tokens = Value::map($overrides['tokens'] ?? null);
        $tokens['legacy_until'] = $now + $maxAge;
        $overrides['tokens'] = $tokens;

        return $overrides;
    }

    /** @param  array<array-key, mixed>  $overrides */
    public function renderOverrides(array $overrides, string $v1Source): string
    {
        $body = $this->export($overrides, 1, $this->envCalls($v1Source));

        return <<<PHP
<?php

declare(strict_types=1);

/*
| Your 1.x settings, carried over by `php artisan form-shield:upgrade`.
| config/form-shield.php merges this file over the 2.0 defaults. Once you have
| checked it, fold the values you keep into config/form-shield.php and delete
| this file. Your original 1.x file is config/form-shield.v1.php.
|
| tokens.legacy_until lets forms rendered before the upgrade still submit.
| Remove it once that window has passed.
*/

return {$body};

PHP;
    }

    /** The package's config file, set to merge the overrides file at the bottom. */
    public function renderConfig(string $packageSource): string
    {
        $count = 0;
        $source = (string) preg_replace('/^return \[/m', '$config = [', $packageSource, 1, $count);
        $source = rtrim($source);

        if ($count !== 1 || ! str_ends_with($source, '];')) {
            throw new RuntimeException('The package config file has an unexpected shape.');
        }

        return $source."\n\n".'return array_replace_recursive($config, require __DIR__.\'/'.self::OVERRIDES."');\n";
    }

    /**
     * What `$value` sets that `$default` does not. Env-bound scalars are kept
     * even when they match, so the `env()` call survives.
     *
     * @param  array<array-key, mixed>  $value
     * @param  array<array-key, mixed>  $default
     * @param  array<string, string>  $env
     * @return array<array-key, mixed>
     */
    private function diff(array $value, array $default, array $env, string $path): array
    {
        $changed = [];

        foreach ($value as $key => $item) {
            $here = $path === '' ? (string) $key : $path.'.'.$key;
            $base = $default[$key] ?? null;

            if (is_array($item) && is_array($base) && ! array_is_list($item) && ! array_is_list($base)) {
                $nested = $this->diff($item, $base, $env, $here);

                if ($nested !== []) {
                    $changed[$key] = $nested;
                }

                continue;
            }

            if (is_array($item) && is_array($base) && array_is_list($item) && array_is_list($base) && count($item) < count($base)) {
                $this->warnings[] = sprintf("'%s' is shorter than the 2.0 default list, so the default's extra entries stay. Remove them in config/form-shield.php.", $here);
            }

            if ($item !== $base || (! is_array($item) && is_string($key) && isset($env[$key]))) {
                $changed[$key] = $item;
            }
        }

        return $changed;
    }

    /**
     * @param  array<array-key, mixed>  $value
     * @param  array<string, string>  $env
     */
    private function export(array $value, int $depth, array $env): string
    {
        if ($value === []) {
            return '[]';
        }

        $pad = str_repeat('    ', $depth);
        $list = array_is_list($value);
        $lines = [];

        foreach ($value as $key => $item) {
            $label = $list ? '' : var_export($key, true).' => ';

            if (is_array($item)) {
                $literal = $this->export($item, $depth + 1, $env);
            } elseif (is_string($key) && isset($env[$key])) {
                $literal = $env[$key];
            } else {
                $literal = var_export($item, true);
            }

            $lines[] = $pad.$label.$literal.',';
        }

        return "[\n".implode("\n", $lines)."\n".str_repeat('    ', $depth - 1).']';
    }

    /**
     * `'key' => env(...)` in the 1.x source, by key. A key that appears with
     * two different calls is left out rather than guessed.
     *
     * @return array<string, string>
     */
    private function envCalls(string $source): array
    {
        preg_match_all('/[\'"]([A-Za-z_]+)[\'"]\s*=>\s*(env\((?:[^()]|\([^()]*\))*\))/', $source, $matches, PREG_SET_ORDER);

        $calls = [];
        $ambiguous = [];

        foreach ($matches as $match) {
            if (isset($calls[$match[1]]) && $calls[$match[1]] !== $match[2]) {
                $ambiguous[$match[1]] = true;
            }

            $calls[$match[1]] = $match[2];
        }

        return array_diff_key($calls, $ambiguous);
    }
}
