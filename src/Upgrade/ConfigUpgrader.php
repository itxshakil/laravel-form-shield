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
 * at the bottom: it lays `form-shield.v1-overrides.php` over itself with
 * ConfigOverlay, when that file exists. The overrides file sits in the app's
 * base path, beside `composer.json`, because every file under `config/` is
 * loaded as config of its own. It holds only what the app's 1.x config set
 * differently from the 2.0 defaults, with the 1.x per-signal keys translated
 * into the `signals` block, and `env()` calls kept where the 1.x file used one
 * on the same key.
 *
 * @internal
 */
final class ConfigUpgrader
{
    /** In the app's base path. */
    public const OVERRIDES = 'form-shield.v1-overrides.php';

    /** Read at deploy, so the 1.x token window starts when 2.0 does. */
    public const LEGACY_ENV = 'FORM_SHIELD_LEGACY_UNTIL';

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
     * Whether an evaluated config has the 2.0 shape: a `tokens` block and a
     * `signals` map of blocks. 1.x had neither, and a 1.x `signals` was a
     * list. This is how a config whose overrides were folded in, and which
     * no longer names the overrides file, still reads as upgraded.
     *
     * @param  array<array-key, mixed>  $config
     */
    public static function hasV2Shape(array $config): bool
    {
        $signals = $config['signals'] ?? null;

        return is_array($config['tokens'] ?? null)
            && is_array($signals)
            && $signals !== []
            && ! array_is_list($signals)
            && array_filter($signals, is_array(...)) === $signals;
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
        $env = $this->envCalls($v1Source);
        $until = Value::nullableInt(Value::map($overrides['tokens'] ?? null)['legacy_until'] ?? null);

        if ($until !== null) {
            $env['tokens.legacy_until'] = sprintf("env('%s', %d)", self::LEGACY_ENV, $until);
        }

        $body = $this->export($overrides, 1, $env, '');
        $name = self::OVERRIDES;
        $variable = self::LEGACY_ENV;

        return <<<PHP
<?php

declare(strict_types=1);

/*
| Your 1.x settings, carried over by `php artisan form-shield:upgrade`.
| config/form-shield.php lays this file over the 2.0 defaults while it exists.
| Once you have checked it, fold the values you keep into
| config/form-shield.php and delete this file ({$name}).
| Your original 1.x file is storage/app/form-shield/form-shield.v1.php.
|
| tokens.legacy_until lets forms rendered before the upgrade still submit.
| Set {$variable} when you deploy, to the deploy time plus
| max_age_seconds, and remove it once that window has passed.
| The value written here is only a fallback, counted from the upgrade run.
*/

return {$body};

PHP;
    }

    /** The package's config file, set to lay the overrides file over itself while it exists. */
    public function renderConfig(string $packageSource): string
    {
        $count = 0;
        $source = (string) preg_replace('/^return \[/m', '$config = [', $packageSource, 1, $count);
        $source = rtrim($source);

        if ($count !== 1 || ! str_ends_with($source, '];')) {
            throw new RuntimeException('The package config file has an unexpected shape.');
        }

        return $source."\n\n"
            ."// Your 1.x settings, until you fold them in above and delete the file.\n"
            .'$overrides = __DIR__.\'/../'.self::OVERRIDES."';\n\n"
            ."return is_file(\$overrides) ? \\Itxshakil\\FormShield\\Support\\ConfigOverlay::apply(\$config, require \$overrides) : \$config;\n";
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

            if ($item !== $base || (! is_array($item) && isset($env[$here]))) {
                $changed[$key] = $item;
            }
        }

        return $changed;
    }

    /**
     * @param  array<array-key, mixed>  $value
     * @param  array<string, string>  $env  By dotted key path.
     */
    private function export(array $value, int $depth, array $env, string $path): string
    {
        if ($value === []) {
            return '[]';
        }

        $pad = str_repeat('    ', $depth);
        $list = array_is_list($value);
        $lines = [];

        foreach ($value as $key => $item) {
            $label = $list ? '' : var_export($key, true).' => ';
            $here = $path === '' ? (string) $key : $path.'.'.$key;

            if (is_array($item)) {
                $literal = $this->export($item, $depth + 1, $env, $here);
            } elseif (! $list && isset($env[$here])) {
                $literal = $env[$here];
            } else {
                $literal = var_export($item, true);
            }

            $lines[] = $pad.$label.$literal.',';
        }

        return "[\n".implode("\n", $lines)."\n".str_repeat('    ', $depth - 1).']';
    }

    /**
     * `'key' => env(...)` in the 1.x source, by the dotted path of its key,
     * read from PHP tokens so a key nested under another keeps its own call.
     * Only a call that is the whole value counts; under a list item, which
     * has no key to follow, none does.
     *
     * @return array<string, string>
     */
    private function envCalls(string $source): array
    {
        $tokens = array_values(array_filter(
            token_get_all($source),
            static fn (array|string $token): bool => ! is_array($token) || ! in_array($token[0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true),
        ));

        $calls = [];
        // The key of each open array, null for the root and for list items.
        $stack = [];
        $key = null;
        $count = count($tokens);

        for ($i = 0; $i < $count; $i++) {
            $token = $tokens[$i];
            $next = $tokens[$i + 1] ?? null;

            if ($token === '[') {
                $stack[] = $key;
                $key = null;
            } elseif ($token === ']') {
                array_pop($stack);
                $key = null;
            } elseif ($token === ',') {
                $key = null;
            } elseif (is_array($token) && in_array($token[0], [T_CONSTANT_ENCAPSED_STRING, T_LNUMBER], true) && is_array($next) && $next[0] === T_DOUBLE_ARROW) {
                $key = $token[0] === T_LNUMBER ? $token[1] : stripcslashes(substr($token[1], 1, -1));
                $i++;
            } elseif ($key !== null && is_array($token) && $token[0] === T_STRING && strtolower($token[1]) === 'env' && $next === '(') {
                [$call, $i] = $this->call($tokens, $i);
                $parents = array_slice($stack, 1);

                if (! in_array(null, $parents, true)) {
                    $calls[implode('.', [...$parents, $key])] = $call;
                }

                $key = null;
            }
        }

        return $calls;
    }

    /**
     * The source of the call starting at `$start`, through its closing
     * parenthesis, and the index of that parenthesis.
     *
     * @param  list<array{int, string, int}|string>  $tokens
     * @return array{string, int}
     */
    private function call(array $tokens, int $start): array
    {
        $text = '';
        $depth = 0;
        $count = count($tokens);

        for ($i = $start; $i < $count; $i++) {
            $token = $tokens[$i];
            $text .= is_array($token) ? $token[1] : $token;

            if ($token === '(') {
                $depth++;
            } elseif ($token === ')' && --$depth === 0) {
                break;
            } elseif ($token === ',' && $depth === 1) {
                $text .= ' ';
            }
        }

        return [$text, $i];
    }
}
