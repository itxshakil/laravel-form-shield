<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use InvalidArgumentException;
use Itxshakil\FormShield\Config\LegacyConfig;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Support\Value;

/**
 * The effective settings for one named form profile: the package config with
 * that profile's overrides applied.
 */
final class Profile
{
    /**
     * @param  array<string, mixed>  $config
     * @param  array<string, array<string, mixed>>  $signals  The resolved per-signal blocks.
     * @param  list<string>|null  $only  A 1.x `signals` list: the only soft signals this profile runs.
     */
    private function __construct(
        public readonly string $name,
        private readonly array $config,
        private readonly array $signals = [],
        private readonly ?array $only = null,
    ) {}

    /**
     * @param  array<array-key, mixed>  $config  The full form-shield config array.
     */
    public static function resolve(string $name, array $config): self
    {
        $config = Value::map($config);
        $profiles = Value::map($config['profiles'] ?? []);

        if ($name !== 'default' && ! array_key_exists($name, $profiles)) {
            throw new InvalidArgumentException(sprintf(
                "Form Shield profile [%s] is not defined. Add it under 'profiles' in config/form-shield.php ('%s' => []), or leave the name out to use the default profile.",
                $name,
                $name,
            ));
        }

        $overrides = Value::map($profiles[$name] ?? []);

        foreach (['inputs', 'exemption', 'rate_limits'] as $mergeable) {
            if (isset($overrides[$mergeable]) && is_array($overrides[$mergeable])) {
                $overrides[$mergeable] = array_replace(
                    is_array($config[$mergeable] ?? null) ? $config[$mergeable] : [],
                    $overrides[$mergeable],
                );
            }
        }

        $resolved = LegacyConfig::resolve($config, Value::map($profiles[$name] ?? []));

        unset($config['profiles'], $config['signals'], $overrides['signals']);

        return new self($name, array_replace($config, $overrides), $resolved['signals'], $resolved['only']);
    }

    public function get(string $key, mixed $default = null): mixed
    {
        return data_get($this->config, $key, $default);
    }

    public function string(string $key, string $default = ''): string
    {
        return Value::string($this->get($key), $default);
    }

    public function int(string $key, int $default = 0): int
    {
        return Value::int($this->get($key), $default);
    }

    public function bool(string $key, bool $default = false): bool
    {
        return Value::bool($this->get($key), $default);
    }

    /** @return list<string> */
    public function strings(string $key): array
    {
        return Value::strings($this->get($key));
    }

    public function threshold(): int
    {
        return $this->int('threshold', 4);
    }

    /** The configured weight of a signal, or 0 when it has none. */
    public function weight(string $signal): int
    {
        return $this->configuredWeight($signal) ?? 0;
    }

    /** The weight set in the config (the signal's block, or a 1.x `weights` entry), if any. */
    public function configuredWeight(string $signal): ?int
    {
        return Value::nullableInt($this->signals[$signal]['weight'] ?? null);
    }

    /** @return array<string, int> */
    public function weights(): array
    {
        $weights = [];

        foreach ($this->signals as $signal => $block) {
            $weight = Value::nullableInt($block['weight'] ?? null);

            if ($weight !== null) {
                $weights[$signal] = $weight;
            }
        }

        return $weights;
    }

    /** Whether the signal's block has it enabled. A signal with no block is enabled. */
    public function enabled(string $signal): bool
    {
        return Value::bool($this->signals[$signal]['enabled'] ?? true, true);
    }

    /** Whether a soft signal runs: enabled, and named by this profile's 1.x `signals` list when it has one. */
    public function runsSignal(string $signal): bool
    {
        return $this->enabled($signal) && ($this->only === null || in_array($signal, $this->only, true));
    }

    public function mode(string $signal): SignalMode
    {
        return SignalMode::tryFrom(Value::string($this->signals[$signal]['mode'] ?? null, 'enforce')) ?? SignalMode::Enforce;
    }

    /** @return array<string, mixed> */
    public function options(string $signal): array
    {
        return Value::map($this->signals[$signal]['options'] ?? null);
    }

    public function option(string $signal, string $key, mixed $default = null): mixed
    {
        return $this->options($signal)[$key] ?? $default;
    }

    /** @return list<string> */
    public function inputKeys(string $input): array
    {
        $keys = $this->strings('inputs.'.$input);

        return $keys === [] ? [$input] : $keys;
    }

    public function field(string $field): string
    {
        return $this->string('fields.'.$field);
    }

    /** The first email among the profile's email inputs: the one the log stores. */
    public function email(Submission $submission): string
    {
        return $this->emails($submission)[0] ?? '';
    }

    /**
     * Every distinct email posted under the profile's email inputs.
     *
     * A bot can post a decoy alias beside the one the app stores, e.g. a
     * scraped customer's `email` beside the `email_address` the app saves, so
     * checks look at all of them.
     *
     * @return list<string>
     */
    public function emails(Submission $submission): array
    {
        return array_values(array_unique(array_map(
            static fn (string $email): string => mb_strtolower($email),
            $this->texts($submission, 'email'),
        )));
    }

    /** Every name input, joined. */
    public function name(Submission $submission): string
    {
        return implode(' ', $this->texts($submission, 'name'));
    }

    /**
     * Every message input, joined, so a clean decoy alias can't hide the one
     * the app stores, and links split across aliases still add up.
     */
    public function message(Submission $submission): string
    {
        return implode("\n", $this->messages($submission));
    }

    /**
     * Each message input on its own, for checks that measure a ratio, which
     * a long clean decoy would otherwise dilute.
     *
     * @return list<string>
     */
    public function messages(Submission $submission): array
    {
        return $this->texts($submission, 'message');
    }

    /**
     * The non-empty values of an input's keys, with invalid UTF-8 replaced:
     * one bad byte makes a `/u` pattern fail, and a failing check fails open.
     *
     * @return list<string>
     */
    private function texts(Submission $submission, string $input): array
    {
        return array_map(
            static fn (string $value): string => mb_scrub($value, 'UTF-8'),
            $submission->values($this->inputKeys($input)),
        );
    }

    /**
     * Whether the shield script ran: it writes the token's marker into the JS field on
     * the visitor's first interaction. Always false on a profile with
     * `requires_token` off, which has no script.
     */
    public function scriptRan(Submission $submission): bool
    {
        if (! $this->bool('requires_token', true)) {
            return false;
        }

        $marker = $submission->string($this->field('js'));
        $token = $submission->string($this->field('timestamp'));

        return $marker !== '' && $token !== '' && hash_equals(Token::marker($token), $marker);
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [...$this->config, 'signals' => $this->signals];
    }
}
