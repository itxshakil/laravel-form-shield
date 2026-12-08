<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Illuminate\Container\Container;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;
use Itxshakil\FormShield\Agents\FormDescription;
use Itxshakil\FormShield\Config\LegacyConfig;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Tokens\TokenV2;

/**
 * The effective settings for one named form, and the fluent builder for them.
 *
 *     FormShield::policy('contact')->threshold(6)->signal('no_js', weight: 3)->withoutSignal('duplicate');
 *
 * Settings resolve in this order, lowest to highest: the package defaults,
 * the top-level config, the config profile of the same name, then whatever
 * the builder set in code. A name no config profile defines starts from the
 * `default` profile; the inspector logs a warning once per name when such a
 * name is used without ever being declared with `FormShield::policy()`.
 *
 * Field names (`fields`) come from the top-level config, and a config profile
 * can rename any of them for its own forms, as in 1.x. The shield script finds
 * its inputs by their data attributes, not their names, so one script still
 * serves every form on the page. A code policy cannot rename them.
 *
 * The builder writes to the singleton PolicyRegistry. Define code policies in a
 * service provider's `boot()`, as you do for `FormShield::extend()`, never
 * while handling a request: under Octane the registry outlives the request.
 */
class Policy
{
    /** The default shield field names, used when the config names none. */
    public const FIELDS = [
        'honeypot' => 'form_reference',
        'timestamp' => '_fs_started',
        'js' => '_fs_js',
        'behaviour' => '_fs_behaviour',
    ];

    /** The rules `reportOnly()` can take. */
    public const REPORTABLE = ['challenge', 'ban', 'rate_limit'];

    /** Let a listed verified agent through the JavaScript, timing, token, header and behaviour checks. */
    public const AGENTS_ALLOW = 'allow';

    /** Score a verified agent like anyone; a known one without the JavaScript and timing penalties. The default. */
    public const AGENTS_SCORE = 'score';

    /** Quarantine every verified agent, with the same success-looking response. */
    public const AGENTS_BLOCK = 'block';

    /** The values of `agent_policy`. */
    public const AGENT_POLICIES = [self::AGENTS_ALLOW, self::AGENTS_SCORE, self::AGENTS_BLOCK];

    /** Signals a 1.x profile `signals` list never turns off: see runsSignal(). */
    private const NEVER_LISTED = ['honeypot_with_js', 'injection_like'];

    /**
     * The OWASP Automated Threats (OAT) a form can face, id => name, for
     * `threat()`. See docs/owasp.md for which form fits which.
     */
    public const THREATS = [
        'OAT-001' => 'Carding',
        'OAT-002' => 'Token Cracking',
        'OAT-005' => 'Scalping',
        'OAT-007' => 'Credential Cracking',
        'OAT-008' => 'Credential Stuffing',
        'OAT-009' => 'CAPTCHA Defeat',
        'OAT-010' => 'Card Cracking',
        'OAT-015' => 'Denial of Service',
        'OAT-016' => 'Skewing',
        'OAT-017' => 'Spamming',
        'OAT-019' => 'Account Creation',
        'OAT-021' => 'Denial of Inventory',
    ];

    /** @var array<string, bool> Warnings already logged, so each logs once per process. */
    private static array $warned = [];

    /** @var array<string, mixed> */
    protected array $config = [];

    /** @var array<string, array<string, mixed>> The resolved per-signal blocks. */
    protected array $signals = [];

    /** @var list<string>|null A 1.x `signals` list: the only soft signals this policy runs. */
    protected ?array $only = null;

    /** @var array<array-key, mixed> */
    private array $source = [];

    /** @var array<string, mixed>|null */
    private ?array $overrides = null;

    private ?PolicyRegistry $registry = null;

    final protected function __construct(public readonly string $name) {}

    /**
     * @param  array<array-key, mixed>  $config  The full form-shield config array.
     * @param  array<string, mixed>|null  $overrides  Code overrides; null when the name was never declared in code.
     */
    public static function resolve(string $name, array $config, ?array $overrides = null): static
    {
        $policy = new static($name);
        $policy->source = $config;
        $policy->overrides = $overrides;
        $policy->build();

        return $policy;
    }

    /** @internal Forgets which warnings were logged. */
    public static function flushWarnings(): void
    {
        self::$warned = [];
    }

    /** @internal Ties the builder to the registry that resolves it per request. */
    public function attachTo(PolicyRegistry $registry): static
    {
        $this->registry = $registry;

        return $this;
    }

    /** A 1.x `Profile` of this policy, for the signals that type-hint it. The registry always resolves one. */
    public function toProfile(): Profile
    {
        return $this instanceof Profile ? $this : Profile::resolve($this->name, $this->source, $this->overrides);
    }

    /**
     * Set the quarantine threshold, or read it when called with no argument.
     *
     * @return ($score is null ? int : static)
     */
    public function threshold(?int $score = null): int|static
    {
        return $score === null ? $this->int('threshold', 4) : $this->put(['threshold' => $score]);
    }

    /**
     * Set how many days unreviewed log rows of this policy are kept, or read
     * it when called with no argument: the policy's `retain_days`, else
     * `store.retention_days`. `model:prune` deletes the older ones.
     *
     * @return ($days is null ? int : static)
     */
    public function retainDays(?int $days = null): int|static
    {
        if ($days === null) {
            return max(1, Value::nullableInt($this->get('retain_days')) ?? $this->int('store.retention_days', 90));
        }

        if ($days < 1) {
            throw new InvalidArgumentException(sprintf('retainDays() takes at least 1 day, got %d.', $days));
        }

        return $this->put(['retain_days' => $days]);
    }

    /**
     * Name the OWASP automated threat this form faces, e.g. 'OAT-017'
     * (Spamming), or read it when called with no argument. The verdict carries
     * it as `$threat`, and the report and digest group by it. One of THREATS.
     *
     * @return ($oat is null ? string|null : static)
     */
    public function threat(?string $oat = null): string|static|null
    {
        if ($oat === null) {
            return self::threatId($this->get('threat'));
        }

        $id = self::threatId($oat);

        if ($id === null) {
            throw new InvalidArgumentException(sprintf(
                'Unknown threat [%s]. Use one of: %s.',
                $oat,
                implode(', ', array_keys(self::THREATS)),
            ));
        }

        return $this->put(['threat' => $id]);
    }

    /** The threat set in config, when it is not one of THREATS: form-shield:doctor reports it. */
    public function unknownThreat(): ?string
    {
        $set = Value::string($this->get('threat'));

        return $set !== '' && self::threatId($set) === null ? $set : null;
    }

    /** An OAT id in its canonical form ('OAT-017'), or null when it is not one of THREATS. */
    public static function threatId(mixed $oat): ?string
    {
        $id = mb_strtoupper(trim(Value::string($oat)));

        return isset(self::THREATS[$id]) ? $id : null;
    }

    /**
     * Run a soft signal for this policy, with its weight, mode and options.
     * Naming a signal enables it.
     *
     * @param  array<string, mixed>  $options
     */
    public function signal(string $name, ?int $weight = null, ?SignalMode $mode = null, array $options = []): static
    {
        $block = ['enabled' => true];

        if ($weight !== null) {
            $block['weight'] = $weight;
        }

        if ($mode !== null) {
            $block['mode'] = $mode->value;
        }

        if ($options !== []) {
            $block['options'] = $options;
        }

        return $this->put(['signals' => [$name => $block]]);
    }

    public function withoutSignal(string $name): static
    {
        return $this->put(['signals' => [$name => ['enabled' => false]]]);
    }

    public function maxAge(int $seconds): static
    {
        return $this->put(['max_age_seconds' => $seconds]);
    }

    public function minSeconds(int $seconds): static
    {
        return $this->put(['min_seconds' => $seconds]);
    }

    public function requiresToken(bool $requires = true): static
    {
        return $this->put(['requires_token' => $requires]);
    }

    /** The score from which a submission without a hard finding is challenged. Must be under quarantineAbove(). */
    public function challengeAbove(int $score): static
    {
        return $this->put(['challenge_above' => $score]);
    }

    /** The score from which a submission is quarantined. Defaults to the threshold. */
    public function quarantineAbove(int $score): static
    {
        return $this->put(['quarantine_above' => $score]);
    }

    /** Ban a sender for repeat quarantines: that many within the window. Read it with banRule(). */
    public function banAfter(int $quarantines, int $windowSeconds): static
    {
        return $this->put(['ban_after' => ['quarantines' => $quarantines, 'window' => $windowSeconds]]);
    }

    /**
     * Put caps, bans or the challenge band in report-only mode: each decision
     * is computed and recorded as a `would_*` finding, but never applied.
     * Name any of 'challenge', 'ban' and 'rate_limit'; none means all three.
     * The config key `report_only` takes the same names.
     */
    public function reportOnly(string ...$what): static
    {
        $what = $what === [] ? self::REPORTABLE : array_values(array_unique($what));
        $unknown = array_diff($what, self::REPORTABLE);

        if ($unknown !== []) {
            throw new InvalidArgumentException(sprintf(
                'Unknown report-only rule [%s]. Use any of: %s.',
                implode(', ', $unknown),
                implode(', ', self::REPORTABLE),
            ));
        }

        return $this->put(['report_only' => $what]);
    }

    /** Whether 'challenge', 'ban' or 'rate_limit' is in report-only mode for this policy. */
    public function reportsOnly(string $what): bool
    {
        return in_array($what, $this->strings('report_only'), true);
    }

    /**
     * Let the named verified agents skip the checks they can't pass: the
     * JavaScript, timing and token checks, and the header and behaviour
     * signals. Rate caps, bans and content signals still apply. Name
     * identities, such as 'agent.example'; any other agent is scored. With
     * no identity it allows no one and acts as scoreAgents(), since a
     * verified signature proves key ownership, not trust.
     *
     * @param  list<string>  $identities
     */
    public function allowAgents(array $identities = []): static
    {
        return $this->put(['agent_policy' => self::AGENTS_ALLOW, 'allowed_agents' => $identities]);
    }

    /** Score verified agents like anyone else; known ones without the JavaScript and timing penalties. The default. */
    public function scoreAgents(): static
    {
        return $this->put(['agent_policy' => self::AGENTS_SCORE, 'allowed_agents' => []]);
    }

    /** Quarantine every verified agent. It gets the same success-looking response as any quarantine. */
    public function blockAgents(): static
    {
        return $this->put(['agent_policy' => self::AGENTS_BLOCK, 'allowed_agents' => []]);
    }

    /**
     * Describe this form for agents: what it is for, its fields, and where it
     * posts. Served by the opt-in `/.well-known/form-shield/{policy}` route and
     * the WebMCP Blade directives. A field is a type name ('string', 'email',
     * 'url', 'integer', 'number' or 'boolean') or an array with `type`,
     * `required`, `max_length` and `description`. The action is a URL, a path
     * or a route name. See docs/agents.md.
     *
     * @param  array<string, string|array<string, mixed>>  $fields
     *
     * @throws InvalidArgumentException When a field or the method is invalid.
     */
    public function describe(string $purpose, array $fields, ?string $action = null, string $method = 'POST'): static
    {
        return $this->put(['description' => FormDescription::make($this->name, $purpose, $fields, $action, $method)->toArray()]);
    }

    /**
     * This form's description, from `describe()` or else from this exact
     * profile's `description` block. Never inherited: not from the top-level
     * config, and not from the `default` profile a name without its own falls back to.
     *
     * @throws InvalidArgumentException When the profile's block is malformed.
     */
    public function description(): ?FormDescription
    {
        $block = $this->overrides['description']
            ?? Value::map(Value::map($this->source['profiles'] ?? null)[$this->name] ?? null)['description']
            ?? null;

        return $block === null ? null : FormDescription::fromArray($this->name, $block);
    }

    /**
     * The description to serve: null, with a warning logged once, when the
     * config block is malformed, so a request never fails on it. A policy
     * declared in code is checked when it is declared; form-shield:doctor
     * reports a malformed config block.
     */
    public function servedDescription(): ?FormDescription
    {
        try {
            return $this->description();
        } catch (InvalidArgumentException $exception) {
            self::warnOnce('description:'.$this->name, $exception->getMessage().' The description is not served until it is fixed.');

            return null;
        }
    }

    /** The policy for verified agents: one of AGENT_POLICIES. An unknown value is `score`. */
    public function agentPolicy(): string
    {
        $policy = mb_strtolower(trim($this->string('agent_policy', self::AGENTS_SCORE)));

        return in_array($policy, self::AGENT_POLICIES, true) ? $policy : self::AGENTS_SCORE;
    }

    /** The agent_policy set in config, when it is not one of AGENT_POLICIES: form-shield:doctor reports it. */
    public function unknownAgentPolicy(): ?string
    {
        $set = trim($this->string('agent_policy'));

        return $set !== '' && ! in_array(mb_strtolower($set), self::AGENT_POLICIES, true) ? $set : null;
    }

    /**
     * The agent policy as it applies: `allow` with an empty `allowed_agents`
     * is `score`, since anyone with a domain can publish keys, and a
     * verified signature proves key ownership, not trust.
     * form-shield:doctor reports it.
     */
    public function agentPolicyInEffect(): string
    {
        $policy = $this->agentPolicy();

        return $policy === self::AGENTS_ALLOW && $this->strings('allowed_agents') === [] ? self::AGENTS_SCORE : $policy;
    }

    /** Whether `allow` is set with no `allowed_agents`, so it acts as `score`. */
    public function allowsNoListedAgent(): bool
    {
        return $this->agentPolicy() === self::AGENTS_ALLOW && $this->strings('allowed_agents') === [];
    }

    /**
     * How this policy treats the actor: one of AGENT_POLICIES for a verified
     * agent, or null for anyone else. Under `allow`, an agent missing from
     * `allowed_agents` is scored.
     */
    public function agentRule(Actor $actor): ?string
    {
        if ($actor->kind !== Actor::AGENT || $actor->identity === null) {
            return null;
        }

        $policy = $this->agentPolicyInEffect();

        return $policy === self::AGENTS_ALLOW && ! $this->listsAgent($actor) ? self::AGENTS_SCORE : $policy;
    }

    /**
     * Whether a verified agent is a known one, which is spared the timing
     * and JavaScript penalties: its identity is in `allowed_agents`, or it
     * is the well-known directory of an origin in `agents.origins`. Any
     * other verified agent is scored like anyone else.
     *
     * @param  list<string>  $originHosts  The hosts of `agents.origins`.
     */
    public function knowsAgent(Actor $actor, array $originHosts): bool
    {
        if ($actor->kind !== Actor::AGENT || $actor->identity === null) {
            return false;
        }

        return $this->listsAgent($actor) || in_array(self::agentIdentity($actor->identity), $originHosts, true);
    }

    private function listsAgent(Actor $actor): bool
    {
        return in_array(self::agentIdentity((string) $actor->identity), array_map(self::agentIdentity(...), $this->strings('allowed_agents')), true);
    }

    /**
     * An agent identity as compared: the host part (up to the first `/`)
     * without regard to case, the path byte for byte.
     */
    private static function agentIdentity(string $identity): string
    {
        $identity = trim($identity);
        $slash = strpos($identity, '/');

        return $slash === false ? mb_strtolower($identity) : mb_strtolower(substr($identity, 0, $slash)).substr($identity, $slash);
    }

    /** The score from which a submission is challenged, or null when no valid challenge band is set. */
    public function challengeThreshold(): ?int
    {
        $challenge = Value::nullableInt($this->get('challenge_above'));

        return $challenge !== null && $challenge < $this->quarantineThreshold() ? $challenge : null;
    }

    /** The score from which a submission is quarantined: `quarantine_above`, or else the threshold. */
    public function quarantineThreshold(): int
    {
        return Value::nullableInt($this->get('quarantine_above')) ?? $this->threshold();
    }

    /**
     * The action a score earns. An enforced hard finding is always Quarantine;
     * the challenge band applies only to submissions without one.
     */
    public function actionFor(int $score, bool $hard): Action
    {
        if ($hard || $score >= $this->quarantineThreshold()) {
            return Action::Quarantine;
        }

        return $this->inChallengeBand($score) && ! $this->reportsOnly('challenge') ? Action::Challenge : Action::Allow;
    }

    /** Whether the challenge band would challenge this score: set, reached, and under the quarantine band. */
    public function wouldChallenge(int $score, bool $hard): bool
    {
        return ! $hard && $score < $this->quarantineThreshold() && $this->inChallengeBand($score);
    }

    private function inChallengeBand(int $score): bool
    {
        $challenge = $this->challengeThreshold();

        return $challenge !== null && $score >= $challenge;
    }

    /** Whether `challenge_above` is set but not under the quarantine band, so it is ignored. */
    public function hasInvalidBands(): bool
    {
        $challenge = Value::nullableInt($this->get('challenge_above'));

        return $challenge !== null && $challenge >= $this->quarantineThreshold();
    }

    /** @return array{quarantines: int, window: int}|null */
    public function banRule(): ?array
    {
        $ban = Value::map($this->get('ban_after'));

        return $ban === [] ? null : ['quarantines' => Value::int($ban['quarantines'] ?? null), 'window' => Value::int($ban['window'] ?? null)];
    }

    /**
     * Lay a patch over code overrides. Signal blocks merge field by field.
     *
     * @internal
     *
     * @param  array<string, mixed>  $current
     * @param  array<string, mixed>  $patch
     * @return array<string, mixed>
     */
    public static function mergeOverrides(array $current, array $patch): array
    {
        $signals = Value::map($current['signals'] ?? null);

        foreach (Value::map($patch['signals'] ?? null) as $name => $block) {
            $entry = Value::map($signals[$name] ?? null);
            $block = Value::map($block);
            $options = array_replace(Value::map($entry['options'] ?? null), Value::map($block['options'] ?? null));

            $entry = array_replace($entry, $block);

            if ($options !== []) {
                $entry['options'] = $options;
            }

            $signals[$name] = $entry;
        }

        unset($patch['signals']);
        $merged = array_replace($current, $patch);

        if ($signals !== []) {
            $merged['signals'] = $signals;
        }

        return $merged;
    }

    /** @param array<string, mixed> $patch */
    private function put(array $patch): static
    {
        $this->overrides = $this->registry !== null
            ? $this->registry->patch($this->name, $patch)
            : self::mergeOverrides($this->overrides ?? [], $patch);

        $this->build();

        return $this;
    }

    private function build(): void
    {
        $config = Value::map($this->source);
        $profiles = Value::map($config['profiles'] ?? []);
        $code = $this->overrides ?? [];

        if ($this->name !== 'default' && ! array_key_exists($this->name, $profiles) && $this->overrides === null) {
            self::warnOnce($this->name, sprintf(
                "Form Shield policy [%s] is not defined, so the default policy applies. Define it with FormShield::policy('%s') in a service provider, or under 'profiles' in config/form-shield.php.",
                $this->name,
                $this->name,
            ));
        }

        $profile = Value::map($profiles[$this->name] ?? $profiles['default'] ?? []);

        // A config profile may rename the shield fields; a code policy has no
        // builder for them. A description belongs to one form, so it never
        // merges: see description().
        unset($code['fields'], $profile['description'], $code['description']);

        $overrides = $profile;

        foreach (['fields', 'inputs', 'exemption', 'rate_limits', 'challenge'] as $mergeable) {
            if (isset($overrides[$mergeable]) && is_array($overrides[$mergeable])) {
                $overrides[$mergeable] = array_replace(
                    is_array($config[$mergeable] ?? null) ? $config[$mergeable] : [],
                    $overrides[$mergeable],
                );
            }
        }

        $resolved = LegacyConfig::resolve($config, $profile);
        $signals = $resolved['signals'];
        $only = $resolved['only'];

        foreach (Value::map($code['signals'] ?? null) as $name => $block) {
            $name = (string) $name;
            $block = Value::map($block);
            $entry = $signals[$name] ?? [];

            foreach (['enabled', 'weight', 'mode'] as $field) {
                if (array_key_exists($field, $block)) {
                    $entry[$field] = $block[$field];
                }
            }

            $options = array_replace(Value::map($entry['options'] ?? null), Value::map($block['options'] ?? null));

            if ($options !== []) {
                $entry['options'] = $options;
            }

            $signals[$name] = $entry;

            if ($only !== null && Value::bool($block['enabled'] ?? null) && ! in_array($name, $only, true)) {
                $only[] = $name;
            }
        }

        unset($config['profiles'], $config['signals'], $config['description'], $overrides['signals'], $code['signals']);

        $this->config = array_replace($config, $overrides, $code);
        $this->signals = $signals;
        $this->only = $only;

        if ($this->hasInvalidBands()) {
            self::warnOnce('bands:'.$this->name, sprintf(
                'Form Shield policy [%s] sets challenge_above at or over its quarantine band, so no challenge band applies. Set challenge_above below quarantine_above (the threshold when unset).',
                $this->name,
            ));
        }
    }

    private static function warnOnce(string $key, string $message): void
    {
        if (isset(self::$warned[$key])) {
            return;
        }

        self::$warned[$key] = true;

        if (Container::getInstance()->bound('log')) {
            Log::warning($message);
        }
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

    /**
     * Whether a soft signal runs: enabled, and named by this profile's 1.x
     * `signals` list when it has one. A list never turns off the labels
     * listed in NEVER_LISTED: 1.x always ran `honeypot_with_js`, and
     * `injection_like` adds no weight.
     */
    public function runsSignal(string $signal): bool
    {
        return $this->enabled($signal)
            && ($this->only === null || in_array($signal, $this->only, true) || in_array($signal, self::NEVER_LISTED, true));
    }

    /**
     * The enabled signals 1.x didn't have that this profile's 1.x `signals`
     * list leaves out, so they don't run for it. A 1.x signal left out was
     * the list's choice. Empty without a list, and for an empty list, which
     * asks for no soft signals at all.
     *
     * @return list<string>
     */
    public function listedOut(): array
    {
        if ($this->only === null || $this->only === []) {
            return [];
        }

        return array_values(array_filter(
            array_map(strval(...), array_keys($this->signals)),
            fn (string $signal): bool => ! in_array($signal, LegacyConfig::SIGNALS, true) && $this->enabled($signal) && ! $this->runsSignal($signal),
        ));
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

    /** The name this policy's forms post a shield field under: `honeypot`, `timestamp`, `js` or `behaviour`. */
    public function field(string $field): string
    {
        return $this->string('fields.'.$field, self::FIELDS[$field] ?? '');
    }

    /**
     * The four shield field names for this policy's forms.
     *
     * @return array{honeypot: string, timestamp: string, js: string, behaviour: string}
     */
    public function fieldNames(): array
    {
        return [
            'honeypot' => $this->field('honeypot'),
            'timestamp' => $this->field('timestamp'),
            'js' => $this->field('js'),
            'behaviour' => $this->field('behaviour'),
        ];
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
     * the visitor's first interaction. Always false on a policy with
     * `requires_token` off, which has no script.
     *
     * A 1.x page still open during the `tokens.legacy_until` window runs the 1.x
     * script, which copied the token itself into the JS field: that counts too.
     */
    public function scriptRan(Submission $submission): bool
    {
        if (! $this->bool('requires_token', true)) {
            return false;
        }

        $marker = $submission->string($this->field('js'));
        $token = $submission->string($this->field('timestamp'));

        if ($marker === '' || $token === '') {
            return false;
        }

        return hash_equals(Token::marker($token), $marker)
            || (Token::inLegacyWindow(Container::getInstance()->make(Config::class)) && ! str_starts_with($token, TokenV2::PREFIX) && hash_equals($token, $marker));
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return [...$this->config, 'signals' => $this->signals];
    }
}
