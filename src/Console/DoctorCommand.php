<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Console;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Routing\UrlGenerator;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Routing\Router;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use Itxshakil\FormShield\Agents\AppHosts;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Challenges\ChallengeManager;
use Itxshakil\FormShield\Classifiers\Classification;
use Itxshakil\FormShield\Classifiers\LaravelAiClassifier;
use Itxshakil\FormShield\Classifiers\MonthlyBudget;
use Itxshakil\FormShield\Config\LegacyConfig;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Edge\EdgeHeaders;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\PolicyRegistry;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Storage\SubmissionRecorder;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Token;
use Itxshakil\FormShield\Upgrade\ConfigUpgrader;
use Laravel\Pulse\Pulse;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Throwable;

/**
 * Reads config directly rather than through FormShield, so it still runs,
 * and reports the problem, when APP_KEY is missing.
 *
 * Checks the setup problems that make the shield quietly weaker or break it,
 * none of which a test suite notices. Exits non-zero on a failure, so it can
 * run in CI or a deploy script.
 */
final class DoctorCommand extends Command
{
    /** Name fragments browser autofill and password managers recognise. */
    private const AUTOFILL_WORDS = [
        'email', 'mail', 'name', 'phone', 'tel', 'mobile', 'fax', 'address', 'street', 'city',
        'zip', 'postal', 'country', 'company', 'organization', 'url', 'website', 'user', 'login',
    ];

    protected $signature = 'form-shield:doctor';

    protected $description = 'Check the Form Shield setup for problems that weaken it silently';

    private int $failures = 0;

    public function handle(Config $config, SubmissionRecorder $recorder, ChallengeManager $challenges, MonthlyBudget $budget, PolicyRegistry $policies, Router $router, UrlGenerator $url): int
    {
        // Artisan keeps one command instance: a second run counts afresh.
        $this->failures = 0;

        $this->checkAppKey($config);
        $this->checkPreviousKeys($config);
        $this->checkLegacyWindow($config);
        $this->checkOverridesFile();
        $this->checkHashKey($config);
        $this->checkRawIdentifiers($config);
        $this->checkOutbound($config, $challenges);
        $this->checkClassifier($config, $budget);
        $this->checkAgentOrigins($config);
        $this->checkAgentHosts($config);
        $this->checkAgentFetch($config);
        $this->checkAllowedAgents($config, $policies);
        $this->checkFormDescriptions($config, $policies, $router, $url);
        $this->checkEdgeSecret($config);
        $this->checkHoneypotName($config);
        $this->checkCacheStores($config);
        $this->checkProfiles($config);
        $this->checkChallengeDrivers($config, $challenges);
        $this->checkExemptionModel($config);
        $this->checkLogTable($config, $recorder);
        $this->checkDeferredSignals($config);
        $this->checkReputationTable($config);
        $this->checkPulse($config);
        $this->checkPcreJit();

        $this->newLine();

        if ($this->failures > 0) {
            $this->components->error(sprintf('%d %s to fix.', $this->failures, $this->failures === 1 ? 'problem' : 'problems'));

            return self::FAILURE;
        }

        $this->components->info('No problems found.');

        return self::SUCCESS;
    }

    private function checkAppKey(Config $config): void
    {
        if (Value::string($config->get('app.key')) === '') {
            $this->reportFailure('APP_KEY', 'Not set. Tokens are encrypted with it, so no form can be submitted.');

            return;
        }

        $this->reportPass('APP_KEY');
    }

    private function checkPreviousKeys(Config $config): void
    {
        if (Value::strings($config->get('app.previous_keys')) === []) {
            // Nothing is wrong until APP_KEY is rotated, so this only informs.
            $this->reportInfo('APP_PREVIOUS_KEYS', 'Empty. Tokens are signed with APP_KEY: when you rotate it, move the old key into APP_PREVIOUS_KEYS, or submissions from forms that are already open are quarantined.');

            return;
        }

        $this->reportPass('APP_PREVIOUS_KEYS');
    }

    /** The 1.x token window should close once every 1.x page could have expired anyway. */
    private function checkLegacyWindow(Config $config): void
    {
        $until = Token::legacyUntil($config);

        if ($until === null) {
            return;
        }

        $maxAge = Value::int($config->get('form-shield.max_age_seconds'), 43200);

        foreach (Value::map($config->get('form-shield.profiles')) as $profile) {
            $maxAge = max($maxAge, Value::int(Value::map($profile)['max_age_seconds'] ?? null, 0));
        }

        $latest = Carbon::now()->getTimestamp() + $maxAge;

        if ($until > $latest) {
            $this->reportWarning(
                'tokens.legacy_until',
                sprintf('Accepts 1.x tokens until %s, past the %d seconds a token lives. Set it to at most the deploy time plus max_age_seconds, then remove it.', Carbon::createFromTimestamp($until)->toDateTimeString(), $maxAge),
            );

            return;
        }

        $this->reportPass('tokens.legacy_until');
    }

    /**
     * `form-shield:upgrade` makes the config load the 1.x settings from a
     * file in the project root. Deployed without it, they quietly fall back
     * to the 2.0 defaults.
     */
    private function checkOverridesFile(): void
    {
        $path = config_path('form-shield.php');
        $source = is_file($path) ? file_get_contents($path) : false;

        if ($source === false || ! ConfigUpgrader::isUpgraded($source) || is_file(base_path(ConfigUpgrader::OVERRIDES))) {
            return;
        }

        $this->reportWarning('1.x overrides', sprintf('config/form-shield.php loads [%s] from the project root, and it is missing, so your 1.x settings are not applied. Commit and deploy it, or fold its settings into the config and remove the loader lines.', ConfigUpgrader::OVERRIDES));
    }

    private function checkHashKey(Config $config): void
    {
        if (Value::string($config->get('form-shield.hash_key')) === '') {
            $this->reportWarning('FORM_SHIELD_HASH_KEY', 'Not set, so identifier hashes are derived from APP_KEY and change when it is rotated. Run: php artisan form-shield:install');

            return;
        }

        $this->reportPass('FORM_SHIELD_HASH_KEY');
    }

    private function checkRawIdentifiers(Config $config): void
    {
        if (Value::bool($config->get('form-shield.store.raw_identifiers'))) {
            $this->reportWarning('Raw identifiers', 'store.raw_identifiers is on, so the log keeps raw IP and email addresses beside their hashes. Turn it off unless a person reviewing needs them; the hashes are enough to group by sender. See docs/privacy.md.');
        }
    }

    /**
     * Every feature that sends something off the server, and where its
     * `reason` lives. Each enabled one should say why in config, so the
     * privacy notice can. Kinds:
     *
     *   - `signal`: a signal option that turns the call on; the reason is the
     *     signal's `options.reason`, read per profile.
     *   - `driver`: a hosted challenge driver, on when a profile selects it;
     *     the reason is `challenge.<driver>.reason`.
     *   - `config`: a config key that turns the call on (`enabled`, a flag
     *     read as Value::bool reads it, or `url`, on when set); the reason is
     *     the config key named by `reason`.
     *
     * @return list<array{label: string, kind: 'signal'|'driver'|'config', signal?: string, option?: string, driver?: string, enabled?: string, url?: string, reason?: string}>
     */
    private function outboundFeatures(): array
    {
        return [
            ['label' => 'no_mx inline', 'kind' => 'signal', 'signal' => 'no_mx', 'option' => 'inline'],
            ['label' => 'turnstile challenge', 'kind' => 'driver', 'driver' => 'turnstile'],
            ['label' => 'hcaptcha challenge', 'kind' => 'driver', 'driver' => 'hcaptcha'],
            ['label' => 'friendly_captcha challenge', 'kind' => 'driver', 'driver' => 'friendly_captcha'],
            ['label' => 'agent key directory', 'kind' => 'config', 'enabled' => 'form-shield.agents.enabled', 'reason' => 'form-shield.agents.reason'],
            ['label' => 'AI classifier', 'kind' => 'config', 'enabled' => 'form-shield.classifier.enabled', 'reason' => 'form-shield.classifier.reason'],
            ['label' => 'digest Slack', 'kind' => 'config', 'url' => 'form-shield.digest.slack_webhook_url', 'reason' => 'form-shield.digest.slack_reason'],
            ['label' => 'digest webhook', 'kind' => 'config', 'url' => 'form-shield.digest.webhook_url', 'reason' => 'form-shield.digest.webhook_reason'],
        ];
    }

    /** Each outbound call that is on should carry a `reason` in config. */
    private function checkOutbound(Config $config, ChallengeManager $challenges): void
    {
        $names = $this->profileNames($config);
        $shield = Value::map($config->get('form-shield'));
        $challenge = Value::bool($config->get('form-shield.challenge.enabled'), true);

        foreach ($this->outboundFeatures() as $feature) {
            [$enabled, $reasoned, $where] = match ($feature['kind']) {
                'signal' => $this->outboundSignal($names, $shield, $feature['signal'] ?? '', $feature['option'] ?? ''),
                'driver' => [
                    $challenge && in_array($feature['driver'] ?? '', array_map($challenges->selected(...), $names), true),
                    Value::string($config->get('form-shield.challenge.'.($feature['driver'] ?? '').'.reason')) !== '',
                    'challenge.'.($feature['driver'] ?? '').'.reason',
                ],
                'config' => [
                    isset($feature['url']) ? Value::string($config->get($feature['url'])) !== '' : Value::bool($config->get($feature['enabled'] ?? '')),
                    Value::string($config->get($feature['reason'] ?? '')) !== '',
                    $feature['reason'] ?? '',
                ],
            };

            if (! $enabled) {
                continue;
            }

            $check = sprintf('Outbound [%s]', $feature['label']);

            if (! $reasoned) {
                $this->reportWarning($check, sprintf('On, with no reason in config. Set %s to why this form needs it, so your privacy notice can say so.', $where));

                continue;
            }

            $this->reportPass($check);
        }
    }

    /**
     * Whether a signal option that calls out is on for any profile, and
     * whether each profile that turns it on gives a reason.
     *
     * @param  list<string>  $names
     * @param  array<string, mixed>  $shield
     * @return array{bool, bool, string}
     */
    private function outboundSignal(array $names, array $shield, string $signal, string $option): array
    {
        $enabled = false;
        $reasoned = true;

        foreach ($names as $name) {
            $profile = Profile::resolve($name, $shield);

            if ($profile->runsSignal($signal) && Value::bool($profile->option($signal, $option))) {
                $enabled = true;
                $reasoned = $reasoned && Value::string($profile->option($signal, 'reason')) !== '';
            }
        }

        return [$enabled, $reasoned, sprintf('signals.%s.options.reason', $signal)];
    }

    /** The classifier's driver can run, and this month's spend is under the cap. */
    private function checkClassifier(Config $config, MonthlyBudget $budget): void
    {
        if (! Value::bool($config->get('form-shield.classifier.enabled'))) {
            return;
        }

        $driver = Value::string($config->get('form-shield.classifier.driver'), 'openai_compatible');

        if ($driver === 'laravel_ai' && ! LaravelAiClassifier::available()) {
            $this->reportFailure('Classifier driver [laravel_ai]', 'The Laravel AI SDK is not installed, so nothing is classified. Run: composer require laravel/ai, or set classifier.driver to openai_compatible.');
        } elseif ($driver === 'openai_compatible' && (Value::string($config->get('form-shield.classifier.openai_compatible.url')) === '' || Value::string($config->get('form-shield.classifier.openai_compatible.model')) === '')) {
            $this->reportFailure('Classifier driver [openai_compatible]', 'Set classifier.openai_compatible.url and .model (FORM_SHIELD_CLASSIFIER_URL and FORM_SHIELD_CLASSIFIER_MODEL), or nothing is classified.');
        } else {
            $this->reportPass(sprintf('Classifier driver [%s]', $driver));
        }

        $connection = Value::string($config->get('queue.default'));

        if (Value::string($config->get('queue.connections.'.$connection.'.driver')) === 'sync') {
            $this->reportWarning('Classifier queue', sprintf('The [%s] queue connection runs jobs inside the request, so the classifier call holds up the response. Use a real queue connection and run a worker.', $connection));
        }

        if ($budget->reached()) {
            $this->reportWarning('Classifier monthly cap', sprintf(
                'Spent %d of %d micros this month, so grey-zone submissions are not classified until the month rolls over. Raise classifier.monthly_cap_micros to resume.',
                $budget->spent(),
                $budget->cap(),
            ));

            return;
        }

        $this->reportPass(sprintf('Classifier monthly cap (%d of %d micros spent)', $budget->spent(), $budget->cap()));
    }

    /** Verifying any agent lets a request name the server the key directory is fetched from. */
    private function checkAgentOrigins(Config $config): void
    {
        if (! Value::bool($config->get('form-shield.agents.enabled'))) {
            return;
        }

        if (Value::strings($config->get('form-shield.agents.origins')) === []) {
            $this->reportWarning('Agent origins', sprintf('agents.origins is empty, so a signed request can make this server fetch keys from any public HTTPS origin, up to %d times an hour (agents.max_warmups_per_hour). List the agent origins you expect, unless you mean to verify any agent.', max(0, Value::int($config->get('form-shield.agents.max_warmups_per_hour'), 60))));

            return;
        }

        $this->reportPass('Agent origins');
    }

    /** A signature counts only for one of the app's hosts: without one, no agent ever verifies. */
    private function checkAgentHosts(Config $config): void
    {
        if (! Value::bool($config->get('form-shield.agents.enabled'))) {
            return;
        }

        $hosts = AppHosts::resolve($config);

        if ($hosts === null) {
            $this->reportFailure('Agent hosts', 'agents.hosts is empty and app.url has no host, so every agent request is unsigned. Set agents.hosts to the hosts this app serves.');

            return;
        }

        if ($hosts->source === AppHosts::APP_URL && $hosts->isLocal()) {
            $this->reportWarning(
                sprintf('Agent hosts [%s]', implode(', ', $hosts->hosts)),
                'Signatures are bound to the app.url host, which no agent visits, so every agent request is unsigned unless the TrustHosts middleware names your hosts. In production, set agents.hosts to the hosts this app serves.',
            );

            return;
        }

        $this->reportPass(sprintf('Agent hosts [%s]', $hosts->source === AppHosts::TRUSTED_HOSTS ? AppHosts::TRUSTED_HOSTS : implode(', ', $hosts->hosts)));
    }

    /** The key directory is fetched only on Guzzle's cURL handler, which pins the checked address. */
    private function checkAgentFetch(Config $config): void
    {
        if (! Value::bool($config->get('form-shield.agents.enabled'))) {
            return;
        }

        if (! $this->laravel->make(KeyDirectory::class)->canFetch()) {
            $this->reportFailure('Agent key fetch [ext-curl]', 'ext-curl is not loaded, so no agent key directory is fetched and every agent request is unsigned. Install the PHP curl extension.');

            return;
        }

        $this->reportPass('Agent key fetch [ext-curl]');
    }

    /** `allow` with no list acts as `score`: name the agents, or say `score`. */
    private function checkAllowedAgents(Config $config, PolicyRegistry $policies): void
    {
        $shield = Value::map($config->get('form-shield'));

        foreach (array_values(array_unique([...$this->profileNames($config), ...$policies->names()])) as $name) {
            if ($policies->resolve($name, $shield)->allowsNoListedAgent()) {
                $this->reportFailure(
                    sprintf('Policy [%s] allowed_agents', $name),
                    'agent_policy is allow with no allowed_agents, so it acts as score: a verified signature proves key ownership, not trust, and anyone with a domain can publish keys. List the agent identities to allow.',
                );
            }
        }
    }

    /**
     * Each described form: the block must be well formed, and an action that
     * is neither a URL nor a path must name a route. Any other action would be
     * served as a relative path, sending agents to a page that isn't there.
     */
    private function checkFormDescriptions(Config $config, PolicyRegistry $policies, Router $router, UrlGenerator $url): void
    {
        $shield = Value::map($config->get('form-shield'));

        foreach (array_values(array_unique([...$this->profileNames($config), ...$policies->names()])) as $name) {
            $label = sprintf('Form description [%s]', $name);

            try {
                $description = $policies->resolve($name, $shield)->description();
            } catch (InvalidArgumentException $exception) {
                $this->reportFailure($label, $exception->getMessage());

                continue;
            }

            if ($description === null) {
                continue;
            }

            $action = $description->action;

            if ($action !== null && ! $url->isValidUrl($action) && ! str_starts_with($action, '/') && ! $router->has($action)) {
                $this->reportFailure($label, sprintf('The action [%s] is not a route name. Name a route, or give a path starting with / or a full URL.', $action));

                continue;
            }

            $this->reportPass($label);
        }
    }

    /** Edge headers are read only with the shared secret: without one, the adapters are off. */
    private function checkEdgeSecret(Config $config): void
    {
        if (EdgeHeaders::configured($config) === []) {
            return;
        }

        if (EdgeHeaders::secretHeader($config) === null || Value::string($config->get('form-shield.edge.secret')) === '') {
            $this->reportWarning('Edge secret', 'Edge headers are configured, but edge.secret_header or FORM_SHIELD_EDGE_SECRET is not set, so they are ignored. Have your edge add the secret to every request it forwards, and set it here. See docs/edge.md.');

            return;
        }

        $this->reportPass('Edge secret');
    }

    private function checkHoneypotName(Config $config): void
    {
        $global = Value::string($config->get('form-shield.fields.honeypot'), Policy::FIELDS['honeypot']);
        $this->checkHoneypotWord(sprintf('Honeypot name [%s]', $global), $global);

        foreach ($this->profileNames($config) as $profile) {
            $name = Profile::resolve($profile, Value::map($config->get('form-shield')))->field('honeypot');

            if ($name !== $global) {
                $this->checkHoneypotWord(sprintf('Honeypot name [%s] (%s)', $name, $profile), $name);
            }
        }
    }

    private function checkHoneypotWord(string $label, string $name): void
    {
        $lower = mb_strtolower($name);

        foreach (self::AUTOFILL_WORDS as $word) {
            if (str_contains($lower, $word)) {
                $this->reportWarning($label, sprintf('Autofill recognises "%s" and may fill it for a real person. Use a name like form_reference.', $word));

                return;
            }
        }

        $this->reportPass($label);
    }

    /**
     * A profile's shield field names must be set and differ from each other
     * and from Laravel's own fields, or a real submission always reads as a
     * bot. One
     * that is also a scored input alias only warns: the alias is harmless
     * while no form posts it, and a real input there would read as the
     * honeypot or the token.
     */
    private function checkFieldNames(Policy $profile): void
    {
        $names = $profile->fieldNames();
        $label = sprintf('Profile [%s] fields', $profile->name);

        $empty = array_keys(array_filter($names, static fn (string $name): bool => trim($name) === ''));

        if ($empty !== []) {
            $this->reportFailure($label, sprintf('The shield fields %s have an empty name, so no form can post them. Give each a name under fields or profiles.%s.fields.', self::bracketed($empty), $profile->name));

            return;
        }

        $broken = array_keys(array_filter(array_count_values($names), static fn (int $count): bool => $count > 1));
        $broken = array_values(array_unique([...$broken, ...array_intersect($names, ['_token', '_method'])]));

        if ($broken !== []) {
            $this->reportFailure($label, sprintf('The shield field names %s are used twice, or are _token or _method. Give each of honeypot, timestamp, js and behaviour its own name under profiles.%s.fields.', self::bracketed($broken), $profile->name));

            return;
        }

        $aliases = [];

        foreach (['email', 'name', 'message'] as $input) {
            $aliases = [...$aliases, ...$profile->inputKeys($input)];
        }

        $scored = array_values(array_unique(array_intersect($names, $aliases)));

        if ($scored !== []) {
            $this->reportWarning($label, sprintf('The shield field names %s are also scored input names (inputs.*). A form that posts a real input under that name reads as the honeypot or the token. Rename the shield field, or take the name out of inputs.', self::bracketed($scored)));
        }
    }

    /**
     * A form rendered without the profile posts the default names, which a
     * profile that renames its fields reads as missing: every submission to
     * it is quarantined.
     *
     * @param  array<string, string>  $defaultFields
     */
    private function checkRenamedFields(Policy $profile, array $defaultFields): void
    {
        $renamed = array_values(array_diff_assoc($profile->fieldNames(), $defaultFields));

        if ($renamed === []) {
            return;
        }

        $this->reportWarning(
            sprintf('Profile [%s] renamed fields', $profile->name),
            sprintf('Its forms post %s, not the default names, so a form rendered without the profile is quarantined. Render its forms with <x-form-shield profile="%2$s" />, and have a Livewire component return \'%2$s\' from formShieldProfile().', self::bracketed($renamed), $profile->name),
        );
    }

    /** @param  list<string>  $names */
    private static function bracketed(array $names): string
    {
        return implode(', ', array_map(static fn (string $name): string => '['.$name.']', $names));
    }

    private function checkCacheStores(Config $config): void
    {
        if ($this->laravel->environment('local', 'testing')) {
            $this->reportSkip('Cache stores', 'not checked in local and testing');

            return;
        }

        $default = Value::string($config->get('cache.default'));
        $stores = [
            'Rate limiter cache' => Value::string($config->get('cache.limiter'), $default),
            'Signal cache' => Value::string($config->get('form-shield.cache_store'), $default),
        ];

        foreach ($stores as $user => $store) {
            $driver = Value::string($config->get('cache.stores.'.$store.'.driver'));

            if (in_array($driver, ['array', 'null'], true)) {
                $this->reportFailure(
                    sprintf('%s [%s]', $user, $store),
                    'This store forgets everything after each request, so rate caps, busy_network and duplicate never fire.',
                );

                continue;
            }

            $this->reportPass(sprintf('%s [%s]', $user, $store));
        }
    }

    /** The Pulse card is fed by events: with them off it stays empty. */
    private function checkPulse(Config $config): void
    {
        if (! class_exists(Pulse::class) || Value::bool($config->get('form-shield.events', true), true)) {
            return;
        }

        $this->reportWarning('Pulse card', 'Pulse is installed but form-shield.events is off, so the Form Shield card records nothing. Turn events on to fill it.');
    }

    private function checkProfiles(Config $config): void
    {
        $names = $this->profileNames($config);
        $defaultFields = Profile::resolve('default', Value::map($config->get('form-shield')))->fieldNames();

        foreach ($names as $name) {
            $profile = Profile::resolve($name, Value::map($config->get('form-shield')));

            if ($profile->unknownThreat() !== null) {
                $this->reportWarning(
                    sprintf('Profile [%s] threat', $profile->name),
                    sprintf('[%s] is not one of %s, so verdicts carry no threat.', $profile->unknownThreat(), implode(', ', array_keys(Profile::THREATS))),
                );
            }

            if ($profile->unknownAgentPolicy() !== null) {
                $this->reportWarning(
                    sprintf('Profile [%s] agent_policy', $profile->name),
                    sprintf('[%s] is not one of %s, so verified agents are scored.', $profile->unknownAgentPolicy(), implode(', ', Profile::AGENT_POLICIES)),
                );
            }

            $this->checkFieldNames($profile);
            $this->checkRenamedFields($profile, $defaultFields);

            if ($profile->hasInvalidBands()) {
                $this->reportWarning(
                    sprintf('Profile [%s] bands', $profile->name),
                    sprintf('challenge_above %d is at or over the quarantine band of %d, so no challenge band applies.', Value::int($profile->get('challenge_above')), $profile->quarantineThreshold()),
                );
            }

            // The classifier counts only when it is on at all.
            $listedOut = array_values(array_filter(
                $profile->listedOut(),
                static fn (string $signal): bool => $signal !== Classification::SIGNAL || Value::bool($config->get('form-shield.classifier.enabled')),
            ));

            if ($listedOut !== []) {
                $this->reportWarning(
                    sprintf('Profile [%s] signals list', $profile->name),
                    sprintf('This 1.x list leaves out %s, added in 2.0, so they don\'t run for it. Name them in the list, or replace it with a signals map.', implode(', ', $listedOut)),
                );
            }

            foreach ($profile->weights() as $signal => $weight) {
                if ($weight >= $profile->quarantineThreshold()) {
                    $this->reportWarning(
                        sprintf('Profile [%s] weight %s', $profile->name, $signal),
                        sprintf('%d is at or over the threshold of %d, so this signal quarantines on its own.', $weight, $profile->quarantineThreshold()),
                    );
                }
            }
        }

        $this->checkDoubleSet('Config', Value::map($config->get('form-shield')), top: true);

        foreach (Value::map($config->get('form-shield.profiles')) as $name => $overrides) {
            $this->checkDoubleSet(sprintf('Profile [%s]', $name), Value::map($overrides));
        }

        $this->reportPass(sprintf('Profiles [%s]', implode(', ', $names)));
    }

    /**
     * A 1.x key beside the `signals` block that sets the same thing: the block
     * wins, so the 1.x key is ignored, which is easy to miss.
     *
     * @param  array<array-key, mixed>  $level
     */
    private function checkDoubleSet(string $where, array $level, bool $top = false): void
    {
        $paths = LegacyConfig::doubleSet($level, $top);

        if ($paths !== []) {
            $this->reportWarning(
                sprintf('%s 1.x and signals keys', $where),
                sprintf('Set both by a 1.x key and in the signals block: %s. The signals value wins, so the 1.x key is ignored. Remove one of them.', implode(', ', $paths)),
            );
        }
    }

    private function checkChallengeDrivers(Config $config, ChallengeManager $challenges): void
    {
        if (! Value::bool($config->get('form-shield.challenge.enabled'), true)) {
            $this->reportSkip('Challenge driver', 'challenge.enabled is off.');

            return;
        }

        $names = $this->profileNames($config);
        $used = [];

        foreach ($names as $name) {
            $driver = $challenges->selected($name);
            $problem = $challenges->problem($driver);

            if ($problem !== null) {
                $this->reportFailure(sprintf('Challenge driver [%s] for profile [%s]', $driver, $name), $problem);

                continue;
            }

            $used[$driver] = true;
        }

        if ($used !== []) {
            $this->reportPass(sprintf('Challenge driver [%s]', implode(', ', array_keys($used))));
        }
    }

    private function checkExemptionModel(Config $config): void
    {
        if (! Value::bool($config->get('form-shield.exemption.enabled'))) {
            return;
        }

        $model = Value::string($config->get('form-shield.exemption.model'));

        if (! class_exists($model) || ! is_subclass_of($model, Model::class)) {
            $this->reportFailure(
                sprintf('Exemption model [%s]', $model),
                'Not an Eloquent model, so the known-sender exemption never applies. Fix it, or set exemption.enabled to false.',
            );

            return;
        }

        $this->reportPass(sprintf('Exemption model [%s]', $model));
    }

    private function checkLogTable(Config $config, SubmissionRecorder $recorder): void
    {
        if (! Value::bool($config->get('form-shield.store.auto'))) {
            return;
        }

        $model = $recorder->modelClass();
        $table = (new $model)->getTable();

        try {
            $exists = Schema::hasTable($table);
        } catch (Throwable $e) {
            $this->reportFailure('Log table', 'store.auto is on, but the database could not be reached: '.$e->getMessage());

            return;
        }

        if (! $exists) {
            $this->reportFailure(
                sprintf('Log table [%s]', $table),
                'store.auto is on, but the table does not exist, so every inspection throws. Run: php artisan form-shield:install --log --migrate',
            );

            return;
        }

        if (! Schema::hasColumn($table, 'ip_hash')) {
            $this->reportWarning(
                sprintf('Log table [%s]', $table),
                'Still on the 1.x schema, so identifier hashes are not stored. Run: php artisan vendor:publish --tag=form-shield-v2-migration && php artisan migrate',
            );

            return;
        }

        if (! Schema::hasColumn($table, 'spam_held')) {
            $this->reportWarning(
                sprintf('Log table [%s]', $table),
                'No spam_held column, so actions held with Verdict::unlessSpam() cannot be stored and are dropped. Run: php artisan vendor:publish --tag=form-shield-v2-migration && php artisan migrate',
            );

            return;
        }

        $this->reportPass(sprintf('Log table [%s]', $table));
    }

    /**
     * Deferred signals run in a re-score queued when a verdict is saved on a
     * record. With the log off they run only for the verdicts the app saves.
     */
    private function checkDeferredSignals(Config $config): void
    {
        if (Value::bool($config->get('form-shield.store.auto'))) {
            return;
        }

        $profile = Profile::resolve('default', Value::map($config->get('form-shield')));

        if (! $profile->runsSignal('no_mx') || Value::bool($profile->option('no_mx', 'inline'))) {
            return;
        }

        $this->reportWarning(
            'Deferred signal [no_mx]',
            'store.auto is off, so it runs only for verdicts saved with createWithVerdict(), applyVerdict() or FormShield::record(). Turn store.auto on, or set signals.no_mx.options.inline to true to run it before the response as in 1.x.',
        );
    }

    /** The `campaign` and `reputation` signals stay quiet, without a failure, until their table exists. */
    private function checkReputationTable(Config $config): void
    {
        $uses = array_filter(
            $this->profileNames($config),
            static function (string $name) use ($config): bool {
                $profile = Profile::resolve($name, Value::map($config->get('form-shield')));

                return $profile->runsSignal('campaign') || $profile->runsSignal('reputation');
            },
        );

        if ($uses === []) {
            return;
        }

        $check = sprintf('Reputation table [%s]', ReputationTable::NAME);

        try {
            $exists = Schema::hasTable(ReputationTable::NAME);
        } catch (Throwable $e) {
            $this->reportWarning($check, 'The campaign or reputation signal is on, but the database could not be reached: '.$e->getMessage());

            return;
        }

        if (! $exists) {
            $this->reportWarning(
                $check,
                'Missing, so campaign and reputation never fire, and review labels teach nothing. Run: php artisan vendor:publish --tag=form-shield-reputation-migration && php artisan migrate',
            );

            return;
        }

        $this->reportPass($check);
    }

    private function checkPcreJit(): void
    {
        if (! filter_var(ini_get('pcre.jit'), FILTER_VALIDATE_BOOLEAN)) {
            $this->reportWarning('pcre.jit', 'Off in this CLI PHP; check your web PHP too. The text checks still work, but run slower on long messages.');

            return;
        }

        $this->reportPass('pcre.jit');
    }

    /** @return list<string> `default`, then every config profile. */
    private function profileNames(Config $config): array
    {
        return array_values(array_unique(['default', ...array_map(strval(...), array_keys(Value::map($config->get('form-shield.profiles'))))]));
    }

    private function reportPass(string $check): void
    {
        $this->components->twoColumnDetail(OutputFormatter::escape($check), '<fg=green;options=bold>OK</>');
    }

    private function reportSkip(string $check, string $why): void
    {
        $this->components->twoColumnDetail(OutputFormatter::escape($check), '<fg=gray>'.OutputFormatter::escape($why).'</>');
    }

    private function reportInfo(string $check, string $hint): void
    {
        $this->components->twoColumnDetail(OutputFormatter::escape($check), '<fg=blue;options=bold>INFO</>');
        $this->hint($hint);
    }

    private function reportWarning(string $check, string $hint): void
    {
        $this->components->twoColumnDetail(OutputFormatter::escape($check), '<fg=yellow;options=bold>WARN</>');
        $this->hint($hint);
    }

    private function reportFailure(string $check, string $hint): void
    {
        $this->failures++;

        $this->components->twoColumnDetail(OutputFormatter::escape($check), '<fg=red;options=bold>FAIL</>');
        $this->hint($hint);
    }

    private function hint(string $hint): void
    {
        $this->line('  <fg=gray>⇂ '.OutputFormatter::escape($hint).'</>');
    }
}
