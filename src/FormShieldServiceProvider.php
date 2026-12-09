<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Composer\InstalledVersions;
use GuzzleHttp\ClientInterface;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Foundation\CachesConfiguration;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Database\Events\MigrationsEnded;
use Illuminate\Foundation\Console\AboutCommand;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Vite;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Challenges\ChallengeManager;
use Itxshakil\FormShield\Classifiers\LaravelAiClassifier;
use Itxshakil\FormShield\Classifiers\OpenAiCompatibleClassifier;
use Itxshakil\FormShield\Console\ColumnsCommand;
use Itxshakil\FormShield\Console\DigestCommand;
use Itxshakil\FormShield\Console\DoctorCommand;
use Itxshakil\FormShield\Console\InstallCommand;
use Itxshakil\FormShield\Console\PrivacyEraseCommand;
use Itxshakil\FormShield\Console\PrivacyExportCommand;
use Itxshakil\FormShield\Console\ReportCommand;
use Itxshakil\FormShield\Console\TuneCommand;
use Itxshakil\FormShield\Console\UpgradeCommand;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\Contracts\Classifier;
use Itxshakil\FormShield\Contracts\HostResolver;
use Itxshakil\FormShield\Contracts\Inspector as InspectorContract;
use Itxshakil\FormShield\Contracts\MxResolver;
use Itxshakil\FormShield\Contracts\Recorder;
use Itxshakil\FormShield\Contracts\SenderExemption;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Database\SpamColumns;
use Itxshakil\FormShield\Dns\NativeHostResolver;
use Itxshakil\FormShield\Dns\NativeMxResolver;
use Itxshakil\FormShield\Enums\BuiltInSignal;
use Itxshakil\FormShield\Exemptions\KnownSenderExemption;
use Itxshakil\FormShield\Http\Controllers\ChallengeController;
use Itxshakil\FormShield\Http\Controllers\FieldsController;
use Itxshakil\FormShield\Http\Controllers\FormDescriptionController;
use Itxshakil\FormShield\Http\Middleware\InspectSubmission;
use Itxshakil\FormShield\Pulse\FormShieldCard;
use Itxshakil\FormShield\Pulse\FormShieldRecorder;
use Itxshakil\FormShield\Storage\SubmissionRecorder;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\View\Components\FormShield as FormShieldComponent;
use Laravel\Pulse\Pulse;
use Laravel\Pulse\PulseServiceProvider;
use Livewire\LivewireManager;

final class FormShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/form-shield.php', 'form-shield');
        $this->mergeNestedDefaults();

        // Token needs StringEncrypter, which the container resolves to the app's encrypter.
        $this->app->singleton(Token::class);
        $this->app->bindIf(MxResolver::class, NativeMxResolver::class);
        $this->app->bindIf(HostResolver::class, NativeHostResolver::class);
        // The agent key directory uses Guzzle directly: it streams into a capped sink, which Laravel's Http fake does not honour.
        $this->app->when(KeyDirectory::class)->needs(ClientInterface::class)->give(static fn (): ClientInterface => KeyDirectory::client());
        $this->app->bindIf(SenderExemption::class, KnownSenderExemption::class);
        $this->app->bindIf(InspectorContract::class, Inspector::class);
        $this->app->bindIf(Recorder::class, SubmissionRecorder::class);
        $this->app->bindIf(Classifier::class, static fn (Application $app): Classifier => match ($driver = Value::string($app->make(Config::class)->get('form-shield.classifier.driver'), 'openai_compatible')) {
            'openai_compatible' => $app->make(OpenAiCompatibleClassifier::class),
            'laravel_ai' => $app->make(LaravelAiClassifier::class),
            default => throw new InvalidArgumentException(sprintf('Unknown form-shield.classifier.driver [%s]: use openai_compatible or laravel_ai, or bind your own %s.', $driver, Classifier::class)),
        });
        $this->app->singleton(ChallengeManager::class);
        $this->app->bindIf(ChallengeDriver::class, static fn (Application $app): ChallengeDriver => $app->make(ChallengeManager::class)->forPolicy());

        $this->app->singleton(SignalRegistry::class, function (Application $app): SignalRegistry {
            $registry = new SignalRegistry($app);

            foreach (BuiltInSignal::cases() as $signal) {
                $registry->register($signal->value, $signal->signalClass(), $signal->kind());
            }

            return $registry;
        });

        $this->app->singleton(PolicyRegistry::class);
        $this->app->singleton(FormShield::class);
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'form-shield');
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'form-shield');

        Blade::component('form-shield', FormShieldComponent::class);
        Blade::directive('formShieldTool', static fn (string $expression): string => '<?php echo app(\\'.FormShield::class.'::class)->toolAttributes('.$expression.'); ?>');
        Blade::directive('formShieldToolParam', static fn (string $expression): string => '<?php echo app(\\'.FormShield::class.'::class)->toolParamAttribute('.$expression.'); ?>');
        Blade::directive('formShieldScripts', static fn (): string => '<?php echo \\'.self::class.'::scriptTag(); ?>');

        SpamColumns::register();
        ReputationTable::register();

        // A migration run in this process may add what the probe remembered as missing.
        Event::listen(MigrationsEnded::class, ColumnProbe::flush(...));

        Request::macro('spamVerdict', function (): ?Verdict {
            /** @var Request $this */
            return app(FormShield::class)->verdict($this);
        });

        $this->callAfterResolving('router', static function (Router $router): void {
            $router->aliasMiddleware('form-shield', InspectSubmission::class);
        });

        if (Value::bool($this->app->make('config')->get('form-shield.route.enabled'))) {
            $this->registerRoute();
        }

        if (Value::bool($this->app->make('config')->get('form-shield.agents.descriptions.enabled'))) {
            $this->registerDescriptionRoute();
        }

        if (Value::bool($this->app->make('config')->get('form-shield.challenge.enabled'), true)) {
            $this->registerChallengeRoute();
        }

        $this->registerPulse();

        if ($this->app->runningInConsole()) {
            $this->commands([ReportCommand::class, InstallCommand::class, ColumnsCommand::class, DoctorCommand::class, DigestCommand::class, UpgradeCommand::class, TuneCommand::class, PrivacyExportCommand::class, PrivacyEraseCommand::class]);

            $this->registerAboutSection();

            $this->publishes([__DIR__.'/../config/form-shield.php' => config_path('form-shield.php')], 'form-shield-config');
            $this->publishes([__DIR__.'/../resources/views' => resource_path('views/vendor/form-shield')], 'form-shield-views');
            $this->publishes([__DIR__.'/../resources/lang' => $this->app->langPath('vendor/form-shield')], 'form-shield-lang');
            $this->publishes([__DIR__.'/../resources/js' => public_path('vendor/form-shield')], 'form-shield-assets');
            // The date is a placeholder: vendor:publish replaces it with the current time.
            $this->publishesMigrations([
                __DIR__.'/../database/migrations/create_form_shield_submissions_table.php.stub' => database_path('migrations/2026_01_01_000000_create_form_shield_submissions_table.php'),
            ], 'form-shield-migrations');
            // For apps that published the log table before 1.3. A separate tag,
            // because re-publishing the one above would add a second create migration.
            $this->publishesMigrations([
                __DIR__.'/../database/migrations/change_form_shield_submissions_payload_to_long_text.php.stub' => database_path('migrations/2026_01_01_000000_change_form_shield_submissions_payload_to_long_text.php'),
            ], 'form-shield-payload-migration');
            // For apps that published the log table before 2.0: hashed identifiers and the v2 verdict columns.
            $this->publishesMigrations([
                __DIR__.'/../database/migrations/upgrade_form_shield_to_v2.php.stub' => database_path('migrations/2026_01_01_000000_upgrade_form_shield_to_v2.php'),
            ], 'form-shield-v2-migration');
            // The local reputation table, for apps that set up storage before it existed.
            $this->publishesMigrations([
                __DIR__.'/../database/migrations/create_form_shield_reputation_table.php.stub' => database_path('migrations/2026_01_01_000000_create_form_shield_reputation_table.php'),
            ], 'form-shield-reputation-migration');
        }
    }

    /** A section in `php artisan about`. */
    private function registerAboutSection(): void
    {
        AboutCommand::add('Form Shield', static function (): array {
            $config = app('config');
            $profile = app(FormShield::class)->profile();
            $on = static fn (mixed $value): string => Value::bool($value) ? '<fg=green;options=bold>ENABLED</>' : 'OFF';

            return [
                'Version' => InstalledVersions::isInstalled('itxshakil/laravel-form-shield')
                    ? (InstalledVersions::getPrettyVersion('itxshakil/laravel-form-shield') ?? 'unknown')
                    : 'unknown',
                'Threshold' => (string) Value::int($config->get('form-shield.threshold'), 4),
                'Profiles' => implode(', ', array_unique(['default', ...array_map(strval(...), array_keys(Value::map($config->get('form-shield.profiles'))))])),
                'Known-sender exemption' => $on($config->get('form-shield.exemption.enabled')),
                'Email DNS check' => $on($profile->enabled('no_mx')),
                'Content signals' => $on($profile->enabled('excessive_links') || $profile->enabled('link_markup') || $profile->enabled('blocked_phrase')),
                'Auto-store' => $on($config->get('form-shield.store.auto')),
                'Fields endpoint' => $on($config->get('form-shield.route.enabled')),
                'Form descriptions' => $on($config->get('form-shield.agents.descriptions.enabled')),
            ];
        });
    }

    /**
     * mergeConfigFrom() is shallow: a published `rate_limits` map replaces the
     * package's whole map, so a key added in a later version would be missing
     * until it was copied in by hand. The package's maps go under the
     * published ones, one level deep. Lists and `profiles` are left alone.
     *
     * `signals` goes two levels deep, so a signal added in a later version
     * gets its block, and a published block missing a field gets the default.
     * A published 1.x config has no `signals`: it gets the package's block,
     * and its 1.x keys (`weights` and the rest) still apply over it. See
     * LegacyConfig.
     */
    private function mergeNestedDefaults(): void
    {
        if ($this->app instanceof CachesConfiguration && $this->app->configurationIsCached()) {
            return;
        }

        $config = $this->app->make('config');
        $defaults = Value::map(require __DIR__.'/../config/form-shield.php');

        foreach ($defaults as $key => $default) {
            $published = $config->get('form-shield.'.$key);

            if ($key === 'signals' && is_array($default) && is_array($published) && ! array_is_list($published)) {
                $config->set('form-shield.signals', $this->mergeSignals($default, $published));

                continue;
            }

            if ($key === 'profiles' || ! is_array($default) || array_is_list($default) || ! is_array($published) || array_is_list($published)) {
                continue;
            }

            $config->set('form-shield.'.$key, array_replace($default, $published));
        }
    }

    /**
     * @param  array<array-key, mixed>  $defaults
     * @param  array<array-key, mixed>  $published
     * @return array<array-key, mixed>
     */
    private function mergeSignals(array $defaults, array $published): array
    {
        $merged = $published;

        foreach ($defaults as $name => $default) {
            $block = $published[$name] ?? [];

            if (! is_array($default) || ! is_array($block)) {
                continue;
            }

            $merged[$name] = array_replace($default, $block);

            if (is_array($default['options'] ?? null) && is_array($block['options'] ?? null)) {
                $merged[$name]['options'] = array_replace($default['options'], $block['options']);
            }
        }

        return $merged;
    }

    /** The inline shield script (the published asset when present), carrying Vite's CSP nonce when one is set. */
    public static function scriptTag(): string
    {
        /** @var array<string, string> $cache One entry per resolved path and mtime. */
        static $cache = [];

        $published = public_path('vendor/form-shield/form-shield.js');
        $path = is_file($published) ? $published : __DIR__.'/../resources/js/form-shield.js';

        clearstatcache(true, $path);
        $key = $path.'|'.(int) filemtime($path);

        if (! isset($cache[$key])) {
            $cache = [$key => (string) file_get_contents($path)];
        }

        $script = $cache[$key];

        return app(ViewFactory::class)->make('form-shield::script', [
            'script' => $script,
            'nonce' => Vite::cspNonce(),
        ])->render();
    }

    private function registerRoute(): void
    {
        $config = $this->app->make('config');

        // name() before get(), so the route enters the name lookup when it's added.
        Route::name(Value::string($config->get('form-shield.route.name'), 'form-shield.fields'))
            ->middleware(Value::strings($config->get('form-shield.route.middleware')))
            ->get(Value::string($config->get('form-shield.route.uri'), 'form-shield/fields'), FieldsController::class);
    }

    /**
     * The Pulse recorder and card, only when Pulse is installed.
     * An app that lists the recorder in `pulse.recorders` itself keeps its own settings.
     */
    private function registerPulse(): void
    {
        if (! class_exists(Pulse::class) || ! class_exists(LivewireManager::class)) {
            return;
        }

        $config = $this->app->make(Config::class);

        if (Value::bool($config->get('pulse.enabled')) && ! array_key_exists(FormShieldRecorder::class, Value::map($config->get('pulse.recorders')))) {
            $this->app->make(Pulse::class)->register([FormShieldRecorder::class => []]);
        }

        $this->callAfterResolving('livewire', static function (LivewireManager $livewire): void {
            $livewire->component('form-shield-pulse', FormShieldCard::class);
        });

        // The card uses Pulse's x-pulse:: components, and `view:cache` compiles every registered
        // view, so its path joins the namespace only once Pulse's provider has registered them.
        $this->app->booted(function (Application $app): void {
            if ($app->getProviders(PulseServiceProvider::class) === []) {
                return;
            }

            $this->loadViewsFrom(__DIR__.'/../resources/views-pulse', 'form-shield');

            if ($app->runningInConsole()) {
                $this->publishes([__DIR__.'/../resources/views-pulse' => resource_path('views/vendor/form-shield')], 'form-shield-views');
            }
        });
    }

    /** The agent-facing form descriptions. Off by default: see docs/agents.md. */
    private function registerDescriptionRoute(): void
    {
        Route::name('form-shield.description')
            ->middleware(Value::strings($this->app->make('config')->get('form-shield.agents.descriptions.middleware')))
            ->get('.well-known/form-shield/{policy}', FormDescriptionController::class)
            ->where('policy', '[A-Za-z0-9._-]{1,64}');
    }

    /** Where a solved challenge is posted. Deliberately not in the `web` group: see ChallengeController. */
    private function registerChallengeRoute(): void
    {
        Route::name('form-shield.challenge')
            ->middleware(Value::strings($this->app->make('config')->get('form-shield.challenge.middleware')))
            ->post('form-shield/challenge/{parkedId}', ChallengeController::class)
            ->where('parkedId', '[A-Za-z0-9]{40}');
    }
}
