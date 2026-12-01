<?php

declare(strict_types=1);

namespace Itxshakil\FormShield;

use Composer\InstalledVersions;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Foundation\CachesConfiguration;
use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Foundation\Console\AboutCommand;
use Illuminate\Http\Request;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Vite;
use Illuminate\Support\ServiceProvider;
use Itxshakil\FormShield\Console\ColumnsCommand;
use Itxshakil\FormShield\Console\DigestCommand;
use Itxshakil\FormShield\Console\DoctorCommand;
use Itxshakil\FormShield\Console\InstallCommand;
use Itxshakil\FormShield\Console\ReportCommand;
use Itxshakil\FormShield\Contracts\Inspector as InspectorContract;
use Itxshakil\FormShield\Contracts\MxResolver;
use Itxshakil\FormShield\Contracts\SenderExemption;
use Itxshakil\FormShield\Database\SpamColumns;
use Itxshakil\FormShield\Dns\NativeMxResolver;
use Itxshakil\FormShield\Enums\BuiltInSignal;
use Itxshakil\FormShield\Exemptions\KnownSenderExemption;
use Itxshakil\FormShield\Http\Controllers\FieldsController;
use Itxshakil\FormShield\Http\Middleware\InspectSubmission;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\View\Components\FormShield as FormShieldComponent;

final class FormShieldServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/form-shield.php', 'form-shield');
        $this->mergeNestedDefaults();

        // Token needs StringEncrypter, which the container resolves to the app's encrypter.
        $this->app->singleton(Token::class);
        $this->app->bindIf(MxResolver::class, NativeMxResolver::class);
        $this->app->bindIf(SenderExemption::class, KnownSenderExemption::class);
        $this->app->bindIf(InspectorContract::class, Inspector::class);

        $this->app->singleton(SignalRegistry::class, function (Application $app): SignalRegistry {
            $registry = new SignalRegistry($app);

            foreach (BuiltInSignal::cases() as $signal) {
                $registry->register($signal->value, $signal->signalClass());
            }

            return $registry;
        });

        $this->app->singleton(FormShield::class);
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__.'/../resources/views', 'form-shield');
        $this->loadTranslationsFrom(__DIR__.'/../resources/lang', 'form-shield');

        Blade::component('form-shield', FormShieldComponent::class);
        Blade::directive('formShieldScripts', static fn (): string => '<?php echo \\'.self::class.'::scriptTag(); ?>');

        SpamColumns::register();

        Request::macro('spamVerdict', function (): ?Verdict {
            /** @var Request $this */
            return app(FormShield::class)->verdict($this);
        });

        $this->callAfterResolving('router', static function (Router $router): void {
            $router->aliasMiddleware('form-shield', InspectSubmission::class);
        });

        if ($this->app->make('config')->get('form-shield.route.enabled')) {
            $this->registerRoute();
        }

        if ($this->app->runningInConsole()) {
            $this->commands([ReportCommand::class, InstallCommand::class, ColumnsCommand::class, DoctorCommand::class, DigestCommand::class]);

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
        }
    }

    /** A section in `php artisan about`. */
    private function registerAboutSection(): void
    {
        AboutCommand::add('Form Shield', static function (): array {
            $config = app('config');
            $on = static fn (mixed $value): string => Value::bool($value) ? '<fg=green;options=bold>ENABLED</>' : 'OFF';

            return [
                'Version' => InstalledVersions::isInstalled('itxshakil/laravel-form-shield')
                    ? (InstalledVersions::getPrettyVersion('itxshakil/laravel-form-shield') ?? 'unknown')
                    : 'unknown',
                'Threshold' => (string) Value::int($config->get('form-shield.threshold'), 4),
                'Profiles' => implode(', ', array_unique(['default', ...array_map(strval(...), array_keys(Value::map($config->get('form-shield.profiles'))))])),
                'Known-sender exemption' => $on($config->get('form-shield.exemption.enabled')),
                'Email DNS check' => $on($config->get('form-shield.email_dns_check')),
                'Content signals' => $on($config->get('form-shield.content.signals')),
                'Auto-store' => $on($config->get('form-shield.store.auto')),
                'Fields endpoint' => $on($config->get('form-shield.route.enabled')),
            ];
        });
    }

    /**
     * mergeConfigFrom() is shallow: a published `weights` map replaces the
     * package's whole map, so a signal added in a later version would score 0
     * until its weight was copied in by hand. The package's maps go under the
     * published ones, one level deep. Lists and `profiles` are left alone.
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

            if ($key === 'profiles' || ! is_array($default) || array_is_list($default) || ! is_array($published) || array_is_list($published)) {
                continue;
            }

            $config->set('form-shield.'.$key, array_replace($default, $published));
        }
    }

    /** The inline shield script, carrying Vite's CSP nonce when one is set. */
    public static function scriptTag(): string
    {
        static $script = null;

        $script ??= (string) file_get_contents(__DIR__.'/../resources/js/form-shield.js');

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
}
