<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class UpgradeCommandTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        parent::setUp();

        $this->root = sys_get_temp_dir().'/form-shield-upgrade-'.bin2hex(random_bytes(4));

        foreach (['config', 'app/Models', 'routes', 'resources/views', 'database/migrations'] as $directory) {
            mkdir($this->root.'/'.$directory, 0777, true);
        }

        $this->app->setBasePath($this->root);
        $this->app->useEnvironmentPath($this->root);

        file_put_contents($this->root.'/config/form-shield.php', <<<'PHP'
<?php

return [
    'threshold' => 6,
    'min_seconds' => env('FORM_SHIELD_MIN_SECONDS', 5),
    'max_age_seconds' => 7200,
    'weights' => ['no_js' => 1, 'honeypot' => 9],
    'allowed_scripts' => ['Latin', 'Cyrillic'],
    'email_dns_check' => false,
    'content' => ['max_links' => 4],
    'profiles' => [
        'default' => [],
        'newsletter' => ['threshold' => 3],
    ],
];
PHP);
    }

    protected function tearDown(): void
    {
        (new Filesystem)->deleteDirectory($this->root);
        (new Filesystem)->deleteDirectory(storage_path('app/form-shield'));
        unset($_SERVER['FORM_SHIELD_LEGACY_UNTIL'], $_ENV['FORM_SHIELD_LEGACY_UNTIL']);

        parent::tearDown();
    }

    /** @return array<string, mixed> */
    private function loadV2(): array
    {
        $config = require $this->root.'/config/form-shield.php';
        self::assertIsArray($config);

        return $config;
    }

    /** @return list<string> */
    private function migrations(): array
    {
        return array_map(basename(...), glob($this->root.'/database/migrations/*.php') ?: []);
    }

    private function upgrade(array $options = []): string
    {
        Artisan::call('form-shield:upgrade', $options + ['--no-interaction' => true]);

        return Artisan::output();
    }

    #[Test]
    public function the_config_is_backed_up_and_rewritten(): void
    {
        $before = (string) file_get_contents($this->root.'/config/form-shield.php');
        $start = time();

        $this->upgrade();

        // Nothing but the config itself stays in config/: every file there is loaded as config.
        self::assertSame(['form-shield.php'], array_map(basename(...), glob($this->root.'/config/*') ?: []));
        self::assertSame($before, file_get_contents(storage_path('app/form-shield/form-shield.v1.php')));
        self::assertFileExists($this->root.'/form-shield.v1-overrides.php');

        $config = $this->loadV2();

        self::assertSame(6, $config['threshold']);
        self::assertSame(7200, $config['max_age_seconds']);
        self::assertSame(['Latin', 'Cyrillic'], $config['signals']['foreign_script']['options']['scripts']);
        self::assertSame(1, $config['signals']['no_js']['weight']);
        self::assertSame(9, $config['signals']['honeypot']['weight']);
        self::assertFalse($config['signals']['no_mx']['enabled']);
        self::assertSame(4, $config['signals']['excessive_links']['options']['max_links']);
        self::assertArrayNotHasKey('weights', $config);
        self::assertSame(3, $config['profiles']['newsletter']['threshold']);
        self::assertArrayHasKey('no_js', $config['signals']);
        self::assertIsInt($config['tokens']['legacy_until']);
        self::assertGreaterThanOrEqual($start + 7200, $config['tokens']['legacy_until']);
        self::assertLessThanOrEqual(time() + 7200, $config['tokens']['legacy_until']);
        self::assertFalse($config['tokens']['single_use']);
    }

    #[Test]
    public function env_calls_survive_the_rewrite(): void
    {
        $this->upgrade();

        self::assertStringContainsString("env('FORM_SHIELD_MIN_SECONDS', 5)", (string) file_get_contents($this->root.'/form-shield.v1-overrides.php'));
        self::assertSame(5, $this->loadV2()['min_seconds']);
    }

    #[Test]
    public function an_env_call_stays_on_its_own_key_path(): void
    {
        file_put_contents($this->root.'/config/form-shield.php', <<<'PHP'
<?php

return [
    'threshold' => env('FORM_SHIELD_THRESHOLD', 6),
    'profiles' => [
        'newsletter' => ['threshold' => 3],
    ],
];
PHP);

        $this->upgrade();
        $config = $this->loadV2();

        self::assertSame(6, $config['threshold']);
        self::assertSame(3, $config['profiles']['newsletter']['threshold']);
    }

    #[Test]
    public function a_list_from_1x_replaces_the_default_list_whole(): void
    {
        file_put_contents($this->root.'/config/form-shield.php', <<<'PHP'
<?php

return [
    'inputs' => ['message' => ['enquiry']],
    'rate_limits' => ['allowlist' => []],
];
PHP);

        $this->upgrade();

        self::assertSame(['enquiry'], $this->loadV2()['inputs']['message']);
    }

    #[Test]
    public function the_grace_window_is_read_from_the_environment_at_deploy(): void
    {
        $this->upgrade();

        self::assertStringContainsString("env('FORM_SHIELD_LEGACY_UNTIL', ", (string) file_get_contents($this->root.'/form-shield.v1-overrides.php'));

        $_SERVER['FORM_SHIELD_LEGACY_UNTIL'] = '1900000000';

        self::assertSame('1900000000', (string) $this->loadV2()['tokens']['legacy_until']);
    }

    #[Test]
    public function the_config_still_loads_once_the_overrides_file_is_folded_in_and_deleted(): void
    {
        $this->upgrade();
        unlink($this->root.'/form-shield.v1-overrides.php');

        self::assertSame(4, $this->loadV2()['threshold']);
    }

    #[Test]
    public function doctor_warns_when_the_config_loads_an_overrides_file_that_is_missing(): void
    {
        $this->upgrade();

        Artisan::call('form-shield:doctor');
        self::assertStringNotContainsString('1.x overrides', Artisan::output());

        // Deployed without the file: the 1.x settings silently fall back to the defaults.
        unlink($this->root.'/form-shield.v1-overrides.php');
        Artisan::call('form-shield:doctor');
        $output = Artisan::output();

        self::assertMatchesRegularExpression('/1\.x overrides \.+ WARN/', $output);
        self::assertStringContainsString('form-shield.v1-overrides.php', $output);
    }

    #[Test]
    public function it_tells_you_to_clear_the_config_cache(): void
    {
        self::assertStringContainsString('php artisan config:clear', $this->upgrade());
    }

    #[Test]
    public function it_does_not_ask_you_to_migrate_when_there_is_nothing_to_migrate(): void
    {
        Schema::create('form_shield_reputation', static function (Blueprint $table): void {
            $table->id();
        });

        self::assertStringNotContainsString('php artisan migrate`', $this->upgrade());
    }

    #[Test]
    public function an_existing_backup_is_not_overwritten_without_force(): void
    {
        @mkdir(storage_path('app/form-shield'), 0777, true);
        file_put_contents(storage_path('app/form-shield/form-shield.v1.php'), 'KEEP');
        $config = (string) file_get_contents($this->root.'/config/form-shield.php');

        $output = $this->upgrade();

        self::assertStringContainsString('form-shield.v1.php already exists', $output);
        self::assertSame('KEEP', file_get_contents(storage_path('app/form-shield/form-shield.v1.php')));
        self::assertSame($config, file_get_contents($this->root.'/config/form-shield.php'));

        $this->upgrade(['--force' => true]);

        self::assertSame($config, file_get_contents(storage_path('app/form-shield/form-shield.v1.php')));
    }

    /** What UPGRADING.md asks for after the first run: the overrides folded into the config, and the file deleted. */
    private function foldOverrides(): void
    {
        copy(__DIR__.'/../../config/form-shield.php', $this->root.'/config/form-shield.php');
        unlink($this->root.'/form-shield.v1-overrides.php');
    }

    #[Test]
    public function a_second_run_after_folding_the_overrides_skips_the_config(): void
    {
        $this->upgrade();
        $backup = (string) file_get_contents(storage_path('app/form-shield/form-shield.v1.php'));
        $this->foldOverrides();
        $folded = (string) file_get_contents($this->root.'/config/form-shield.php');

        foreach ([['--dry-run' => true], ['--dry-run' => true, '--force' => true], [], ['--force' => true]] as $options) {
            $status = Artisan::call('form-shield:upgrade', $options + ['--no-interaction' => true]);
            $output = Artisan::output();
            $label = json_encode($options);

            self::assertSame(0, $status, $label.$output);
            self::assertStringContainsString('already upgraded', $output, (string) $label);
            self::assertStringNotContainsString('already exists', $output, (string) $label);
            self::assertStringNotContainsString('Would back up', $output, (string) $label);
            self::assertSame($backup, file_get_contents(storage_path('app/form-shield/form-shield.v1.php')), (string) $label);
            self::assertSame($folded, file_get_contents($this->root.'/config/form-shield.php'), (string) $label);
            self::assertFileDoesNotExist($this->root.'/form-shield.v1-overrides.php');
        }
    }

    #[Test]
    public function an_upgraded_app_still_gets_a_missing_reputation_migration(): void
    {
        copy(__DIR__.'/../../config/form-shield.php', $this->root.'/config/form-shield.php');

        $output = $this->upgrade();

        self::assertStringContainsString('already upgraded', $output);
        self::assertCount(1, array_filter($this->migrations(), static fn (string $n): bool => str_ends_with($n, '_create_form_shield_reputation_table.php')));
    }

    #[Test]
    public function a_dry_run_after_the_migrations_were_written_says_so(): void
    {
        Schema::create('form_shield_submissions', static function (Blueprint $table): void {
            $table->id();
        });
        Schema::create('inquiries', static function (Blueprint $table): void {
            $table->id();
        });
        $this->writeModel('Inquiry');
        $this->upgrade();
        $written = $this->migrations();

        $output = $this->upgrade(['--dry-run' => true]);

        self::assertSame($written, $this->migrations());
        self::assertStringNotContainsString('Would write', $output);
        self::assertStringContainsString('The form_shield_submissions upgrade migration is already in database/migrations.', $output);
        self::assertStringContainsString('The 2.0 columns migration for [inquiries] is already in database/migrations.', $output);
    }

    #[Test]
    public function dry_run_changes_nothing(): void
    {
        Schema::create('form_shield_submissions', static function (Blueprint $table): void {
            $table->id();
        });
        $this->writeModel('Inquiry');
        Schema::create('inquiries', static function (Blueprint $table): void {
            $table->id();
        });
        file_put_contents($this->root.'/routes/web.php', "<?php\nif (\$verdict->isSpam) {}\n");
        $config = (string) file_get_contents($this->root.'/config/form-shield.php');

        $output = $this->upgrade(['--dry-run' => true]);

        self::assertSame($config, file_get_contents($this->root.'/config/form-shield.php'));
        self::assertFileDoesNotExist(storage_path('app/form-shield/form-shield.v1.php'));
        self::assertFileDoesNotExist($this->root.'/form-shield.v1-overrides.php');
        self::assertFileDoesNotExist($this->root.'/.env');
        self::assertSame([], $this->migrations());
        self::assertStringContainsString('routes/web.php:2', $output);
        self::assertStringContainsString('form_shield_submissions', $output);
        self::assertStringContainsString('inquiries', $output);
        self::assertStringNotContainsString('form_shield_reputation', $output);
        self::assertStringContainsString('dry run', strtolower($output));
    }

    #[Test]
    public function migrations_are_written_once(): void
    {
        Schema::create('form_shield_submissions', static function (Blueprint $table): void {
            $table->id();
        });
        Schema::create('inquiries', static function (Blueprint $table): void {
            $table->id();
        });
        $this->writeModel('Inquiry');
        $this->writeModel('Duplicate', table: 'inquiries');

        $this->upgrade();
        $this->upgrade();

        $names = $this->migrations();

        self::assertCount(2, $names, implode(', ', $names));
        self::assertCount(1, array_filter($names, static fn (string $n): bool => str_ends_with($n, '_upgrade_form_shield_to_v2.php')));
        self::assertCount(1, array_filter($names, static fn (string $n): bool => str_ends_with($n, '_add_spam_v2_columns_to_inquiries_table.php')));
    }

    #[Test]
    public function no_log_migration_without_the_log_table(): void
    {
        $this->upgrade();

        $names = $this->migrations();

        self::assertCount(1, $names);
        self::assertStringEndsWith('_create_form_shield_reputation_table.php', $names[0]);
    }

    #[Test]
    public function the_log_upgrade_brings_the_reputation_table_with_it(): void
    {
        Schema::create('form_shield_submissions', static function (Blueprint $table): void {
            $table->id();
        });

        $this->upgrade();
        $this->upgrade();

        self::assertSame([], array_filter($this->migrations(), static fn (string $n): bool => str_ends_with($n, '_create_form_shield_reputation_table.php')));
    }

    #[Test]
    public function a_log_upgrade_that_already_ran_without_the_reputation_table_gets_its_migration(): void
    {
        Schema::create('form_shield_submissions', static function (Blueprint $table): void {
            $table->id();
        });
        $name = '2026_01_01_000000_upgrade_form_shield_to_v2';
        file_put_contents($this->root.'/database/migrations/'.$name.'.php', '<?php return new class {};');
        $repository = app('migration.repository');

        if (! $repository->repositoryExists()) {
            $repository->createRepository();
        }

        $repository->log($name, 1);

        $this->upgrade();

        self::assertCount(1, array_filter($this->migrations(), static fn (string $n): bool => str_ends_with($n, '_create_form_shield_reputation_table.php')));
    }

    #[Test]
    public function no_reputation_migration_once_the_table_exists(): void
    {
        Schema::create('form_shield_reputation', static function (Blueprint $table): void {
            $table->id();
        });

        $this->upgrade();

        self::assertSame([], $this->migrations());
    }

    #[Test]
    public function the_hash_key_is_generated(): void
    {
        $this->upgrade();

        self::assertMatchesRegularExpression('/^FORM_SHIELD_HASH_KEY=base64:\S{20,}$/m', (string) file_get_contents($this->root.'/.env'));
    }

    #[Test]
    public function an_existing_hash_key_is_kept(): void
    {
        file_put_contents($this->root.'/.env', "FORM_SHIELD_HASH_KEY=keepme\n");

        $this->upgrade();

        self::assertSame("FORM_SHIELD_HASH_KEY=keepme\n", file_get_contents($this->root.'/.env'));
    }

    #[Test]
    public function code_that_needs_changes_is_reported_with_file_and_line(): void
    {
        file_put_contents($this->root.'/app/Listener.php', <<<'PHP'
<?php

use Itxshakil\FormShield\Events\SubmissionQuarantined;
use Itxshakil\FormShield\Profile;

class Listener
{
    public function handle(SubmissionQuarantined $event): void
    {
        logger($event->submission->email());
    }
}

FormShield::extend('x', fn ($s, Profile $p) => true, 3);
PHP);
        file_put_contents($this->root.'/resources/views/page.blade.php', "<p>\n@if(\$verdict->isSpam)\nx\n@endif\n");
        file_put_contents($this->root.'/routes/web.php', "<?php\n\$a = \$v->isExpired;\n\$b = \$v->isRateLimited;\n\$c = VerdictStatus::Spam;\n");

        $output = $this->upgrade();

        foreach (['app/Listener.php:10', 'app/Listener.php:14', 'app/Listener.php:4', 'resources/views/page.blade.php:2', 'routes/web.php:2', 'routes/web.php:3', 'routes/web.php:4'] as $location) {
            self::assertStringContainsString($location, $output);
        }
    }

    #[Test]
    public function is_spam_on_a_submission_reviewed_event_is_not_reported(): void
    {
        file_put_contents($this->root.'/app/AuditReview.php', <<<'PHP'
<?php

use Itxshakil\FormShield\Events\SubmissionReviewed;

class AuditReview
{
    public function handle(SubmissionReviewed $event): void
    {
        logger($event->isSpam ? 'spam' : 'ham');
        logger($verdict->isSpam);
    }
}
PHP);

        $output = $this->upgrade();

        self::assertStringNotContainsString('app/AuditReview.php:9', $output);
        self::assertStringContainsString('app/AuditReview.php:10', $output);
    }

    #[Test]
    public function gitignored_files_are_not_scanned(): void
    {
        mkdir($this->root.'/.git');
        mkdir($this->root.'/resources/js/routes/form-shield', 0777, true);
        file_put_contents($this->root.'/.gitignore', "/resources/js/routes\n/app/Generated.php\n");
        file_put_contents($this->root.'/resources/js/routes/form-shield/index.ts', "export const formShield = { url: '/form-shield/fields' }\n");
        file_put_contents($this->root.'/resources/js/form.ts', "const fields = props.formShield\n");
        file_put_contents($this->root.'/app/Generated.php', "<?php\n\$a = \$v->isExpired;\n");

        $output = $this->upgrade();

        self::assertStringNotContainsString('routes/form-shield/index.ts', $output);
        self::assertStringNotContainsString('app/Generated.php', $output);
        self::assertStringContainsString('resources/js/form.ts:1', $output);
    }

    #[Test]
    public function an_app_profile_model_is_not_reported(): void
    {
        file_put_contents($this->root.'/app/ProfileController.php', <<<'PHP'
<?php

use App\Models\Profile;

class ProfileController
{
    public function show(Profile $profile): void {}
}
PHP);

        self::assertStringNotContainsString('ProfileController.php', $this->upgrade());
    }

    #[Test]
    public function a_livewire_component_naming_a_policy_is_reported(): void
    {
        file_put_contents($this->root.'/app/ContactForm.php', <<<'PHP'
<?php

class ContactForm
{
    public function save(): void
    {
        $verdict = $this->inspectFormShield('contact');
    }
}
PHP);

        $output = $this->upgrade();

        self::assertStringContainsString('app/ContactForm.php:7', $output);
        self::assertStringContainsString('formShieldProfile()', $output);
    }

    #[Test]
    public function forms_that_do_not_name_their_policy_get_a_note(): void
    {
        mkdir($this->root.'/resources/js/Pages', 0777, true);
        file_put_contents($this->root.'/resources/views/contact.blade.php', "<form>\n<x-form-shield />\n<x-form-shield profile=\"contact\" />\n</form>\n");
        file_put_contents($this->root.'/app/ContactController.php', "<?php\n\$a = FormShield::fields();\n\$b = FormShield::fieldSet();\n\$c = FormShield::fieldSet('contact');\n");
        file_put_contents($this->root.'/resources/js/Pages/Contact.vue', "<script setup>\nconst props = defineProps({ formShield: Object });\n</script>\n");
        file_put_contents($this->root.'/resources/js/app.js', "import './bootstrap';\n");

        $output = $this->upgrade();

        foreach (['resources/views/contact.blade.php:2', 'app/ContactController.php:2', 'app/ContactController.php:3', 'resources/js/Pages/Contact.vue:2'] as $location) {
            self::assertStringContainsString($location, $output);
        }

        foreach (['resources/views/contact.blade.php:3', 'app/ContactController.php:4', 'resources/js/app.js'] as $location) {
            self::assertStringNotContainsString($location, $output);
        }

        // Notes, not changes: these forms still work, as any policy accepts a default token.
        self::assertStringContainsString('No 1.x code found that needs changing.', $output);
        self::assertStringContainsString('4 note(s)', $output);
    }

    #[Test]
    public function a_component_tag_over_several_lines_is_read_whole(): void
    {
        file_put_contents($this->root.'/resources/views/contact.blade.php', implode("\n", [
            '<form>',
            '<x-form-shield',
            '    id="contact-shield"',
            '    profile="contact" />',
            '<x-form-shield',
            '    :class="$form->shieldClass"',
            '/>',
            '<x-form-shield :data="$form->extra" :profile="$form->policy" />',
            '</form>',
        ])."\n");

        $output = $this->upgrade();

        self::assertStringContainsString('resources/views/contact.blade.php:5', $output);

        foreach ([2, 8] as $line) {
            self::assertStringNotContainsString('resources/views/contact.blade.php:'.$line, $output);
        }

        self::assertStringContainsString('1 note(s)', $output);
    }

    #[Test]
    public function an_app_that_never_published_the_config_still_upgrades(): void
    {
        unlink($this->root.'/config/form-shield.php');
        file_put_contents($this->root.'/.env', 'APP_KEY=base64:'.base64_encode(str_repeat('k', 32))."\n");
        config()->set('form-shield.hash_key', null);

        $code = Artisan::call('form-shield:upgrade', ['--no-interaction' => true]);
        $output = Artisan::output();

        self::assertSame(0, $code, $output);
        self::assertStringContainsString('No published config/form-shield.php', $output);
        self::assertFileDoesNotExist($this->root.'/config/form-shield.php');
        self::assertStringContainsString('FORM_SHIELD_HASH_KEY=', (string) file_get_contents($this->root.'/.env'));
    }

    private function writeModel(string $name, ?string $table = null): void
    {
        $property = $table === null ? '' : "    protected \$table = '{$table}';\n";

        file_put_contents($this->root."/app/Models/{$name}.php", <<<PHP
<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;

class {$name} extends Model
{
    use HasSpamVerdict;
{$property}}
PHP);
    }
}
