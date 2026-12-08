<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class DoctorCommandTest extends TestCase
{
    /** @return array{int, string} */
    private function doctor(): array
    {
        $code = Artisan::call('form-shield:doctor');

        return [$code, Artisan::output()];
    }

    #[Test]
    public function a_sound_setup_passes(): void
    {
        [$code, $output] = $this->doctor();

        self::assertSame(0, $code, $output);
        self::assertStringContainsString('No problems found.', $output);
    }

    #[Test]
    public function no_previous_keys_warns_that_rotating_app_key_breaks_open_forms(): void
    {
        config()->set('app.previous_keys', []);

        [$code, $output] = $this->doctor();

        self::assertSame(0, $code);
        self::assertStringContainsString('forms that are already open', $output);
        // Nothing to fix until a rotation: information, not a warning.
        self::assertMatchesRegularExpression('/APP_PREVIOUS_KEYS \.+ INFO/', $output);
        self::assertDoesNotMatchRegularExpression('/APP_PREVIOUS_KEYS \.+ WARN/', $output);
    }

    #[Test]
    public function a_field_set_by_a_1x_key_and_the_signals_block_warns(): void
    {
        config()->set('form-shield.weights', ['no_js' => 3]);
        config()->set('form-shield.signals.no_js.weight', 4);
        config()->set('form-shield.profiles.contact', [
            'busy_network_after' => 9,
            'signals' => ['busy_network' => ['options' => ['after' => 7]]],
        ]);

        [$code, $output] = $this->doctor();

        self::assertSame(0, $code, $output);
        self::assertMatchesRegularExpression('/Config 1\.x and signals keys \.+ WARN/', $output);
        self::assertStringContainsString('signals.no_js.weight', $output);
        self::assertMatchesRegularExpression('/Profile \[contact\] 1\.x and signals keys \.+ WARN/', $output);
        self::assertStringContainsString('signals.busy_network.options.after', $output);
    }

    #[Test]
    public function an_empty_signals_list_does_not_warn(): void
    {
        config()->set('form-shield.profiles.signup', ['signals' => []]);

        [, $output] = $this->doctor();

        self::assertStringNotContainsString('Profile [signup] signals list', $output);
    }

    #[Test]
    public function a_profile_field_rename_that_collides_fails(): void
    {
        config()->set('form-shield.profiles.webhook', ['fields' => ['honeypot' => 'website']]);
        [, $output] = $this->doctor();
        self::assertStringNotContainsString('Profile [webhook] fields', $output);

        config()->set('form-shield.profiles.webhook', ['fields' => ['honeypot' => 'email']]);
        [$status, $output] = $this->doctor();
        self::assertSame(0, $status, $output);
        self::assertMatchesRegularExpression('/Profile \[webhook\] fields \.+ WARN/', $output);
        self::assertStringContainsString('[email]', $output);

        config()->set('form-shield.profiles.webhook', ['fields' => ['honeypot' => '_token']]);
        [$status, $output] = $this->doctor();
        self::assertSame(1, $status);
        self::assertMatchesRegularExpression('/Profile \[webhook\] fields \.+ FAIL/', $output);

        config()->set('form-shield.profiles.webhook', ['fields' => ['js' => '_fs_started']]);
        [$status, $output] = $this->doctor();
        self::assertSame(1, $status);
        self::assertMatchesRegularExpression('/Profile \[webhook\] fields \.+ FAIL/', $output);
        self::assertStringContainsString('[_fs_started]', $output);
    }

    #[Test]
    public function a_profile_that_renames_its_fields_warns_that_its_forms_need_the_profile(): void
    {
        [, $output] = $this->doctor();
        self::assertStringNotContainsString('renamed fields', $output);

        config()->set('form-shield.profiles.webhook', ['fields' => ['honeypot' => 'website']]);
        config()->set('form-shield.profiles.contact', ['threshold' => 6]);
        [$status, $output] = $this->doctor();

        self::assertSame(0, $status, $output);
        self::assertMatchesRegularExpression('/Profile \[webhook\] renamed fields \.+ WARN/', $output);
        self::assertStringContainsString('<x-form-shield profile="webhook" />', $output);
        self::assertStringContainsString('[website]', $output);
        self::assertStringContainsString('formShieldProfile()', $output);
        self::assertStringNotContainsString('Profile [contact] renamed fields', $output);
    }

    #[Test]
    public function an_empty_shield_field_name_fails(): void
    {
        config()->set('form-shield.profiles.webhook', ['fields' => ['timestamp' => '']]);
        [$status, $output] = $this->doctor();
        self::assertSame(1, $status, $output);
        self::assertMatchesRegularExpression('/Profile \[webhook\] fields \.+ FAIL/', $output);
        self::assertStringContainsString('empty', $output);

        config()->set('form-shield.profiles', []);
        config()->set('form-shield.fields.js', '');
        [$status, $output] = $this->doctor();
        self::assertSame(1, $status, $output);
        self::assertMatchesRegularExpression('/Profile \[default\] fields \.+ FAIL/', $output);
    }

    #[Test]
    public function a_profile_honeypot_rename_autofill_would_fill_warns(): void
    {
        config()->set('form-shield.profiles.webhook', ['fields' => ['honeypot' => 'company_website']]);

        [, $output] = $this->doctor();

        self::assertMatchesRegularExpression('/Honeypot name \[company_website\] \(webhook\) \.+ WARN/', $output);
    }

    #[Test]
    public function a_1x_signals_list_that_leaves_out_v2_signals_warns(): void
    {
        config()->set('form-shield.profiles.contact', ['signals' => ['no_js', 'duplicate']]);

        [, $output] = $this->doctor();

        self::assertStringContainsString('Profile [contact] signals list', $output);
        self::assertStringContainsString('campaign', $output);
        // A 1.x signal left out was the list's choice; the classifier is off.
        self::assertStringNotContainsString('gibberish', $output);
        self::assertStringNotContainsString('classifier', $output);
        self::assertStringNotContainsString('Profile [default] signals list', $output);

        config()->set('form-shield.classifier.enabled', true);
        [, $output] = $this->doctor();

        self::assertMatchesRegularExpression('/leaves out [^\n]*classifier/', $output);
    }

    #[Test]
    public function pulse_with_events_off_warns(): void
    {
        if (! class_exists(\Laravel\Pulse\Pulse::class)) {
            self::markTestSkipped('laravel/pulse is not installed.');
        }

        [, $output] = $this->doctor();
        self::assertStringNotContainsString('Pulse card', $output);

        config()->set('form-shield.events', false);
        [, $output] = $this->doctor();

        self::assertStringContainsString('Pulse card', $output);
        self::assertStringContainsString('form-shield.events', $output);
    }

    #[Test]
    public function a_1x_key_beside_the_default_signals_block_does_not_warn(): void
    {
        // The package's own signals block is always merged in: only a changed value counts as set.
        config()->set('form-shield.weights', ['no_js' => 3]);
        config()->set('form-shield.profiles.contact', ['weights' => ['no_js' => 1], 'signals' => ['duplicate' => ['weight' => 2]]]);

        [, $output] = $this->doctor();

        self::assertStringNotContainsString('1.x and signals keys', $output);
    }

    #[Test]
    public function previous_keys_pass(): void
    {
        config()->set('app.previous_keys', ['base64:'.base64_encode(str_repeat('o', 32))]);

        [, $output] = $this->doctor();

        self::assertStringNotContainsString('forms that are already open', $output);
    }

    #[Test]
    public function a_legacy_window_longer_than_a_token_lives_warns(): void
    {
        config()->set('form-shield.tokens.legacy_until', now()->addDays(30)->getTimestamp());

        [$code, $output] = $this->doctor();

        self::assertSame(0, $code);
        self::assertStringContainsString('tokens.legacy_until', $output);
        self::assertStringContainsString('WARN', $output);
    }

    #[Test]
    public function a_legacy_window_within_a_token_lifetime_passes(): void
    {
        config()->set('form-shield.tokens.legacy_until', now()->addHour()->getTimestamp());

        [, $output] = $this->doctor();

        self::assertStringContainsString('tokens.legacy_until', $output);
        self::assertStringNotContainsString('past the', $output);
    }

    #[Test]
    public function no_mx_without_storage_or_inline_warns_that_it_may_never_run(): void
    {
        config()->set('form-shield.store.auto', false);

        [$code, $output] = $this->doctor();

        self::assertSame(0, $code);
        self::assertStringContainsString('Deferred signal [no_mx]', $output);
        self::assertStringContainsString('options.inline', $output);
    }

    #[Test]
    public function no_mx_inline_does_not_warn(): void
    {
        config()->set('form-shield.signals.no_mx.options.inline', true);

        [, $output] = $this->doctor();

        self::assertStringNotContainsString('Deferred signal [no_mx]', $output);
    }

    #[Test]
    public function an_autofill_prone_honeypot_name_warns_without_failing(): void
    {
        config()->set('form-shield.fields.honeypot', 'fax_number');

        [$code, $output] = $this->doctor();

        self::assertSame(0, $code);
        self::assertStringContainsString('[fax_number]', $output);
        self::assertStringContainsString('WARN', $output);
    }

    #[Test]
    public function an_array_cache_outside_local_fails(): void
    {
        $this->app['env'] = 'production';

        [$code, $output] = $this->doctor();

        self::assertSame(1, $code);
        self::assertStringContainsString('forgets everything after each request', $output);
    }

    #[Test]
    public function a_missing_exemption_model_fails(): void
    {
        config()->set('form-shield.exemption.enabled', true);
        config()->set('form-shield.exemption.model', 'App\\Models\\Missing');

        [$code, $output] = $this->doctor();

        self::assertSame(1, $code);
        self::assertStringContainsString('Exemption model [App\\Models\\Missing]', $output);
    }

    #[Test]
    public function auto_store_without_the_table_fails(): void
    {
        config()->set('form-shield.store.auto', true);

        [$code, $output] = $this->doctor();

        self::assertSame(1, $code);
        self::assertStringContainsString('Log table [form_shield_submissions]', $output);
    }

    #[Test]
    public function a_missing_app_key_fails(): void
    {
        config()->set('app.key', '');

        self::assertSame(1, $this->doctor()[0]);
    }

    #[Test]
    public function a_weight_at_the_threshold_warns(): void
    {
        config()->set('form-shield.profiles.contact', ['threshold' => 3]);

        [, $output] = $this->doctor();

        self::assertStringContainsString('Profile [contact] weight honeypot_with_js', $output);
    }

    #[Test]
    public function an_unknown_agent_policy_warns(): void
    {
        config()->set('form-shield.profiles.contact', ['agent_policy' => 'welcome']);

        [, $output] = $this->doctor();

        self::assertStringContainsString('Profile [contact] agent_policy', $output);
        self::assertStringContainsString('[welcome] is not one of allow, score, block', $output);
    }

    #[Test]
    public function a_challenge_band_not_under_the_quarantine_band_warns(): void
    {
        config()->set('form-shield.profiles.contact', ['challenge_above' => 5, 'quarantine_above' => 5]);

        [, $output] = $this->doctor();

        self::assertStringContainsString('Profile [contact] bands', $output);
    }

    #[Test]
    public function the_pcre_jit_check_reads_the_ini_value(): void
    {
        $jit = (string) ini_get('pcre.jit');

        try {
            ini_set('pcre.jit', '1');
            self::assertMatchesRegularExpression('/pcre\.jit \.+ OK/', $this->doctor()[1]);

            ini_set('pcre.jit', '0');
            self::assertMatchesRegularExpression('/pcre\.jit \.+ WARN/', $this->doctor()[1]);
        } finally {
            ini_set('pcre.jit', $jit);
        }
    }

    #[Test]
    public function about_lists_the_package(): void
    {
        Artisan::call('about', ['--only' => 'form shield']);

        self::assertStringContainsString('Known-sender exemption', Artisan::output());
    }
}
