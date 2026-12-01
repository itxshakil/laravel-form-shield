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
