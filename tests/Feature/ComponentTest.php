<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Vite;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use PHPUnit\Framework\Attributes\Test;

final class ComponentTest extends TestCase
{
    #[Test]
    public function it_renders_an_accessible_honeypot_and_a_valid_token(): void
    {
        $html = Blade::render('<form><x-form-shield /></form>');

        self::assertStringContainsString('name="form_reference"', $html);
        self::assertStringContainsString('tabindex="-1"', $html);
        self::assertStringContainsString('aria-hidden="true"', $html);
        self::assertStringContainsString('autocomplete="off"', $html);
        self::assertStringContainsString('left:-9999px', $html);
        self::assertStringContainsString('data-form-shield-js', $html);

        preg_match('/name="_fs_started" value="([^"]+)"/', $html, $m);
        self::assertNotEmpty($m[1] ?? null);
        $result = app(Token::class)->verify(html_entity_decode($m[1]), 'default');
        self::assertTrue($result->valid);
        self::assertSame(now()->getTimestamp(), $result->issuedAt);
    }

    #[Test]
    public function it_renders_an_empty_behaviour_field_for_the_script_to_fill(): void
    {
        $html = Blade::render('<form><x-form-shield /></form>');

        self::assertMatchesRegularExpression('/<input type="hidden" name="_fs_behaviour" value="" data-form-shield-behaviour \/>/', $html);
    }

    #[Test]
    public function it_renders_refresh_attributes_only_when_the_route_is_enabled(): void
    {
        self::assertStringNotContainsString('data-form-shield-refresh', Blade::render('<x-form-shield />'));

        config()->set('form-shield.route.enabled', true);
        config()->set('form-shield.route.name', 'form-shield.fields');
        app('router')->get('form-shield/fields', fn () => '')->name('form-shield.fields');
        app('router')->getRoutes()->refreshNameLookups();
        config()->set('form-shield.profiles.contact', ['max_age_seconds' => 900]);

        $html = Blade::render('<x-form-shield profile="contact" />');

        self::assertStringContainsString('data-form-shield-refresh="'.e(route('form-shield.fields', ['profile' => 'contact'])).'"', $html);
        self::assertStringContainsString('data-form-shield-expires="'.(now()->getTimestamp() + 900).'"', $html);
    }

    #[Test]
    public function it_mints_the_token_for_the_profile_attribute(): void
    {
        $html = Blade::render('<x-form-shield profile="contact" />');

        preg_match('/name="_fs_started" value="([^"]+)"/', $html, $m);
        $token = html_entity_decode($m[1] ?? '');

        self::assertTrue(app(Token::class)->verify($token, 'contact')->valid);
        self::assertFalse(app(Token::class)->verify($token, 'default')->valid);
    }

    #[Test]
    public function the_honeypot_opts_out_of_password_manager_autofill(): void
    {
        $html = Blade::render('<x-form-shield />');

        preg_match('/<input\s[^>]*name="form_reference"[^>]*>/', $html, $input);
        self::assertNotEmpty($input[0] ?? null);

        foreach (['data-1p-ignore', 'data-lpignore="true"', 'data-bwignore', 'data-form-type="other"'] as $attribute) {
            self::assertStringContainsString($attribute, $input[0]);
        }
    }

    #[Test]
    public function the_label_points_at_the_honeypot_and_ids_are_unique_per_render(): void
    {
        $html = Blade::render('<x-form-shield /><x-form-shield />');

        preg_match_all('/id="(form_reference-[a-z0-9]+)"/', $html, $ids);
        self::assertCount(2, array_unique($ids[1]));

        foreach ($ids[1] as $id) {
            self::assertStringContainsString('for="'.$id.'"', $html);
        }
    }

    #[Test]
    public function a_honeypot_class_replaces_the_inline_style(): void
    {
        config()->set('form-shield.honeypot_class', 'sr-trap');

        $html = Blade::render('<x-form-shield />');

        self::assertStringContainsString('class="sr-trap"', $html);
        self::assertStringNotContainsString('style=', $html);
    }

    #[Test]
    public function wire_mode_binds_livewire_models_instead_of_values(): void
    {
        $html = Blade::render('<x-form-shield wire />');

        self::assertStringContainsString('wire:model="formShield._fs_started"', $html);
        self::assertStringContainsString('wire:model="formShield._fs_js"', $html);
        self::assertStringContainsString('wire:model="formShield.form_reference"', $html);
        self::assertStringContainsString('wire:model="formShield._fs_behaviour"', $html);
        self::assertDoesNotMatchRegularExpression('/name="_fs_started" value=/', $html);
    }

    #[Test]
    public function the_script_directive_inlines_the_script_with_the_csp_nonce(): void
    {
        Vite::useCspNonce('abc123');

        $html = Blade::render('@formShieldScripts');

        self::assertStringContainsString('<script nonce="abc123">', $html);
        self::assertStringContainsString('data-form-shield-token', $html);
    }

    #[Test]
    public function the_script_directive_omits_the_nonce_when_none_is_set(): void
    {
        $html = Blade::render('@formShieldScripts');

        self::assertStringStartsWith('<script>', trim($html));
    }
}
