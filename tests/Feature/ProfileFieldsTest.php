<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Blade;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use PHPUnit\Framework\Attributes\Test;

final class ProfileFieldsTest extends TestCase
{
    private function renamed(): void
    {
        config()->set('form-shield.profiles.webhook', [
            'requires_token' => false,
            'fields' => ['honeypot' => 'website'],
            'signals' => [],
        ]);
    }

    #[Test]
    public function a_profile_field_rename_keeps_the_honeypot_working(): void
    {
        config()->set('form-shield.profiles.probe', [
            'requires_token' => false,
            'fields' => ['honeypot' => 'website', 'timestamp' => '_fs_started', 'js' => '_fs_js'],
            'signals' => [],
        ]);

        $verdict = FormShield::inspect(Submission::fromArray(
            ['name' => 'Bot', 'email' => 'bot@gmail.com', 'website' => 'http://spam.example'],
            '203.0.113.9',
            'curl/8',
        ), 'probe');

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertContains('honeypot', $verdict->reasons());
    }

    #[Test]
    public function a_partial_rename_keeps_the_other_global_names(): void
    {
        $this->renamed();

        self::assertSame([
            'honeypot' => 'website',
            'timestamp' => '_fs_started',
            'js' => '_fs_js',
            'behaviour' => '_fs_behaviour',
        ], FormShield::fieldNames('webhook'));
        self::assertSame('form_reference', FormShield::fieldNames()['honeypot']);
        self::assertSame('form_reference', FormShield::fieldNames('default')['honeypot']);
    }

    #[Test]
    public function the_component_renders_the_profile_names(): void
    {
        config()->set('form-shield.profiles.contact', [
            'fields' => ['honeypot' => 'website', 'timestamp' => 'started', 'js' => 'js_marker', 'behaviour' => 'moves'],
        ]);

        $html = Blade::render('<form><x-form-shield profile="contact" /></form>');

        self::assertStringContainsString('name="website"', $html);
        self::assertStringNotContainsString('form_reference', $html);
        self::assertStringContainsString('name="js_marker" value="" data-form-shield-js', $html);
        self::assertStringContainsString('name="moves" value="" data-form-shield-behaviour', $html);
        self::assertSame(1, preg_match('/name="started" value="([^"]+)"/', $html, $m));
        self::assertTrue(app(Token::class)->verify(html_entity_decode($m[1]), 'contact')->valid);
    }

    #[Test]
    public function the_wire_component_binds_the_names_the_livewire_state_holds(): void
    {
        config()->set('form-shield.profiles.contact', [
            'fields' => ['honeypot' => 'website', 'js' => 'js_marker'],
        ]);

        $html = Blade::render('<form><x-form-shield wire profile="contact" /></form>');
        preg_match_all('/wire:model="formShield\.([^"]+)"/', $html, $bound);

        self::assertEqualsCanonicalizing(array_keys(FormShield::fields('contact')), $bound[1]);
    }

    #[Test]
    public function fields_and_field_set_use_the_profile_names(): void
    {
        $this->renamed();

        self::assertSame(['website', '_fs_started', '_fs_js', '_fs_behaviour'], array_keys(FormShield::fields('webhook')));

        $set = FormShield::fieldSet('webhook');
        self::assertSame('website', $set['names']['honeypot']);
        self::assertSame(['website', '_fs_started', '_fs_js', '_fs_behaviour'], array_keys($set['values']));
    }

    #[Test]
    public function a_renamed_profile_scores_a_real_person_as_clean(): void
    {
        config()->set('form-shield.profiles.contact', [
            'fields' => ['honeypot' => 'website', 'timestamp' => 'started', 'js' => 'js_marker'],
        ]);
        $token = app(Token::class)->mintAt(now()->getTimestamp() - 30, 'contact');

        $verdict = FormShield::inspect(Submission::fromArray([
            'name' => 'Jane Doe',
            'email' => 'jane@example.com',
            'message' => 'Hello, I would like a quote for hosting my small business website.',
            'website' => '',
            'started' => $token,
            'js_marker' => Token::marker($token),
        ], '203.0.113.9', 'Mozilla/5.0'), 'contact');

        self::assertSame(Action::Allow, $verdict->action, implode(',', $verdict->reasons()));
    }

    #[Test]
    public function the_testing_helper_posts_the_profile_names(): void
    {
        config()->set('form-shield.profiles.contact', ['fields' => ['timestamp' => 'started', 'js' => 'js_marker']]);

        self::assertSame(['started', 'js_marker'], array_keys($this->formShieldFields(profile: 'contact')));
    }
}
