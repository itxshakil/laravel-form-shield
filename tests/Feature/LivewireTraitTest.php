<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Livewire\WithFormShield;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\User;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

/**
 * Exercises the trait without Livewire installed. Livewire calls
 * mountWithFormShield() itself, and syncs formShield from wire:model.
 */
final class LivewireTraitTest extends TestCase
{
    use CreatesTables;

    private function makeComponent(): object
    {
        return new class
        {
            use WithFormShield;

            public string $name = 'Jane Doe';

            public string $email = 'jane@example.com';

            public string $message = 'I would like to ask about your VPS plans please.';

            public function all(): array
            {
                return ['name' => $this->name, 'email' => $this->email, 'message' => $this->message, 'formShield' => $this->formShield];
            }

            public function save(string $profile = 'default', ?array $data = null): Verdict
            {
                return $this->inspectFormShield($profile, $data);
            }

            public function reset(): void
            {
                $this->resetFormShield();
            }

            /** What the browser does: the shield script copies the token on first input. */
            public function arm(): void
            {
                $this->formShield['_fs_js'] = $this->formShield['_fs_started'];
            }
        };
    }

    #[Test]
    public function mount_mints_fields_into_component_state(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();

        self::assertSame(['form_reference', '_fs_started', '_fs_js', '_fs_behaviour'], array_keys($component->formShield));
        self::assertNotSame('', $component->formShield['_fs_started']);
    }

    #[Test]
    public function a_renamed_profile_mints_and_reads_its_own_names(): void
    {
        config()->set('form-shield.profiles.contact', ['fields' => ['honeypot' => 'website', 'js' => 'js_marker']]);
        $component = new class
        {
            use WithFormShield;

            public string $name = 'Bot';

            public function all(): array
            {
                return ['name' => $this->name, 'formShield' => $this->formShield];
            }

            protected function formShieldProfile(): string
            {
                return 'contact';
            }

            public function save(): Verdict
            {
                return $this->inspectFormShield();
            }
        };
        $component->mountWithFormShield();

        self::assertSame(['website', '_fs_started', 'js_marker', '_fs_behaviour'], array_keys($component->formShield));

        $component->formShield['website'] = 'http://spam.example';
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        self::assertContains('honeypot', $component->save()->reasons());
    }

    #[Test]
    public function an_armed_human_submission_is_clean(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->arm();

        Carbon::setTestNow(Carbon::now()->addSeconds(20));

        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        self::assertTrue($component->save()->passes());
    }

    #[Test]
    public function the_behaviour_summary_and_request_headers_reach_the_signals(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->arm();
        $component->formShield['_fs_behaviour'] = 'v1.400.0.1';

        Carbon::setTestNow(Carbon::now()->addSeconds(20));

        $this->app->instance('request', Request::create('https://shop.test/livewire/update', 'POST', server: [
            'HTTP_USER_AGENT' => 'Mozilla/5.0',
            'HTTP_ORIGIN' => 'https://elsewhere.test',
            'HTTP_ACCEPT_LANGUAGE' => 'en',
        ]));

        $verdict = $component->save();
        $signals = array_map(static fn (Finding $finding): string => $finding->signal, $verdict->findings);

        self::assertContains('behaviour', $signals);
        self::assertContains('header_mismatch', $signals);
        self::assertTrue($verdict->passes());
    }

    #[Test]
    public function a_component_with_a_named_profile_mints_inspects_and_resets_for_it(): void
    {
        config(['form-shield.profiles.contact' => []]);

        $component = new class
        {
            use WithFormShield;

            public string $name = 'Jane Doe';

            public string $email = 'jane@example.com';

            public string $message = 'I would like to ask about your VPS plans please.';

            public function all(): array
            {
                return ['name' => $this->name, 'email' => $this->email, 'message' => $this->message];
            }

            protected function formShieldProfile(): string
            {
                return 'contact';
            }

            public function save(): Verdict
            {
                return $this->inspectFormShield();
            }

            public function reset(): void
            {
                $this->resetFormShield();
            }
        };

        $component->mountWithFormShield();
        $component->formShield['_fs_js'] = Token::marker($component->formShield['_fs_started']);
        Carbon::setTestNow(Carbon::now()->addSeconds(20));
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        $verdict = $component->save();

        self::assertSame('contact', $verdict->profile);
        self::assertTrue($verdict->passes(), json_encode($verdict));

        $component->reset();

        self::assertSame('contact', base64_decode(strtr(explode('.', $component->formShield['_fs_started'])[2], '-_', '+/')));
    }

    #[Test]
    public function an_unchanged_1x_component_naming_its_policy_keeps_passing(): void
    {
        config(['form-shield.profiles.contact' => []]);

        // No formShieldProfile(): mount minted a `default` token, as 1.x components do.
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->formShield['_fs_js'] = Token::marker($component->formShield['_fs_started']);
        Carbon::setTestNow(Carbon::now()->addSeconds(20));
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        $verdict = $component->save('contact');

        self::assertSame('contact', $verdict->profile);
        self::assertTrue($verdict->passes(), json_encode($verdict));
    }

    #[Test]
    public function a_component_that_names_its_policy_accepts_a_default_token_but_not_another_policys(): void
    {
        config(['form-shield.profiles.contact' => []]);

        $component = new class
        {
            use WithFormShield;

            public function all(): array
            {
                return ['name' => 'Jane Doe', 'email' => 'jane@example.com', 'message' => 'I would like to ask about your VPS plans please.'];
            }

            protected function formShieldProfile(): string
            {
                return 'contact';
            }

            public function save(): Verdict
            {
                return $this->inspectFormShield();
            }
        };
        $component->mountWithFormShield();

        // A token for another named policy is refused.
        $component->formShield = \Itxshakil\FormShield\Facades\FormShield::fields('newsletter');
        $component->formShield['_fs_js'] = Token::marker($component->formShield['_fs_started']);
        Carbon::setTestNow(Carbon::now()->addSeconds(20));
        self::assertSame('no_token', $component->save()->reason);

        // A default token, from an unbound form, is accepted and labelled.
        $component->formShield = \Itxshakil\FormShield\Facades\FormShield::fields('default');
        $component->formShield['_fs_js'] = Token::marker($component->formShield['_fs_started']);
        Carbon::setTestNow(Carbon::now()->addSeconds(20));
        $verdict = $component->save();
        self::assertTrue($verdict->passes(), (string) json_encode($verdict));
        self::assertContains(Finding::UNBOUND_TOKEN, array_map(static fn (Finding $finding): string => $finding->signal, $verdict->findings));
    }

    #[Test]
    public function a_bot_that_fills_the_honeypot_is_flagged(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->formShield['form_reference'] = 'bot';

        Carbon::setTestNow(Carbon::now()->addSeconds(20));

        self::assertSame('honeypot', $component->save()->reason);
    }

    #[Test]
    public function an_instant_submit_is_too_fast(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->arm();

        self::assertSame('too_fast', $component->save()->reason);
    }

    #[Test]
    public function explicit_data_is_scored_instead_of_public_properties(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->arm();

        Carbon::setTestNow(Carbon::now()->addSeconds(20));

        $verdict = $component->save(data: ['name' => 'www.spam.test', 'message' => 'x']);

        self::assertArrayHasKey('url_in_name', $verdict->signals);
    }

    #[Test]
    public function the_shield_cannot_be_overridden_by_form_data(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->formShield['form_reference'] = 'bot';

        Carbon::setTestNow(Carbon::now()->addSeconds(20));

        self::assertSame('honeypot', $component->save(data: ['form_reference' => ''])->reason);
    }

    #[Test]
    public function client_state_cannot_replace_the_scored_form_values(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->arm();
        $component->name = 'www.spam.test';

        // formShield is client-writable through wire:model.
        $component->formShield['name'] = 'Jane Doe';

        Carbon::setTestNow(Carbon::now()->addSeconds(20));
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        self::assertArrayHasKey('url_in_name', $component->save()->signals);
    }

    #[Test]
    public function client_state_cannot_borrow_a_customer_email(): void
    {
        $this->createTables();
        config()->set('form-shield.exemption.enabled', true);
        User::query()->create(['email' => 'customer@example.com']);

        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $component->arm();
        $component->name = 'www.spam.test';
        $component->email = 'bot@spam.test';
        $component->formShield['email'] = 'customer@example.com';

        Carbon::setTestNow(Carbon::now()->addSeconds(20));
        $this->app->instance('request', Request::create('/livewire/update', 'POST', server: ['HTTP_USER_AGENT' => 'Mozilla/5.0']));

        self::assertArrayNotHasKey('known_sender', $component->save()->signals);
    }

    #[Test]
    public function reset_mints_a_new_token(): void
    {
        $component = $this->makeComponent();
        $component->mountWithFormShield();
        $first = $component->formShield['_fs_started'];

        $component->reset();

        self::assertNotSame($first, $component->formShield['_fs_started']);
    }
}
