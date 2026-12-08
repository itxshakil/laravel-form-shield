<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use InvalidArgumentException;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Tests\TestCase;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use PHPUnit\Framework\Attributes\Test;

final class FormDescriptionTest extends TestCase
{
    /** @param \Illuminate\Foundation\Application $app */
    protected function enableDescriptions($app): void
    {
        $app['config']->set('form-shield.agents.descriptions.enabled', true);
    }

    protected function defineRoutes($router): void
    {
        $router->post('/contact', static fn (): string => 'ok')->name('contact.store');
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function the_description_lists_fields(): void
    {
        FormShield::policy('contact')->describe('Send a message to the support team.', [
            'email' => ['type' => 'email', 'required' => true, 'max_length' => 255, 'description' => 'Where we reply.'],
            'name' => 'string',
            'message' => ['type' => 'string', 'required' => true, 'max_length' => 5000],
            'copies' => 'integer',
        ], 'contact.store');

        $this->getJson('/.well-known/form-shield/contact')
            ->assertOk()
            ->assertHeader('Content-Type', 'application/json')
            ->assertHeader('Cache-Control', 'max-age=300, public')
            ->assertExactJson([
                'format' => 'form-shield-form-description',
                'version' => '1-experimental',
                'policy' => 'contact',
                'description' => 'Send a message to the support team.',
                'action' => 'http://localhost/contact',
                'method' => 'POST',
                'fields' => [
                    'type' => 'object',
                    'properties' => [
                        'email' => ['type' => 'string', 'format' => 'email', 'maxLength' => 255, 'description' => 'Where we reply.'],
                        'name' => ['type' => 'string'],
                        'message' => ['type' => 'string', 'maxLength' => 5000],
                        'copies' => ['type' => 'integer'],
                    ],
                    'required' => ['email', 'message'],
                ],
                'agents' => [
                    'policy' => 'score',
                    'authentication' => null,
                ],
            ]);
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function a_profile_can_describe_its_form_in_config(): void
    {
        config()->set('form-shield.profiles.quote', ['description' => [
            'purpose' => 'Ask for a quote.',
            'fields' => ['email' => ['type' => 'email', 'required' => true]],
            'action' => '/quote',
            'method' => 'post',
        ]]);

        $this->getJson('/.well-known/form-shield/quote')
            ->assertOk()
            ->assertJsonPath('description', 'Ask for a quote.')
            ->assertJsonPath('action', 'http://localhost/quote')
            ->assertJsonPath('method', 'POST')
            ->assertJsonPath('fields.required', ['email']);
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function code_wins_over_the_config_profile(): void
    {
        config()->set('form-shield.profiles.contact', ['description' => ['purpose' => 'From config.', 'fields' => []]]);
        FormShield::policy('contact')->describe('From code.', ['email' => 'email']);

        $this->getJson('/.well-known/form-shield/contact')
            ->assertOk()
            ->assertJsonPath('description', 'From code.')
            ->assertJsonPath('action', null);
    }

    #[Test]
    public function the_route_is_off_by_default(): void
    {
        FormShield::policy('contact')->describe('Send a message.', ['email' => 'email']);

        self::assertFalse(config('form-shield.agents.descriptions.enabled'));
        self::assertFalse(Route::has('form-shield.description'));
        $this->getJson('/.well-known/form-shield/contact')->assertNotFound();
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function undescribed_policies_are_not_found(): void
    {
        config()->set('form-shield.description', ['purpose' => 'Top level.', 'fields' => []]);
        config()->set('form-shield.profiles.default', ['description' => ['purpose' => 'Default form.', 'fields' => []]]);
        config()->set('form-shield.profiles.signup', ['threshold' => 5]);
        FormShield::policy('contact')->threshold(6);

        $unknown = $this->get('/.well-known/form-shield/no-such-form')->assertNotFound();
        $declared = $this->get('/.well-known/form-shield/contact')->assertNotFound();
        $profile = $this->get('/.well-known/form-shield/signup')->assertNotFound();
        $this->get('/.well-known/form-shield/'.str_repeat('a', 65))->assertNotFound();
        $this->get('/.well-known/form-shield/a%2Fb')->assertNotFound();

        self::assertSame($unknown->getContent(), $declared->getContent());
        self::assertSame($unknown->getContent(), $profile->getContent());
        self::assertNull(FormShield::profile('contact')->description());
        self::assertNull(FormShield::profile('signup')->description());
        $this->get('/.well-known/form-shield/default')->assertOk()->assertJsonPath('description', 'Default form.');
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function secrets_are_never_described(): void
    {
        config()->set('form-shield.agents.enabled', true);
        FormShield::policy('contact')
            ->threshold(37)
            ->signal('gibberish', weight: 29)
            ->allowAgents(['agent.example'])
            ->describe('Send a message.', [
                'email' => 'email',
                'form_reference' => 'string',
                '_fs_started' => 'string',
                '_fs_js' => 'string',
                '_fs_behaviour' => 'string',
                '_token' => 'string',
                '_method' => 'string',
            ]);

        $response = $this->getJson('/.well-known/form-shield/contact')->assertOk();
        $body = (string) $response->getContent();

        self::assertSame(['email'], array_keys((array) $response->json('fields.properties')));

        foreach (['form_reference', '_fs_started', '_fs_js', '_fs_behaviour', '_token', '_method', 'threshold', 'weight', 'weights', 'signals', 'gibberish', 'quarantine_above', 'challenge_above', 'agent.example', 'allowed_agents', 'origins'] as $secret) {
            self::assertStringNotContainsString('"'.$secret.'"', $body);
        }

        self::assertStringNotContainsString('37', $body);
        self::assertStringNotContainsString('29', $body);
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function the_description_states_the_agent_policy(): void
    {
        FormShield::policy('scored')->describe('Scored.', []);
        FormShield::policy('blocked')->blockAgents()->describe('Blocked.', []);
        FormShield::policy('open')->allowAgents()->describe('Open.', []);
        FormShield::policy('listed')->allowAgents(['agent.example'])->describe('Listed.', []);

        // Signatures are not verified while agents.enabled is off, so no signing is offered.
        // allow with no listed agent acts as score.
        $this->getJson('/.well-known/form-shield/open')
            ->assertJsonPath('agents', ['policy' => 'score', 'authentication' => null]);

        config()->set('form-shield.agents.enabled', true);

        $authentication = [
            'scheme' => 'web-bot-auth',
            'specification' => 'https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/',
            'tag' => 'web-bot-auth',
            'algorithm' => 'ed25519',
            'parameters' => ['created', 'expires', 'keyid', 'tag'],
            'covered_components' => ['all_of' => ['signature-agent'], 'one_of' => ['@authority', '@target-uri']],
            'max_validity_seconds' => 86400,
            'max_age_seconds' => 300,
        ];
        $waiver = 'Signed agents may submit without a browser token when this form allows agents.';

        $this->getJson('/.well-known/form-shield/scored')
            ->assertJsonPath('agents', ['policy' => 'score', 'authentication' => $authentication]);
        // A block is served as score: the description never tells a blocked agent to go elsewhere.
        $this->getJson('/.well-known/form-shield/blocked')
            ->assertJsonPath('agents', ['policy' => 'score', 'authentication' => $authentication]);
        $this->getJson('/.well-known/form-shield/open')
            ->assertJsonPath('agents', ['policy' => 'score', 'authentication' => $authentication]);
        $this->getJson('/.well-known/form-shield/listed')
            ->assertJsonPath('agents', ['policy' => 'allow', 'authentication' => $authentication, 'browser_token' => $waiver]);

        // Nothing says whether agents.origins or allowed_agents list anyone.
        config()->set('form-shield.agents.origins', ['https://agent.example']);
        config()->set('form-shield.agents.max_signature_age', 60);

        $this->getJson('/.well-known/form-shield/open')
            ->assertJsonPath('agents', ['policy' => 'score', 'authentication' => [...$authentication, 'max_age_seconds' => 60]]);
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function the_action_comes_from_the_app_url_not_the_request_host(): void
    {
        // The response is cached publicly: a Host header must not choose where agents post.
        config()->set('app.url', 'https://shop.example/base/');
        FormShield::policy('contact')->describe('Contact.', [], 'contact.store');
        FormShield::policy('quote')->describe('Quote.', [], 'quote');

        $this->getJson('http://evil.example/.well-known/form-shield/contact')
            ->assertOk()
            ->assertJsonPath('action', 'https://shop.example/base/contact');
        $this->getJson('http://evil.example/.well-known/form-shield/quote')
            ->assertJsonPath('action', 'https://shop.example/base/quote');
    }

    #[Test]
    public function a_bad_description_fails_when_it_is_declared(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('Form Shield policy [contact] describes field [email] with unknown type [mail]');

        FormShield::policy('contact')->describe('Send a message.', ['email' => 'mail']);
    }

    #[Test]
    public function the_method_must_be_get_or_post(): void
    {
        $this->expectException(InvalidArgumentException::class);

        FormShield::policy('contact')->describe('Send a message.', [], '/contact', 'DELETE');
    }

    #[Test]
    public function the_tool_directives_emit_webmcp_attributes(): void
    {
        FormShield::policy('contact')->describe('Send a "message" & more.', [
            'email' => ['type' => 'email', 'description' => 'Where we <reply>.'],
            'name' => 'string',
        ]);

        self::assertSame(
            '<form toolname="contact" tooldescription="Send a &quot;message&quot; &amp; more.">',
            Blade::render("<form @formShieldTool('contact')>"),
        );
        self::assertSame(
            '<form toolname="contact" tooldescription="Send a &quot;message&quot; &amp; more." toolautosubmit>',
            Blade::render("<form @formShieldTool('contact', autosubmit: true)>"),
        );
        self::assertSame(
            '<input name="email" toolparamdescription="Where we &lt;reply&gt;.">',
            Blade::render("<input name=\"email\" @formShieldToolParam('contact', 'email')>"),
        );
        self::assertSame('<input name="name" >', Blade::render("<input name=\"name\" @formShieldToolParam('contact', 'name')>"));
        self::assertSame('<form >', Blade::render("<form @formShieldTool('signup')>"));
    }

    #[Test]
    public function an_integer_like_field_name_is_rejected_when_the_policy_is_declared(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('describes field [123] with an integer-like name');

        FormShield::policy('contact')->describe('Send a message.', ['123' => 'string']);
    }

    #[Test]
    #[DefineEnvironment('enableDescriptions')]
    public function a_malformed_config_description_is_not_served_and_never_answers_500(): void
    {
        Policy::flushWarnings();
        Log::spy();
        config()->set('form-shield.profiles.contact', ['description' => ['purpose' => 'Ask.', 'fields' => ['123' => 'string', 'email' => 'email']]]);

        $this->getJson('/.well-known/form-shield/contact')->assertNotFound();
        self::assertSame('<form >', Blade::render("<form @formShieldTool('contact')>"));
        self::assertSame('<input name="email" >', Blade::render("<input name=\"email\" @formShieldToolParam('contact', 'email')>"));
        Log::shouldHaveReceived('warning')->withArgs(static fn (string $message): bool => str_contains($message, 'integer-like'))->once();

        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Form description \[contact\] \.+ FAIL/', $output);
        self::assertStringContainsString('integer-like', $output);
    }
}
