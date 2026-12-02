<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Itxshakil\FormShield\Agents\KeyDirectory;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/** What form-shield:doctor says about the agent and edge settings. */
final class AgentDoctorTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.agents.enabled', true);
        config()->set('form-shield.agents.reason', 'Recognise signed agents.');
        config()->set('form-shield.agents.origins', ['https://agent.example']);
        config()->set('app.url', 'https://shop.example');
    }

    /** @return array{int, string} */
    private function doctor(): array
    {
        $code = Artisan::call('form-shield:doctor');

        return [$code, Artisan::output()];
    }

    #[Test]
    public function no_host_to_bind_signatures_to_is_an_error(): void
    {
        config()->set('app.url', '');

        [$code, $output] = $this->doctor();

        self::assertSame(1, $code, $output);
        self::assertMatchesRegularExpression('/Agent hosts \.+ FAIL/', $output);
        self::assertStringContainsString('every agent request is unsigned', $output);
    }

    #[Test]
    public function a_local_app_url_host_warns(): void
    {
        config()->set('app.url', 'http://localhost');
        [$code, $output] = $this->doctor();
        self::assertSame(0, $code, $output);
        self::assertMatchesRegularExpression('/Agent hosts \[localhost\] \.+ WARN/', $output);
        self::assertStringContainsString('set agents.hosts', $output);

        config()->set('app.url', 'http://127.0.0.1:8000');
        self::assertMatchesRegularExpression('/Agent hosts \[127\.0\.0\.1\] \.+ WARN/', $this->doctor()[1]);

        config()->set('form-shield.agents.hosts', ['shop.example']);
        self::assertMatchesRegularExpression('/Agent hosts \[shop\.example\] \.+ OK/', $this->doctor()[1]);
    }

    #[Test]
    public function a_public_app_url_host_passes(): void
    {
        [$code, $output] = $this->doctor();

        self::assertSame(0, $code, $output);
        self::assertMatchesRegularExpression('/Agent hosts \[shop\.example\] \.+ OK/', $output);
    }

    #[Test]
    public function nothing_is_said_about_hosts_while_agents_are_off(): void
    {
        config()->set('form-shield.agents.enabled', false);
        config()->set('app.url', '');

        self::assertStringNotContainsString('Agent hosts', $this->doctor()[1]);
    }

    #[Test]
    public function allow_with_no_listed_agent_is_an_error(): void
    {
        FormShield::policy('contact')->allowAgents();

        [$code, $output] = $this->doctor();

        self::assertSame(1, $code, $output);
        self::assertMatchesRegularExpression('/Policy \[contact\] allowed_agents \.+ FAIL/', $output);
        self::assertStringContainsString('proves key ownership, not trust', $output);

        FormShield::policy('contact')->allowAgents(['agent.example']);
        config()->set('form-shield.profiles.quote', ['agent_policy' => 'allow']);

        [$code, $output] = $this->doctor();

        self::assertSame(1, $code, $output);
        self::assertDoesNotMatchRegularExpression('/Policy \[contact\] allowed_agents/', $output);
        self::assertMatchesRegularExpression('/Policy \[quote\] allowed_agents \.+ FAIL/', $output);

        config()->set('form-shield.profiles.quote', ['agent_policy' => 'allow', 'allowed_agents' => ['agent.example']]);
        [$code, $output] = $this->doctor();
        self::assertSame(0, $code, $output);
    }

    #[Test]
    public function edge_headers_without_a_secret_warn(): void
    {
        self::assertStringNotContainsString('Edge secret', $this->doctor()[1]);

        config()->set('form-shield.edge.cloudflare.verified_bot_header', 'X-Edge-Verified-Bot');
        [$code, $output] = $this->doctor();
        self::assertSame(0, $code, $output);
        self::assertMatchesRegularExpression('/Edge secret \.+ WARN/', $output);
        self::assertStringContainsString('FORM_SHIELD_EDGE_SECRET', $output);

        config()->set('form-shield.edge.secret', 'a-long-random-value-the-edge-sends');
        self::assertMatchesRegularExpression('/Edge secret \.+ OK/', $this->doctor()[1]);

        config()->set('form-shield.edge.secret_header', null);
        self::assertMatchesRegularExpression('/Edge secret \.+ WARN/', $this->doctor()[1]);
    }

    #[Test]
    public function a_missing_curl_extension_is_an_error(): void
    {
        self::assertMatchesRegularExpression('/Agent key fetch \[ext-curl\] \.+ OK/', $this->doctor()[1]);

        $this->app->when(KeyDirectory::class)->needs('$curl')->give(false);
        [$code, $output] = $this->doctor();

        self::assertSame(1, $code, $output);
        self::assertMatchesRegularExpression('/Agent key fetch \[ext-curl\] \.+ FAIL/', $output);
    }
}
