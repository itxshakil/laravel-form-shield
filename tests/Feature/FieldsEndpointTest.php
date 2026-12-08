<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Token;
use PHPUnit\Framework\Attributes\Test;

final class FieldsEndpointTest extends TestCase
{
    protected function defineEnvironment($app)
    {
        parent::defineEnvironment($app);

        $app['config']->set('form-shield.route', [
            'enabled' => true,
            'uri' => 'form-shield/fields',
            'name' => 'form-shield.fields',
            'middleware' => [],
        ]);
    }

    #[Test]
    public function the_endpoint_returns_names_values_and_expiry(): void
    {
        $response = $this->getJson(route('form-shield.fields'))
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('names.honeypot', 'form_reference')
            ->assertJsonPath('names.timestamp', '_fs_started')
            ->assertJsonPath('names.js', '_fs_js')
            ->assertJsonPath('values.form_reference', '')
            ->assertJsonPath('values._fs_js', '')
            ->assertJsonMissingPath('fields');

        $result = app(Token::class)->verify((string) $response->json('values._fs_started'), 'default');
        self::assertTrue($result->valid);
        self::assertSame(now()->getTimestamp(), $result->issuedAt);
        self::assertSame($result->issuedAt + 43200, $response->json('expires_at'));
    }

    #[Test]
    public function the_endpoint_mints_for_the_requested_profile_and_expires_by_its_max_age(): void
    {
        config()->set('form-shield.profiles.widget', ['max_age_seconds' => 600]);

        $response = $this->getJson(route('form-shield.fields', ['profile' => 'widget']))->assertOk();

        self::assertTrue(app(Token::class)->verify((string) $response->json('values._fs_started'), 'widget')->valid);
        self::assertSame(now()->getTimestamp() + 600, $response->json('expires_at'));
    }

    #[Test]
    public function field_set_has_names_values_and_expiry(): void
    {
        $set = FormShield::fieldSet();

        self::assertSame(['names', 'values', 'expires_at'], array_keys($set));
        self::assertSame(FormShield::fieldNames(), $set['names']);
        self::assertSame(['form_reference', '_fs_started', '_fs_js', '_fs_behaviour'], array_keys($set['values']));
    }

    #[Test]
    public function issued_at_reads_the_token_without_verifying(): void
    {
        $token = app(Token::class)->mintAt(1_700_000_000);

        self::assertSame(1_700_000_000, Token::issuedAt($token));
        self::assertNull(Token::issuedAt('garbage'));
        self::assertNull(Token::issuedAt(''));
    }

    #[Test]
    public function fields_can_be_minted_for_a_profile(): void
    {
        $token = FormShield::fields('contact')['_fs_started'];

        self::assertTrue(app(Token::class)->verify($token, 'contact')->valid);
        self::assertFalse(app(Token::class)->verify($token, 'default')->valid);
    }

    #[Test]
    public function fields_keep_honeypot_timestamp_js_behaviour_order(): void
    {
        self::assertSame(['form_reference', '_fs_started', '_fs_js', '_fs_behaviour'], array_keys(FormShield::fields()));
    }
}
