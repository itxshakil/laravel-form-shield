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
    public function it_returns_fresh_fields_and_their_names(): void
    {
        $response = $this->getJson(route('form-shield.fields'))
            ->assertOk()
            ->assertHeader('Cache-Control', 'no-store, private')
            ->assertJsonPath('names.honeypot', 'form_reference')
            ->assertJsonPath('names.timestamp', '_fs_started')
            ->assertJsonPath('names.js', '_fs_js')
            ->assertJsonPath('fields.form_reference', '')
            ->assertJsonPath('fields._fs_js', '');

        $result = app(Token::class)->verify((string) $response->json('fields._fs_started'), 'default');
        self::assertTrue($result->valid);
        self::assertSame(now()->getTimestamp(), $result->issuedAt);
    }

    #[Test]
    public function fields_can_be_minted_for_a_profile(): void
    {
        $token = FormShield::fields('contact')['_fs_started'];

        self::assertTrue(app(Token::class)->verify($token, 'contact')->valid);
        self::assertFalse(app(Token::class)->verify($token, 'default')->valid);
    }

    #[Test]
    public function fields_keep_honeypot_timestamp_js_order(): void
    {
        self::assertSame(['form_reference', '_fs_started', '_fs_js'], array_keys(FormShield::fields()));
    }
}
