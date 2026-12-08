<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Artisan;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;

/** The on/off switches read from .env: "off" and "no" are off, as Value::bool reads them. */
final class EnvFlagsTest extends TestCase
{
    private const FLAGS = [
        'FORM_SHIELD_DNS_CHECK' => 'signals.no_mx.enabled',
        'FORM_SHIELD_AGENTS' => 'agents.enabled',
        'FORM_SHIELD_FORM_DESCRIPTIONS' => 'agents.descriptions.enabled',
        'FORM_SHIELD_CLASSIFIER' => 'classifier.enabled',
        'FORM_SHIELD_STORE' => 'store.auto',
    ];

    protected function tearDown(): void
    {
        foreach (array_keys(self::FLAGS) as $name) {
            putenv($name);
        }

        parent::tearDown();
    }

    /** @return array<string, array{string, bool}> */
    public static function values(): array
    {
        return [
            'off' => ['off', false],
            'no' => ['no', false],
            '0' => ['0', false],
            'false' => ['false', false],
            'on' => ['on', true],
            'yes' => ['yes', true],
            '1' => ['1', true],
            'true' => ['true', true],
        ];
    }

    #[Test]
    #[DataProvider('values')]
    public function every_flag_reads_the_env_value_as_value_bool_does(string $env, bool $expected): void
    {
        foreach (self::FLAGS as $name => $path) {
            putenv($name.'='.$env);
            $config = require __DIR__.'/../../config/form-shield.php';

            self::assertSame($expected, Value::bool(Arr::get($config, $path)), $name.'='.$env);
        }
    }

    #[Test]
    public function an_empty_value_turns_the_flags_1x_cast_off(): void
    {
        foreach (['FORM_SHIELD_DNS_CHECK' => 'signals.no_mx.enabled', 'FORM_SHIELD_STORE' => 'store.auto'] as $name => $path) {
            putenv($name.'=');
            $config = require __DIR__.'/../../config/form-shield.php';

            self::assertFalse(Value::bool(Arr::get($config, $path), true), $name.'=');
        }
    }

    #[Test]
    public function an_unset_flag_keeps_its_default(): void
    {
        putenv('FORM_SHIELD_DNS_CHECK');
        putenv('FORM_SHIELD_STORE');
        $config = require __DIR__.'/../../config/form-shield.php';

        self::assertTrue(Value::bool(Arr::get($config, 'signals.no_mx.enabled')));
        self::assertFalse(Value::bool(Arr::get($config, 'store.auto'), true));
    }

    #[Test]
    public function an_off_string_turns_each_reader_off(): void
    {
        foreach (self::FLAGS as $path) {
            config()->set('form-shield.'.$path, 'off');
        }

        self::assertFalse(FormShield::profile()->enabled('no_mx'));

        Artisan::call('form-shield:doctor');
        $output = Artisan::output();
        self::assertStringNotContainsString('agent key directory', $output);
        self::assertStringNotContainsString('AI classifier', $output);
        self::assertStringNotContainsString('Agent hosts', $output);
    }
}
