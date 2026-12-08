<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Support\Value;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ValueTest extends TestCase
{
    #[Test]
    public function bool_reads_the_strings_an_environment_value_arrives_as(): void
    {
        foreach (['false', 'FALSE', '0', 'off', 'no'] as $off) {
            self::assertFalse(Value::bool($off, true), var_export($off, true));
        }

        foreach (['true', '1', 'on', 'yes'] as $on) {
            self::assertTrue(Value::bool($on), $on);
        }

        // A blank env var keeps the default, so it can't switch a flag off.
        self::assertTrue(Value::bool('', true));
        self::assertTrue(Value::bool('  ', true));
        self::assertFalse(Value::bool(''));
        self::assertTrue(Value::bool('maybe', true));
        self::assertFalse(Value::bool('maybe'));
        self::assertTrue(Value::bool(null, true));
        self::assertFalse(Value::bool(0, true));
        self::assertTrue(Value::bool(2));
        self::assertFalse(Value::bool(false, true));
    }

    #[Test]
    public function env_bool_reads_an_empty_value_as_false_and_an_unset_one_as_the_default(): void
    {
        $name = 'FORM_SHIELD_VALUE_TEST_FLAG';

        try {
            putenv($name);
            self::assertTrue(Value::envBool($name, true));
            self::assertFalse(Value::envBool($name, false));

            foreach (['', ' ', 'off', 'no', 'false', '0'] as $off) {
                putenv($name.'='.$off);
                self::assertFalse(Value::envBool($name, true), var_export($off, true));
            }

            foreach (['on', 'yes', 'true', '1'] as $on) {
                putenv($name.'='.$on);
                self::assertTrue(Value::envBool($name, false), $on);
            }
        } finally {
            putenv($name);
        }
    }
}
