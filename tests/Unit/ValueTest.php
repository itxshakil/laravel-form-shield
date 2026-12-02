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
        foreach (['false', 'FALSE', '0', 'off', 'no', ''] as $off) {
            self::assertFalse(Value::bool($off, true), var_export($off, true));
        }

        foreach (['true', '1', 'on', 'yes'] as $on) {
            self::assertTrue(Value::bool($on), $on);
        }

        self::assertTrue(Value::bool('maybe', true));
        self::assertFalse(Value::bool('maybe'));
        self::assertTrue(Value::bool(null, true));
        self::assertFalse(Value::bool(0, true));
        self::assertTrue(Value::bool(2));
        self::assertFalse(Value::bool(false, true));
    }
}
