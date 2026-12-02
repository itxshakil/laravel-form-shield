<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Agents\StructuredFields\ByteSequence;
use Itxshakil\FormShield\Agents\StructuredFields\InnerList;
use Itxshakil\FormShield\Agents\StructuredFields\Item;
use Itxshakil\FormShield\Agents\StructuredFields\Parser;
use Itxshakil\FormShield\Agents\StructuredFields\Token;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class StructuredFieldsTest extends TestCase
{
    /** @return array<string, array{string}> */
    public static function malformedDictionaries(): array
    {
        return [
            'decimal' => ['a=1.5'],
            '16-digit integer' => ['a=1234567890123456'],
            'bad boolean' => ['a=?2'],
            'unterminated string' => ['a="abc'],
            'bad escape' => ['a="\a"'],
            'tab in string' => ["a=\"a\tb\""],
            'trailing comma' => ['a=1,'],
            'duplicate member' => ['a=1, a=2'],
            'duplicate parameter' => ['a=1;p=1;p=2'],
            'uppercase key' => ['A=1'],
            'items not separated' => ['a=("a""b")'],
            'unterminated inner list' => ['a=("a" "b"'],
            'non-canonical base64' => ['a=:AAA:'],
            'base64 outside the alphabet' => ['a=:AA-_:'],
            'non-ascii' => ["a=\"\xC3\xA9\""],
            'control character' => ["a=\"\x01\""],
            'oversized' => ['a="'.str_repeat('x', 8200).'"'],
            'too many members' => [implode(', ', array_map(static fn (int $i): string => 'k'.$i.'=1', range(1, 17)))],
            'too many items' => ['a=('.implode(' ', range(1, 33)).')'],
            'too many parameters' => ['a=1'.implode('', array_map(static fn (int $i): string => ';p'.$i, range(1, 17)))],
            'garbage after member' => ['a=1 b=2'],
            'bare value' => ['"x"'],
        ];
    }

    #[Test]
    #[DataProvider('malformedDictionaries')]
    public function malformed_dictionaries_are_refused(string $field): void
    {
        self::assertNull(Parser::dictionary($field));
    }

    #[Test]
    public function malformed_items_are_refused(): void
    {
        self::assertNull(Parser::item('"x" y'));
        self::assertNull(Parser::item('"x",'));
        self::assertNull(Parser::item(''));
        self::assertNull(Parser::item('1.0'));
    }

    /** @return array<string, array{string, string}> */
    public static function roundTrips(): array
    {
        return [
            'escapes' => ['a="a\"b\\\\c"', 'a="a\"b\\\\c"'],
            'boolean parameter' => ['sig=("@authority";req "x");created=1', 'sig=("@authority";req "x");created=1'],
            'bare keys' => ['a, b=?0, c;p=1', 'a, b=?0, c;p=1'],
            'tokens' => ['a=foo:bar/baz*, b=*x', 'a=foo:bar/baz*, b=*x'],
            'byte sequence' => ['a=:AAAA:', 'a=:AAAA:'],
            'empty inner list' => ['a=()', 'a=()'],
            'whitespace around commas' => ["  a=1 ,\t b=-2  ", 'a=1, b=-2'],
            'spaces inside an inner list' => ['a=(  1   2 )', 'a=(1 2)'],
            'space after a parameter semicolon' => ['a=1; p=2', 'a=1;p=2'],
        ];
    }

    #[Test]
    #[DataProvider('roundTrips')]
    public function dictionaries_serialize_canonically(string $field, string $canonical): void
    {
        $members = Parser::dictionary($field);

        self::assertNotNull($members);

        $serialized = [];

        foreach ($members as $key => $member) {
            $serialized[] = $member instanceof Item && $member->value === true
                ? $key.Item::parameters($member->params)
                : $key.'='.$member->serialize();
        }

        self::assertSame($canonical, implode(', ', $serialized));
    }

    #[Test]
    public function values_keep_their_types(): void
    {
        $members = Parser::dictionary('i=-42, s="x", t=tok, b=:AQID:, y=?1, l=(1 "2");p=tok');

        self::assertNotNull($members);
        self::assertEquals(new Item(-42), $members['i']);
        self::assertEquals(new Item('x'), $members['s']);
        self::assertEquals(new Item(new Token('tok')), $members['t']);
        self::assertEquals(new Item(new ByteSequence("\x01\x02\x03")), $members['b']);
        self::assertEquals(new Item(true), $members['y']);
        self::assertEquals(new InnerList([new Item(1), new Item('2')], ['p' => new Token('tok')]), $members['l']);
        self::assertEquals(new Item('https://agent.example'), Parser::item('"https://agent.example"'));
    }
}
