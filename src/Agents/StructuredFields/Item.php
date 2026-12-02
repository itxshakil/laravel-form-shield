<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents\StructuredFields;

/**
 * An RFC 8941 Item: a bare value and its parameters. A PHP string is an
 * sf-string; tokens and byte sequences have their own classes.
 *
 * @internal
 */
final readonly class Item
{
    /** @param array<string, bool|int|string|Token|ByteSequence> $params */
    public function __construct(
        public bool|int|string|Token|ByteSequence $value,
        public array $params = [],
    ) {}

    /** The canonical serialization (RFC 8941 section 4.1.3). */
    public function serialize(): string
    {
        return self::bare($this->value).self::parameters($this->params);
    }

    public static function bare(bool|int|string|Token|ByteSequence $value): string
    {
        return match (true) {
            is_bool($value) => $value ? '?1' : '?0',
            is_int($value) => (string) $value,
            is_string($value) => '"'.addcslashes($value, '"\\').'"',
            $value instanceof Token => $value->value,
            default => ':'.base64_encode($value->bytes).':',
        };
    }

    /** @param array<string, bool|int|string|Token|ByteSequence> $params */
    public static function parameters(array $params): string
    {
        $serialized = '';

        foreach ($params as $key => $value) {
            $serialized .= ';'.$key.($value === true ? '' : '='.self::bare($value));
        }

        return $serialized;
    }
}
