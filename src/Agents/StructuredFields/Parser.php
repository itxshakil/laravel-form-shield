<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents\StructuredFields;

use UnexpectedValueException;

/**
 * A strict RFC 8941 parser for the parts HTTP message signatures use:
 * dictionaries, inner lists, items and parameters, with integer, string,
 * token, byte sequence and boolean values.
 *
 * Decimals and Dates are not supported and fail the parse. Input is bounded:
 * a field longer than MAX_LENGTH bytes, or with more members, items or
 * parameters than the caps, fails too. A duplicated dictionary or parameter
 * key fails rather than letting the last one win, so a verifier and an
 * intermediary can't read the same field two ways.
 *
 * Every failure is a null result; nothing is thrown out of here.
 *
 * @internal
 */
final class Parser
{
    public const int MAX_LENGTH = 8192;

    private const int MAX_MEMBERS = 16;

    private const int MAX_ITEMS = 32;

    private const int MAX_PARAMS = 16;

    private int $pos = 0;

    private readonly int $length;

    private function __construct(private readonly string $input)
    {
        $this->length = strlen($input);
    }

    /**
     * An sf-dictionary (RFC 8941 section 4.2.2), keyed by member name.
     *
     * @return array<string, Item|InnerList>|null
     */
    public static function dictionary(string $field): ?array
    {
        $parser = self::open($field);

        if ($parser === null) {
            return null;
        }

        try {
            return $parser->parseDictionary();
        } catch (UnexpectedValueException) {
            return null;
        }
    }

    /** An sf-item (RFC 8941 section 4.2.3). */
    public static function item(string $field): ?Item
    {
        $parser = self::open($field);

        if ($parser === null) {
            return null;
        }

        try {
            $item = $parser->parseItem();
            $parser->expectEnd();

            return $item;
        } catch (UnexpectedValueException) {
            return null;
        }
    }

    private static function open(string $field): ?self
    {
        // Field values are visible ASCII, SP and HTAB only.
        if (strlen($field) > self::MAX_LENGTH || preg_match('/[^\x20-\x7E\t]/', $field) === 1) {
            return null;
        }

        return new self(trim($field, ' '));
    }

    /** @return array<string, Item|InnerList> */
    private function parseDictionary(): array
    {
        $members = [];

        while (! $this->atEnd()) {
            $key = $this->parseKey();

            if (array_key_exists($key, $members) || count($members) >= self::MAX_MEMBERS) {
                $this->fail();
            }

            if ($this->peek() === '=') {
                $this->pos++;
                $members[$key] = $this->peek() === '(' ? $this->parseInnerList() : $this->parseItem();
            } else {
                $members[$key] = new Item(true, $this->parseParameters());
            }

            $this->skipOws();

            if ($this->atEnd()) {
                break;
            }

            $this->expect(',');
            $this->skipOws();

            // A trailing comma is malformed.
            if ($this->atEnd()) {
                $this->fail();
            }
        }

        return $members;
    }

    private function parseInnerList(): InnerList
    {
        $this->expect('(');
        $items = [];

        while (! $this->atEnd()) {
            $this->skipSp();

            if ($this->peek() === ')') {
                $this->pos++;

                return new InnerList($items, $this->parseParameters());
            }

            if (count($items) >= self::MAX_ITEMS) {
                $this->fail();
            }

            $items[] = $this->parseItem();

            if ($this->peek() !== ' ' && $this->peek() !== ')') {
                $this->fail();
            }
        }

        $this->fail();
    }

    private function parseItem(): Item
    {
        return new Item($this->parseBareItem(), $this->parseParameters());
    }

    private function parseBareItem(): bool|int|string|Token|ByteSequence
    {
        $char = $this->peek();

        return match (true) {
            $char === '-' || ctype_digit($char) => $this->parseInteger(),
            $char === '"' => $this->parseString(),
            $char === ':' => $this->parseByteSequence(),
            $char === '?' => $this->parseBoolean(),
            $char === '*' || ctype_alpha($char) => $this->parseToken(),
            default => $this->fail(),
        };
    }

    /** @return array<string, bool|int|string|Token|ByteSequence> */
    private function parseParameters(): array
    {
        $params = [];

        while ($this->peek() === ';') {
            $this->pos++;
            $this->skipSp();
            $key = $this->parseKey();

            if (array_key_exists($key, $params) || count($params) >= self::MAX_PARAMS) {
                $this->fail();
            }

            $value = true;

            if ($this->peek() === '=') {
                $this->pos++;
                $value = $this->parseBareItem();
            }

            $params[$key] = $value;
        }

        return $params;
    }

    private function parseKey(): string
    {
        if (preg_match('/\G[a-z*][a-z0-9_\-.*]*/', $this->input, $match, 0, $this->pos) !== 1) {
            $this->fail();
        }

        $this->pos += strlen($match[0]);

        return $match[0];
    }

    private function parseInteger(): int
    {
        if (preg_match('/\G-?[0-9]{1,15}/', $this->input, $match, 0, $this->pos) !== 1) {
            $this->fail();
        }

        $this->pos += strlen($match[0]);

        // A decimal is not supported here.
        if ($this->peek() === '.') {
            $this->fail();
        }

        return (int) $match[0];
    }

    private function parseString(): string
    {
        $this->expect('"');
        $value = '';

        while (! $this->atEnd()) {
            $char = $this->input[$this->pos++];

            if ($char === '\\') {
                $next = $this->peek();

                if ($next !== '"' && $next !== '\\') {
                    $this->fail();
                }

                $value .= $next;
                $this->pos++;
            } elseif ($char === '"') {
                return $value;
            } elseif ($char === "\t") {
                $this->fail();
            } else {
                $value .= $char;
            }
        }

        $this->fail();
    }

    private function parseToken(): Token
    {
        preg_match('/\G[A-Za-z*][!#$%&\'*+\-.^_`|~0-9A-Za-z:\/]*/', $this->input, $match, 0, $this->pos);
        $token = $match[0] ?? '';
        $this->pos += strlen($token);

        return new Token($token);
    }

    private function parseByteSequence(): ByteSequence
    {
        $this->expect(':');

        if (preg_match('/\G([A-Za-z0-9+\/=]*):/', $this->input, $match, 0, $this->pos) !== 1) {
            $this->fail();
        }

        $this->pos += strlen($match[0]);
        $bytes = base64_decode($match[1], true);

        if ($bytes === false || base64_encode($bytes) !== $match[1]) {
            $this->fail();
        }

        return new ByteSequence($bytes);
    }

    private function parseBoolean(): bool
    {
        $this->expect('?');
        $char = $this->peek();

        if ($char !== '0' && $char !== '1') {
            $this->fail();
        }

        $this->pos++;

        return $char === '1';
    }

    private function expect(string $char): void
    {
        if ($this->peek() !== $char) {
            $this->fail();
        }

        $this->pos++;
    }

    private function expectEnd(): void
    {
        if (! $this->atEnd()) {
            $this->fail();
        }
    }

    private function skipSp(): void
    {
        while ($this->peek() === ' ') {
            $this->pos++;
        }
    }

    private function skipOws(): void
    {
        while ($this->peek() === ' ' || $this->peek() === "\t") {
            $this->pos++;
        }
    }

    private function peek(): string
    {
        return $this->input[$this->pos] ?? '';
    }

    private function atEnd(): bool
    {
        return $this->pos >= $this->length;
    }

    private function fail(): never
    {
        throw new UnexpectedValueException('Malformed structured field.');
    }
}
