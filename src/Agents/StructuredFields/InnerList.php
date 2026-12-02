<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents\StructuredFields;

/**
 * An RFC 8941 Inner List: items in parentheses, with parameters.
 *
 * @internal
 */
final readonly class InnerList
{
    /**
     * @param  list<Item>  $items
     * @param  array<string, bool|int|string|Token|ByteSequence>  $params
     */
    public function __construct(
        public array $items,
        public array $params = [],
    ) {}

    /** The canonical serialization (RFC 8941 section 4.1.1.1). */
    public function serialize(): string
    {
        return '('.implode(' ', array_map(static fn (Item $item): string => $item->serialize(), $this->items)).')'.Item::parameters($this->params);
    }
}
